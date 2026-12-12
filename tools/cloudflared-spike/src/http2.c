#include "http2.h"

#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include <nghttp2/nghttp2.h>

#include "util.h"

#define H2_MAX_STREAMS 64
#define H2_MAX_BODY (8U * 1024U * 1024U)
#define H2_MAX_RESPONSE (8U * 1024U * 1024U)
#define H2_MAX_RPC (256U * 1024U)

typedef struct {
    uint8_t *data;
    size_t length;
    size_t capacity;
} byte_buffer;

typedef struct {
    char *name;
    char *value;
} h2_header;

typedef struct {
    int status;
    h2_header *headers;
    size_t header_count;
    uint8_t *body;
    size_t body_length;
} h2_response;

typedef struct h2_stream {
    int32_t id;
    int type; /* 0 http, 1 control, 2 configuration, 3 websocket */
    char method[16];
    char path[2048];
    char authority[256];
    h2_header *headers;
    size_t header_count;
    uint8_t *body;
    size_t body_length;
    size_t body_capacity;
    bool headers_complete;
    bool end_stream;
    bool responded;
    uint8_t *response;
    size_t response_length;
    size_t response_offset;
} h2_stream;

struct h2_server {
    tls_connection *tls;
    nghttp2_session *session;
    int origin_port;
    bool verbose;
    bool shutdown;
    bool registered;
    bool bootstrap_sent;
    int32_t control_stream;
    bool control_response_started;
    uint8_t *control_out;
    size_t control_out_length;
    size_t control_out_capacity;
    size_t control_out_offset;
    uint8_t rpc_in[H2_MAX_RPC];
    size_t rpc_in_length;
    rpc_registration registration;
    rpc_credentials credentials;
    uint8_t client_id[16];
    h2_stream *streams[H2_MAX_STREAMS];
};

static void log_message(h2_server *server, const char *format, ...)
{
    if (!server || !server->verbose) return;
    va_list arguments;
    va_start(arguments, format);
    vfprintf(stderr, format, arguments);
    va_end(arguments);
    fputc('\n', stderr);
}

static int buffer_append(byte_buffer *buffer, const void *data, size_t length)
{
    if (!buffer || (!data && length)) return -1;
    if (buffer->length + length > buffer->capacity) {
        size_t capacity = buffer->capacity ? buffer->capacity : 1024U;
        while (capacity < buffer->length + length) capacity *= 2U;
        uint8_t *next = realloc(buffer->data, capacity);
        if (!next) return -1;
        buffer->data = next;
        buffer->capacity = capacity;
    }
    if (length > 0U) memcpy(buffer->data + buffer->length, data, length);
    buffer->length += length;
    return 0;
}

static int buffer_printf(byte_buffer *buffer, const char *format, ...)
{
    char text[2048];
    va_list arguments;
    va_start(arguments, format);
    const int written = vsnprintf(text, sizeof(text), format, arguments);
    va_end(arguments);
    if (written < 0) return -1;
    if ((size_t)written >= sizeof(text)) return -1;
    return buffer_append(buffer, text, (size_t)written);
}

static void buffer_clear(byte_buffer *buffer)
{
    if (!buffer) return;
    free(buffer->data);
    memset(buffer, 0, sizeof(*buffer));
}

static uint32_t read_u32(const uint8_t *data)
{
    return (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
           ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
}

static void stream_free(h2_stream *stream)
{
    if (!stream) return;
    for (size_t i = 0; i < stream->header_count; i++) {
        free(stream->headers[i].name);
        free(stream->headers[i].value);
    }
    free(stream->headers);
    free(stream->body);
    free(stream->response);
    free(stream);
}

static h2_stream *find_stream(h2_server *server, int32_t id)
{
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        if (server->streams[i] && server->streams[i]->id == id) return server->streams[i];
    }
    return NULL;
}

static h2_stream *create_stream(h2_server *server, int32_t id)
{
    h2_stream *existing = find_stream(server, id);
    if (existing) return existing;
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        if (!server->streams[i]) {
            h2_stream *stream = calloc(1, sizeof(*stream));
            if (!stream) return NULL;
            stream->id = id;
            server->streams[i] = stream;
            nghttp2_session_set_stream_user_data(server->session, id, stream);
            return stream;
        }
    }
    return NULL;
}

static const char *header_value(const h2_stream *stream, const char *name)
{
    for (size_t i = 0; i < stream->header_count; i++) {
        if (strcasecmp(stream->headers[i].name, name) == 0) return stream->headers[i].value;
    }
    return NULL;
}

static int stream_add_header(h2_stream *stream, const uint8_t *name, size_t name_length,
                             const uint8_t *value, size_t value_length)
{
    if (!stream || !name || !value) return -1;
    h2_header *next = realloc(stream->headers,
                              (stream->header_count + 1U) * sizeof(*next));
    if (!next) return -1;
    stream->headers = next;
    h2_header *header = &stream->headers[stream->header_count];
    header->name = malloc(name_length + 1U);
    header->value = malloc(value_length + 1U);
    if (!header->name || !header->value) {
        free(header->name);
        free(header->value);
        return -1;
    }
    memcpy(header->name, name, name_length);
    header->name[name_length] = 0;
    memcpy(header->value, value, value_length);
    header->value[value_length] = 0;
    stream->header_count++;
    return 0;
}

static int stream_append_body(h2_stream *stream, const uint8_t *data, size_t length)
{
    if (!stream || (!data && length)) return -1;
    if (stream->body_length + length > H2_MAX_BODY) return -1;
    if (stream->body_length + length > stream->body_capacity) {
        size_t capacity = stream->body_capacity ? stream->body_capacity : 4096U;
        while (capacity < stream->body_length + length) capacity *= 2U;
        uint8_t *next = realloc(stream->body, capacity);
        if (!next) return -1;
        stream->body = next;
        stream->body_capacity = capacity;
    }
    if (length > 0U) memcpy(stream->body + stream->body_length, data, length);
    stream->body_length += length;
    return 0;
}

static int control_enqueue(h2_server *server, const uint8_t *data, size_t length)
{
    if (!server || !data || length == 0U) return -1;
    if (server->control_out_offset > 0U && server->control_out_offset < server->control_out_length) {
        memmove(server->control_out, server->control_out + server->control_out_offset,
                server->control_out_length - server->control_out_offset);
        server->control_out_length -= server->control_out_offset;
        server->control_out_offset = 0;
    } else if (server->control_out_offset == server->control_out_length) {
        server->control_out_length = 0;
        server->control_out_offset = 0;
    }
    if (server->control_out_length + length > server->control_out_capacity) {
        size_t capacity = server->control_out_capacity ? server->control_out_capacity : 4096U;
        while (capacity < server->control_out_length + length) capacity *= 2U;
        uint8_t *next = realloc(server->control_out, capacity);
        if (!next) return -1;
        server->control_out = next;
        server->control_out_capacity = capacity;
    }
    memcpy(server->control_out + server->control_out_length, data, length);
    server->control_out_length += length;
    if (server->control_stream >= 0 && server->control_response_started) {
        nghttp2_session_resume_data(server->session, server->control_stream);
    }
    return 0;
}

static ssize_t control_data_read(nghttp2_session *session, int32_t stream_id,
                                 uint8_t *buf, size_t length, uint32_t *data_flags,
                                 nghttp2_data_source *source, void *user_data)
{
    (void)session;
    (void)stream_id;
    (void)data_flags;
    (void)user_data;
    h2_server *server = source->ptr;
    if (!server || server->control_out_offset >= server->control_out_length) {
        return NGHTTP2_ERR_DEFERRED;
    }
    size_t available = server->control_out_length - server->control_out_offset;
    if (available > length) available = length;
    memcpy(buf, server->control_out + server->control_out_offset, available);
    server->control_out_offset += available;
    if (server->control_out_offset == server->control_out_length) {
        server->control_out_offset = 0;
        server->control_out_length = 0;
    }
    return (ssize_t)available;
}

static ssize_t response_data_read(nghttp2_session *session, int32_t stream_id,
                                  uint8_t *buf, size_t length, uint32_t *data_flags,
                                  nghttp2_data_source *source, void *user_data)
{
    (void)session;
    (void)stream_id;
    (void)user_data;
    h2_stream *stream = source->ptr;
    if (!stream) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    const size_t remaining = stream->response_length - stream->response_offset;
    if (remaining == 0U) {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
        return 0;
    }
    size_t amount = remaining < length ? remaining : length;
    memcpy(buf, stream->response + stream->response_offset, amount);
    stream->response_offset += amount;
    if (stream->response_offset == stream->response_length) {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    }
    return (ssize_t)amount;
}

static int submit_control_response(h2_server *server, int32_t stream_id)
{
    nghttp2_nv header = {
        .name = (uint8_t *)":status",
        .value = (uint8_t *)"200",
        .namelen = 7,
        .valuelen = 3,
        .flags = NGHTTP2_NV_FLAG_NONE,
    };
    nghttp2_data_provider provider;
    provider.source.ptr = server;
    provider.read_callback = control_data_read;
    const int result = nghttp2_submit_response(server->session, stream_id,
                                               &header, 1, &provider);
    if (result != 0) {
        log_message(server, "submit control response failed: %s", nghttp2_strerror(result));
        return -1;
    }
    server->control_response_started = true;
    return 0;
}

static bool hop_by_hop_header(const char *name)
{
    return strcasecmp(name, "connection") == 0 ||
           strcasecmp(name, "keep-alive") == 0 ||
           strcasecmp(name, "proxy-connection") == 0 ||
           strcasecmp(name, "transfer-encoding") == 0 ||
           strcasecmp(name, "upgrade") == 0 ||
           strcasecmp(name, "te") == 0 ||
           strcasecmp(name, "trailer") == 0;
}

static int append_serialized_header(byte_buffer *buffer, bool *first,
                                    const char *name, const char *value)
{
    const size_t name_length = strlen(name);
    const size_t value_length = strlen(value);
    const size_t encoded_name_length = 4U * ((name_length + 2U) / 3U);
    const size_t encoded_value_length = 4U * ((value_length + 2U) / 3U);
    char *encoded_name = malloc(encoded_name_length + 1U);
    char *encoded_value = malloc(encoded_value_length + 1U);
    if (!encoded_name || !encoded_value) {
        free(encoded_name);
        free(encoded_value);
        return -1;
    }
    if (!util_base64_encode_nopad((const uint8_t *)name, name_length,
                                  encoded_name, encoded_name_length + 1U) ||
        !util_base64_encode_nopad((const uint8_t *)value, value_length,
                                  encoded_value, encoded_value_length + 1U)) {
        free(encoded_name);
        free(encoded_value);
        return -1;
    }
    const int result = buffer_printf(buffer, "%s%s:%s",
                                     *first ? "" : ";", encoded_name, encoded_value);
    free(encoded_name);
    free(encoded_value);
    if (result != 0) return -1;
    *first = false;
    return 0;
}

static int append_decoded_request_headers(byte_buffer *request, const char *serialized)
{
    if (!serialized) return 0;
    char *copy = strdup(serialized);
    if (!copy) return -1;
    char *save = NULL;
    for (char *pair = strtok_r(copy, ";", &save); pair;
         pair = strtok_r(NULL, ";", &save)) {
        char *colon = strchr(pair, ':');
        if (!colon) continue;
        *colon = 0;
        uint8_t name[512];
        uint8_t value[8192];
        size_t name_length = 0;
        size_t value_length = 0;
        if (util_base64_decode(pair, strlen(pair), name, sizeof(name) - 1U,
                               &name_length, true) != 0 ||
            util_base64_decode(colon + 1, strlen(colon + 1), value,
                               sizeof(value) - 1U, &value_length, true) != 0) {
            continue;
        }
        name[name_length] = 0;
        value[value_length] = 0;
        if (name_length == 0U || hop_by_hop_header((const char *)name) ||
            strcasecmp((const char *)name, "host") == 0) {
            continue;
        }
        if (buffer_printf(request, "%s: %s\r\n", name, value) != 0) {
            free(copy);
            return -1;
        }
    }
    free(copy);
    return 0;
}

static void response_free(h2_response *response)
{
    if (!response) return;
    for (size_t i = 0; i < response->header_count; i++) {
        free(response->headers[i].name);
        free(response->headers[i].value);
    }
    free(response->headers);
    free(response->body);
    memset(response, 0, sizeof(*response));
}

static int response_add_header(h2_response *response, const char *name, size_t name_length,
                               const char *value, size_t value_length)
{
    h2_header *next = realloc(response->headers,
                              (response->header_count + 1U) * sizeof(*next));
    if (!next) return -1;
    response->headers = next;
    h2_header *header = &response->headers[response->header_count];
    header->name = malloc(name_length + 1U);
    header->value = malloc(value_length + 1U);
    if (!header->name || !header->value) {
        free(header->name);
        free(header->value);
        return -1;
    }
    memcpy(header->name, name, name_length);
    header->name[name_length] = 0;
    memcpy(header->value, value, value_length);
    header->value[value_length] = 0;
    response->header_count++;
    return 0;
}

static const char *response_header(const h2_response *response, const char *name)
{
    for (size_t i = 0; i < response->header_count; i++) {
        if (strcasecmp(response->headers[i].name, name) == 0) return response->headers[i].value;
    }
    return NULL;
}

static uint8_t *find_bytes(const uint8_t *data, size_t length,
                           const char *needle, size_t needle_length)
{
    if (!data || !needle || needle_length == 0U || length < needle_length) return NULL;
    for (size_t i = 0; i + needle_length <= length; i++) {
        if (memcmp(data + i, needle, needle_length) == 0) return (uint8_t *)(data + i);
    }
    return NULL;
}

static int dechunk_body(const uint8_t *data, size_t length,
                        uint8_t **out, size_t *out_length)
{
    byte_buffer body = {0};
    size_t offset = 0;
    while (offset < length) {
        const uint8_t *line_end = find_bytes(data + offset, length - offset, "\r\n", 2);
        if (!line_end) break;
        size_t chunk_size = 0;
        const size_t digits = (size_t)(line_end - (data + offset));
        for (size_t i = 0; i < digits; i++) {
            const int ch = data[offset + i];
            int value = -1;
            if (ch >= '0' && ch <= '9') value = ch - '0';
            else if (ch >= 'a' && ch <= 'f') value = ch - 'a' + 10;
            else if (ch >= 'A' && ch <= 'F') value = ch - 'A' + 10;
            if (value < 0) break;
            chunk_size = chunk_size * 16U + (size_t)value;
        }
        offset = (size_t)(line_end - data) + 2U;
        if (chunk_size == 0U) break;
        if (offset + chunk_size > length) break;
        if (buffer_append(&body, data + offset, chunk_size) != 0) {
            buffer_clear(&body);
            return -1;
        }
        offset += chunk_size;
        if (offset + 2U <= length) offset += 2U;
    }
    *out = body.data;
    *out_length = body.length;
    return 0;
}

static int parse_origin_response(const uint8_t *raw, size_t raw_length, h2_response *response)
{
    uint8_t *header_end = find_bytes(raw, raw_length, "\r\n\r\n", 4);
    if (!header_end) return -1;
    const size_t header_length = (size_t)(header_end - raw);
    const uint8_t *cursor = raw;
    const uint8_t *end = raw + header_length;

    const uint8_t *line_end = find_bytes(cursor, (size_t)(end - cursor), "\r\n", 2);
    if (!line_end) return -1;
    if (line_end - cursor < 12 || memcmp(cursor, "HTTP/", 5) != 0) return -1;
    const uint8_t *space = memchr(cursor, ' ', (size_t)(line_end - cursor));
    if (!space) return -1;
    response->status = atoi((const char *)space + 1);
    cursor = line_end + 2;

    while (cursor < end) {
        line_end = find_bytes(cursor, (size_t)(end - cursor), "\r\n", 2);
        if (!line_end) break;
        if (line_end == cursor) break;
        const uint8_t *colon = memchr(cursor, ':', (size_t)(line_end - cursor));
        if (colon) {
            const char *name = (const char *)cursor;
            const size_t name_length = (size_t)(colon - cursor);
            const char *value = (const char *)colon + 1;
            size_t value_length = (size_t)(line_end - colon - 1);
            while (value_length > 0U && (*value == ' ' || *value == '\t')) {
                value++;
                value_length--;
            }
            while (value_length > 0U &&
                   (value[value_length - 1U] == ' ' || value[value_length - 1U] == '\t')) {
                value_length--;
            }
            response_add_header(response, name, name_length, value, value_length);
        }
        cursor = line_end + 2;
    }

    const uint8_t *body = header_end + 4;
    const size_t body_length = raw_length - (size_t)(body - raw);
    const char *transfer = response_header(response, "transfer-encoding");
    const char *content_length = response_header(response, "content-length");
    if (transfer && strcasestr(transfer, "chunked")) {
        if (dechunk_body(body, body_length, &response->body,
                         &response->body_length) != 0) return -1;
    } else if (content_length) {
        const size_t expected = (size_t)strtoul(content_length, NULL, 10);
        const size_t amount = expected < body_length ? expected : body_length;
        response->body = malloc(amount ? amount : 1U);
        if (!response->body) return -1;
        memcpy(response->body, body, amount);
        response->body_length = amount;
    } else {
        response->body = malloc(body_length ? body_length : 1U);
        if (!response->body) return -1;
        memcpy(response->body, body, body_length);
        response->body_length = body_length;
    }
    return 0;
}

static int read_all(int fd, byte_buffer *buffer)
{
    uint8_t chunk[8192];
    for (;;) {
        const ssize_t got = read(fd, chunk, sizeof(chunk));
        if (got == 0) return 0;
        if (got < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (buffer->length + (size_t)got > H2_MAX_RESPONSE) return -1;
        if (buffer_append(buffer, chunk, (size_t)got) != 0) return -1;
    }
}

static int write_all(int fd, const uint8_t *data, size_t length)
{
    size_t offset = 0;
    while (offset < length) {
        const ssize_t written = write(fd, data + offset, length - offset);
        if (written < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        offset += (size_t)written;
    }
    return 0;
}

static int origin_exchange(h2_server *server, h2_stream *stream, h2_response *response)
{
    byte_buffer request = {0};
    const char *method = stream->method[0] ? stream->method : "GET";
    const char *path = stream->path[0] ? stream->path : "/";
    if (buffer_printf(&request, "%s %s HTTP/1.1\r\n", method, path) != 0) {
        buffer_clear(&request);
        return -1;
    }
    if (stream->authority[0]) {
        if (buffer_printf(&request, "Host: %s\r\n", stream->authority) != 0) {
            buffer_clear(&request);
            return -1;
        }
    }
    const char *serialized = header_value(stream, "cf-cloudflared-request-headers");
    if (serialized) {
        if (append_decoded_request_headers(&request, serialized) != 0) {
            buffer_clear(&request);
            return -1;
        }
    } else {
        for (size_t i = 0; i < stream->header_count; i++) {
            const char *name = stream->headers[i].name;
            if (name[0] == ':' || strncasecmp(name, "cf-", 3) == 0 ||
                strcasecmp(name, "host") == 0 || hop_by_hop_header(name)) {
                continue;
            }
            if (buffer_printf(&request, "%s: %s\r\n", name, stream->headers[i].value) != 0) {
                buffer_clear(&request);
                return -1;
            }
        }
    }
    if (buffer_append(&request, "Connection: close\r\n\r\n", 21) != 0 ||
        (stream->body_length > 0U &&
         buffer_append(&request, stream->body, stream->body_length) != 0)) {
        buffer_clear(&request);
        return -1;
    }

    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        buffer_clear(&request);
        return -1;
    }
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)server->origin_port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    struct timeval timeout = {.tv_sec = 15, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(fd);
        buffer_clear(&request);
        return -1;
    }
    int result = write_all(fd, request.data, request.length);
    buffer_clear(&request);
    if (result != 0) {
        close(fd);
        return -1;
    }
    byte_buffer raw = {0};
    result = read_all(fd, &raw);
    close(fd);
    if (result != 0 || raw.length == 0U) {
        buffer_clear(&raw);
        return -1;
    }
    result = parse_origin_response(raw.data, raw.length, response);
    buffer_clear(&raw);
    return result;
}

static int submit_http_response(h2_server *server, h2_stream *stream,
                                const h2_response *response,
                                const char *content_length_override)
{
    char status[8];
    snprintf(status, sizeof(status), "%d", response->status);
    byte_buffer serialized = {0};
    bool first = true;
    for (size_t i = 0; i < response->header_count; i++) {
        const char *name = response->headers[i].name;
        if (hop_by_hop_header(name)) continue;
        if (append_serialized_header(&serialized, &first, name,
                                     response->headers[i].value) != 0) {
            buffer_clear(&serialized);
            return -1;
        }
    }

    char content_length[32];
    snprintf(content_length, sizeof(content_length), "%s",
             content_length_override ? content_length_override : "");
    if (!content_length_override) {
        snprintf(content_length, sizeof(content_length), "%zu", response->body_length);
    }
    nghttp2_nv headers[4];
    size_t header_count = 0;
    headers[header_count++] = (nghttp2_nv){
        .name = (uint8_t *)":status",
        .value = (uint8_t *)status,
        .namelen = 7,
        .valuelen = strlen(status),
        .flags = NGHTTP2_NV_FLAG_NONE,
    };
    headers[header_count++] = (nghttp2_nv){
        .name = (uint8_t *)"cf-cloudflared-response-headers",
        .value = serialized.data ? serialized.data : (uint8_t *)"",
        .namelen = strlen("cf-cloudflared-response-headers"),
        .valuelen = serialized.length,
        .flags = NGHTTP2_NV_FLAG_NONE,
    };
    headers[header_count++] = (nghttp2_nv){
        .name = (uint8_t *)"cf-cloudflared-response-meta",
        .value = (uint8_t *)"{\"src\":\"origin\"}",
        .namelen = strlen("cf-cloudflared-response-meta"),
        .valuelen = strlen("{\"src\":\"origin\"}"),
        .flags = NGHTTP2_NV_FLAG_NONE,
    };
    headers[header_count++] = (nghttp2_nv){
        .name = (uint8_t *)"content-length",
        .value = (uint8_t *)content_length,
        .namelen = strlen("content-length"),
        .valuelen = strlen(content_length),
        .flags = NGHTTP2_NV_FLAG_NONE,
    };

    free(stream->response);
    stream->response = NULL;
    stream->response_length = 0;
    stream->response_offset = 0;
    if (response->body_length > 0U) {
        stream->response = malloc(response->body_length);
        if (!stream->response) {
            buffer_clear(&serialized);
            return -1;
        }
        memcpy(stream->response, response->body, response->body_length);
        stream->response_length = response->body_length;
    }
    nghttp2_data_provider provider;
    provider.source.ptr = stream;
    provider.read_callback = response_data_read;
    const int result = nghttp2_submit_response(server->session, stream->id,
                                               headers, header_count, &provider);
    buffer_clear(&serialized);
    if (result != 0) {
        log_message(server, "submit response failed: %s", nghttp2_strerror(result));
        return -1;
    }
    stream->responded = true;
    return 0;
}

static int submit_error_response(h2_server *server, h2_stream *stream, int status)
{
    const char *body_text = status == 502 ? "origin unavailable\n" : "error\n";
    h2_response response;
    memset(&response, 0, sizeof(response));
    response.status = status;
    response_add_header(&response, "content-type", 12, "text/plain", 10);
    response.body = malloc(strlen(body_text));
    if (!response.body) return -1;
    memcpy(response.body, body_text, strlen(body_text));
    response.body_length = strlen(body_text);
    const int result = submit_http_response(server, stream, &response, NULL);
    response_free(&response);
    return result;
}

static void process_http_stream(h2_server *server, h2_stream *stream)
{
    if (!server || !stream || stream->responded || stream->type == 1) return;
    if (stream->type == 3) {
        submit_error_response(server, stream, 501);
        return;
    }
    h2_response response;
    memset(&response, 0, sizeof(response));
    if (origin_exchange(server, stream, &response) != 0) {
        response_free(&response);
        submit_error_response(server, stream, 502);
        return;
    }
    if (strcasecmp(stream->method, "HEAD") == 0) {
        const char *length = response_header(&response, "content-length");
        char *saved = length ? strdup(length) : NULL;
        response.body_length = 0;
        if (submit_http_response(server, stream, &response, saved) != 0) {
            submit_error_response(server, stream, 502);
        }
        free(saved);
    } else if (submit_http_response(server, stream, &response, NULL) != 0) {
        submit_error_response(server, stream, 502);
    }
    response_free(&response);
}

static int handle_rpc_message(h2_server *server)
{
    while (server->rpc_in_length >= 8U) {
        const uint32_t segments = read_u32(server->rpc_in) + 1U;
        if (segments == 0U || segments > 16U) {
            log_message(server, "invalid capnp segment count");
            return -1;
        }
        const size_t table = 4U * (1U + segments);
        if (server->rpc_in_length < table) return 0;
        uint64_t total = table;
        for (uint32_t i = 0; i < segments; i++) {
            total += (uint64_t)read_u32(server->rpc_in + 4U + 4U * i) * 8U;
        }
        if (total > H2_MAX_RPC || total > server->rpc_in_length) return 0;

        rpc_outcome outcome;
        const int result = rpc_handle_message(server->rpc_in, (size_t)total,
                                              &server->registration, &outcome);
        if (result != 0 || server->registration.error[0] != 0) {
            log_message(server, "rpc error: %s", server->registration.error);
            return -1;
        }
        if (outcome.action == RPC_ACTION_REGISTER) {
            uint8_t message[16384];
            size_t length = 0;
            if (rpc_build_register(message, sizeof(message), &length,
                                   &server->credentials, 0, server->client_id,
                                   "2026.12.0", "solaros_spike") != 0) {
                return -1;
            }
            if (control_enqueue(server, message, length) != 0) return -1;
        } else if (outcome.action == RPC_ACTION_RETURN_BOOTSTRAP) {
            uint8_t response[1024];
            size_t length = 0;
            if (rpc_build_return_bootstrap(response, sizeof(response), &length,
                                           outcome.question_id) == 0) {
                (void)control_enqueue(server, response, length);
            }
        } else if (outcome.action == RPC_ACTION_RETURN_UNIMPLEMENTED) {
            uint8_t response[1024];
            size_t length = 0;
            if (rpc_build_return_exception(response, sizeof(response), &length,
                                           outcome.question_id, "unimplemented") == 0) {
                (void)control_enqueue(server, response, length);
            }
        }
        if (server->registration.registered && !server->registered) {
            server->registered = true;
            char uuid[40];
            util_hex(server->registration.uuid, 16, uuid, sizeof(uuid));
            fprintf(stderr, "registered with edge: uuid=%s location=%s remote=%s\n",
                    uuid, server->registration.location,
                    server->registration.remotely_managed ? "yes" : "no");
        }
        memmove(server->rpc_in, server->rpc_in + total,
                server->rpc_in_length - (size_t)total);
        server->rpc_in_length -= (size_t)total;
    }
    return 0;
}

static int feed_control(h2_server *server, const uint8_t *data, size_t length)
{
    if (length > H2_MAX_RPC - server->rpc_in_length) {
        log_message(server, "control stream overflow");
        return -1;
    }
    memcpy(server->rpc_in + server->rpc_in_length, data, length);
    server->rpc_in_length += length;
    return handle_rpc_message(server);
}

static void start_control_stream(h2_server *server, h2_stream *stream)
{
    server->control_stream = stream->id;
    log_message(server, "control stream %d opened", stream->id);
    if (submit_control_response(server, stream->id) != 0) {
        server->shutdown = true;
        return;
    }
    if (!server->bootstrap_sent) {
        uint8_t message[1024];
        size_t length = 0;
        if (rpc_build_bootstrap(message, sizeof(message), &length) == 0) {
            if (control_enqueue(server, message, length) != 0) {
                server->shutdown = true;
                return;
            }
            server->bootstrap_sent = true;
        }
    }
}

static ssize_t send_callback(nghttp2_session *session, const uint8_t *data,
                             size_t length, int flags, void *user_data)
{
    (void)session;
    (void)flags;
    h2_server *server = user_data;
    const ssize_t written = tls_write(server->tls, data, length);
    if (written < 0) return NGHTTP2_ERR_CALLBACK_FAILURE;
    return written;
}

static int on_begin_headers(nghttp2_session *session, const nghttp2_frame *frame,
                            void *user_data)
{
    (void)session;
    h2_server *server = user_data;
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    if (frame->headers.cat != NGHTTP2_HCAT_REQUEST) return 0;
    if (!create_stream(server, frame->hd.stream_id)) return NGHTTP2_ERR_CALLBACK_FAILURE;
    return 0;
}

static int on_header(nghttp2_session *session, const nghttp2_frame *frame,
                     const uint8_t *name, size_t name_length,
                     const uint8_t *value, size_t value_length,
                     uint8_t flags, void *user_data)
{
    (void)session;
    (void)flags;
    h2_server *server = user_data;
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    h2_stream *stream = find_stream(server, frame->hd.stream_id);
    if (!stream) return 0;

    if (stream_add_header(stream, name, name_length, value, value_length) != 0) {
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    if (name_length == 7U && memcmp(name, ":method", 7) == 0) {
        const size_t amount = value_length < sizeof(stream->method) - 1U
                                  ? value_length : sizeof(stream->method) - 1U;
        memcpy(stream->method, value, amount);
        stream->method[amount] = 0;
    } else if (name_length == 5U && memcmp(name, ":path", 5) == 0) {
        const size_t amount = value_length < sizeof(stream->path) - 1U
                                  ? value_length : sizeof(stream->path) - 1U;
        memcpy(stream->path, value, amount);
        stream->path[amount] = 0;
    } else if (name_length == 10U && memcmp(name, ":authority", 10) == 0) {
        const size_t amount = value_length < sizeof(stream->authority) - 1U
                                  ? value_length : sizeof(stream->authority) - 1U;
        memcpy(stream->authority, value, amount);
        stream->authority[amount] = 0;
    } else if (name_length == strlen("cf-cloudflared-proxy-connection-upgrade") &&
               strncasecmp((const char *)name,
                           "cf-cloudflared-proxy-connection-upgrade", name_length) == 0) {
        if (value_length == strlen("control-stream") &&
            strncasecmp((const char *)value, "control-stream", value_length) == 0) {
            stream->type = 1;
        } else if (value_length == strlen("update-configuration") &&
                   strncasecmp((const char *)value, "update-configuration", value_length) == 0) {
            stream->type = 2;
        } else if (value_length == strlen("websocket") &&
                   strncasecmp((const char *)value, "websocket", value_length) == 0) {
            stream->type = 3;
        }
    }
    return 0;
}

static int on_data_chunk_recv(nghttp2_session *session, uint8_t flags,
                              int32_t stream_id, const uint8_t *data,
                              size_t length, void *user_data)
{
    (void)session;
    (void)flags;
    h2_server *server = user_data;
    h2_stream *stream = find_stream(server, stream_id);
    if (!stream) return 0;
    if (stream->type == 1) {
        if (feed_control(server, data, length) != 0) {
            server->shutdown = true;
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        return 0;
    }
    if (stream_append_body(stream, data, length) != 0) {
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static int on_frame_recv(nghttp2_session *session, const nghttp2_frame *frame,
                         void *user_data)
{
    (void)session;
    h2_server *server = user_data;
    if (frame->hd.type == NGHTTP2_GOAWAY) {
        log_message(server, "edge sent GOAWAY");
        server->shutdown = true;
        return 0;
    }
    if (frame->hd.type == NGHTTP2_HEADERS) {
        h2_stream *stream = find_stream(server, frame->hd.stream_id);
        if (!stream) return 0;
        stream->headers_complete = true;
        if (stream->type == 1 && !server->control_response_started) {
            start_control_stream(server, stream);
        }
        if ((frame->hd.flags & NGHTTP2_FLAG_END_STREAM) && stream->type != 1) {
            stream->end_stream = true;
            process_http_stream(server, stream);
        }
    } else if (frame->hd.type == NGHTTP2_DATA) {
        h2_stream *stream = find_stream(server, frame->hd.stream_id);
        if (stream && (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) && stream->type != 1) {
            stream->end_stream = true;
            process_http_stream(server, stream);
        }
    }
    return 0;
}

static int on_stream_close(nghttp2_session *session, int32_t stream_id,
                           uint32_t error_code, void *user_data)
{
    (void)session;
    (void)error_code;
    h2_server *server = user_data;
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        if (server->streams[i] && server->streams[i]->id == stream_id) {
            if (stream_id == server->control_stream) {
                log_message(server, "control stream closed");
                server->shutdown = true;
            }
            stream_free(server->streams[i]);
            server->streams[i] = NULL;
            break;
        }
    }
    return 0;
}

h2_server *h2_server_new(tls_connection *tls, int origin_port,
                         const rpc_credentials *credentials, bool verbose,
                         char *error, size_t error_capacity)
{
    if (!tls || !credentials || origin_port <= 0 || origin_port > 65535) {
        if (error && error_capacity) snprintf(error, error_capacity, "invalid server input");
        return NULL;
    }
    h2_server *server = calloc(1, sizeof(*server));
    if (!server) {
        if (error && error_capacity) snprintf(error, error_capacity, "out of memory");
        return NULL;
    }
    server->tls = tls;
    server->origin_port = origin_port;
    server->verbose = verbose;
    server->control_stream = -1;
    server->credentials = *credentials;
    util_random_bytes(server->client_id, sizeof(server->client_id));

    nghttp2_session_callbacks *callbacks = NULL;
    if (nghttp2_session_callbacks_new(&callbacks) != 0) {
        if (error && error_capacity) snprintf(error, error_capacity, "nghttp2 callbacks");
        free(server);
        return NULL;
    }
    nghttp2_session_callbacks_set_send_callback(callbacks, send_callback);
    nghttp2_session_callbacks_set_on_begin_headers_callback(callbacks, on_begin_headers);
    nghttp2_session_callbacks_set_on_header_callback(callbacks, on_header);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, on_data_chunk_recv);
    nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, on_frame_recv);
    nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, on_stream_close);
    if (nghttp2_session_server_new(&server->session, callbacks, server) != 0) {
        if (error && error_capacity) snprintf(error, error_capacity, "nghttp2 session");
        nghttp2_session_callbacks_del(callbacks);
        free(server);
        return NULL;
    }
    nghttp2_session_callbacks_del(callbacks);

    const nghttp2_settings_entry settings[] = {
        {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 100},
        {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 1024U * 1024U},
        {NGHTTP2_SETTINGS_MAX_FRAME_SIZE, 16384},
    };
    if (nghttp2_submit_settings(server->session, NGHTTP2_FLAG_NONE,
                                settings, sizeof(settings) / sizeof(settings[0])) != 0) {
        if (error && error_capacity) snprintf(error, error_capacity, "nghttp2 settings");
        h2_server_free(server);
        return NULL;
    }
    return server;
}

int h2_server_run(h2_server *server)
{
    if (!server) return -1;
    int result = 0;
    while (!server->shutdown) {
        const int sent = nghttp2_session_send(server->session);
        if (sent != 0) {
            log_message(server, "nghttp2 send: %s", nghttp2_strerror(sent));
            result = -1;
            break;
        }
        struct pollfd descriptor = {
            .fd = server->tls->fd,
            .events = POLLIN,
            .revents = 0,
        };
        const int ready = poll(&descriptor, 1, 1000);
        if (ready < 0) {
            if (errno == EINTR) continue;
            result = -1;
            break;
        }
        if (ready == 0) continue;
        if ((descriptor.revents & POLLIN) == 0) {
            if (descriptor.revents & (POLLHUP | POLLERR)) break;
            continue;
        }
        uint8_t buffer[16384];
        const ssize_t received = tls_read(server->tls, buffer, sizeof(buffer));
        if (received <= 0) {
            if (received < 0) log_message(server, "TLS read failed");
            break;
        }
        const ssize_t consumed = nghttp2_session_mem_recv(server->session, buffer,
                                                          (size_t)received);
        if (consumed < 0) {
            log_message(server, "nghttp2 recv: %s", nghttp2_strerror((int)consumed));
            result = -1;
            break;
        }
    }
    return result;
}

void h2_server_free(h2_server *server)
{
    if (!server) return;
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        if (server->streams[i]) stream_free(server->streams[i]);
    }
    if (server->session) nghttp2_session_del(server->session);
    free(server->control_out);
    free(server);
}
