#include "http1.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "util.h"

#define HTTP1_MAX_REQUEST 16384
#define HTTP1_MAX_RESPONSE (256U * 1024U)
#define HTTP1_SERIALIZED_MAX 4096

static char request_buffer[HTTP1_MAX_REQUEST];
static char serialized_buffer[HTTP1_SERIALIZED_MAX];
static const char *last_error;
static char header_copy[4096];
static char encoded_name_buffer[256];
static char encoded_value_buffer[2048];

static bool contains_case_insensitive(const char *text, const char *needle)
{
    const size_t length = strlen(needle);
    for (; *text; text++) {
        if (strncasecmp(text, needle, length) == 0) return true;
    }
    return false;
}

static bool hop_by_hop(const char *name)
{
    return strcasecmp(name, "connection") == 0 ||
           strcasecmp(name, "keep-alive") == 0 ||
           strcasecmp(name, "proxy-connection") == 0 ||
           strcasecmp(name, "transfer-encoding") == 0 ||
           strcasecmp(name, "upgrade") == 0 ||
           strcasecmp(name, "te") == 0 ||
           strcasecmp(name, "trailer") == 0;
}

static int append(char *buffer, size_t capacity, size_t *length, const char *text)
{
    const size_t amount = strlen(text);
    if (*length + amount >= capacity) return -1;
    memcpy(buffer + *length, text, amount);
    *length += amount;
    buffer[*length] = 0;
    return 0;
}

static int append_header(char *buffer, size_t capacity, size_t *length,
                         const char *name, const char *value)
{
    if (hop_by_hop(name)) return 0;
    if (*length + strlen(name) + strlen(value) + 4U >= capacity) return -1;
    memcpy(buffer + *length, name, strlen(name));
    *length += strlen(name);
    buffer[(*length)++] = ':';
    buffer[(*length)++] = ' ';
    memcpy(buffer + *length, value, strlen(value));
    *length += strlen(value);
    buffer[(*length)++] = '\r';
    buffer[(*length)++] = '\n';
    buffer[*length] = 0;
    return 0;
}

static int append_serialized(char *buffer, size_t capacity, size_t *length,
                             bool *first, const char *name, const char *value)
{
    if (hop_by_hop(name)) return 0;
    const size_t name_length = strlen(name);
    const size_t value_length = strlen(value);
    if (!util_base64_encode_nopad((const uint8_t *)name, name_length,
                                  encoded_name_buffer, sizeof(encoded_name_buffer)) ||
        !util_base64_encode_nopad((const uint8_t *)value, value_length,
                                  encoded_value_buffer, sizeof(encoded_value_buffer))) {
        return -1;
    }
    const size_t encoded_name_length = strlen(encoded_name_buffer);
    const size_t encoded_value_length = strlen(encoded_value_buffer);
    if (*length + encoded_name_length + encoded_value_length + 2U >= capacity) return -1;
    if (!*first) buffer[(*length)++] = ';';
    *first = false;
    memcpy(buffer + *length, encoded_name_buffer, encoded_name_length);
    *length += encoded_name_length;
    buffer[(*length)++] = ':';
    memcpy(buffer + *length, encoded_value_buffer, encoded_value_length);
    *length += encoded_value_length;
    buffer[*length] = 0;
    return 0;
}

static bool forward_request_header(const char *name)
{
    static const char *const allowed[] = {
        "accept", "accept-language", "authorization", "cache-control",
        "content-type", "cookie", "if-modified-since", "if-none-match",
        "if-range", "origin", "pragma", "range", "referer", "user-agent",
    };
    for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
        if (strcasecmp(name, allowed[i]) == 0) return true;
    }
    return false;
}

static int append_decoded_request_headers(char *buffer, size_t capacity, size_t *length,
                                          const char *serialized)
{
    if (strlen(serialized) >= sizeof(header_copy)) return -1;
    strcpy(header_copy, serialized);
    char *save = NULL;
    for (char *pair = strtok_r(header_copy, ";", &save); pair; pair = strtok_r(NULL, ";", &save)) {
        char *colon = strchr(pair, ':');
        if (!colon) continue;
        *colon = 0;
        uint8_t name[256];
        uint8_t value[2048];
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
        if (name_length == 0U || !forward_request_header((const char *)name)) continue;
        if (append_header(buffer, capacity, length, (const char *)name,
                          (const char *)value) != 0) {
            return -1;
        }
    }
    return 0;
}

static const char *find_header(const h2_request *request, const char *name)
{
    for (size_t i = 0; i < request->headers->count; i++) {
        if (strcasecmp(request->headers->fields[i].name, name) == 0) {
            return request->headers->fields[i].value;
        }
    }
    return NULL;
}

static int read_response(http1_io const *io, uint32_t handle, char *buffer, size_t capacity,
                         size_t *length)
{
    *length = 0;
    while (*length + 1U < capacity) {
        const int received = io->receive(io->user, handle, buffer + *length,
                                         capacity - 1U - *length);
        if (received < 0) return -1;
        if (received == 0) break;
        *length += (size_t)received;
        if (*length >= HTTP1_MAX_RESPONSE) return -1;
    }
    buffer[*length] = 0;
    return 0;
}

static int parse_status(const char *response, size_t length)
{
    if (length < 12U || strncmp(response, "HTTP/", 5) != 0) return -1;
    const char *space = strchr(response, ' ');
    if (!space) return -1;
    return atoi(space + 1);
}

static int dechunk(const char *data, size_t length, uint8_t *output, size_t capacity,
                   size_t *output_length)
{
    size_t offset = 0;
    size_t produced = 0;
    while (offset < length) {
        const char *line_end = strstr(data + offset, "\r\n");
        if (!line_end) break;
        size_t chunk_size = 0;
        for (const char *cursor = data + offset; cursor < line_end; cursor++) {
            int value = -1;
            if (*cursor >= '0' && *cursor <= '9') value = *cursor - '0';
            else if (*cursor >= 'a' && *cursor <= 'f') value = *cursor - 'a' + 10;
            else if (*cursor >= 'A' && *cursor <= 'F') value = *cursor - 'A' + 10;
            if (value < 0) break;
            chunk_size = chunk_size * 16U + (size_t)value;
        }
        offset = (size_t)(line_end - data) + 2U;
        if (chunk_size == 0U) break;
        if (offset + chunk_size > length || produced + chunk_size > capacity) return -1;
        memcpy(output + produced, data + offset, chunk_size);
        produced += chunk_size;
        offset += chunk_size;
        if (offset + 2U <= length) offset += 2U;
    }
    *output_length = produced;
    return 0;
}

const char *http1_last_error(void)
{
    return last_error ? last_error : "unknown";
}

int http1_fetch(const http1_io *io, uint16_t port, const h2_request *request,
                const uint8_t *body, size_t body_length,
                tunnel_origin_response *response)
{
    last_error = NULL;
    if (!io || !request || !response || !io->connect || !io->send ||
        !io->receive || !io->close || !io->alloc) {
        last_error = "io";
        return -1;
    }
    char *out = request_buffer;
    size_t length = 0;
    out[0] = 0;
    if (append(out, HTTP1_MAX_REQUEST, &length, request->method) != 0 ||
        append(out, HTTP1_MAX_REQUEST, &length, " ") != 0 ||
        append(out, HTTP1_MAX_REQUEST, &length, request->path) != 0 ||
        append(out, HTTP1_MAX_REQUEST, &length, " HTTP/1.1\r\n") != 0) {
        return -1;
    }
    if (request->authority[0]) {
        if (append(out, HTTP1_MAX_REQUEST, &length, "Host: ") != 0 ||
            append(out, HTTP1_MAX_REQUEST, &length, request->authority) != 0 ||
            append(out, HTTP1_MAX_REQUEST, &length, "\r\n") != 0) {
            return -1;
        }
    }
    const char *serialized = find_header(request, "cf-cloudflared-request-headers");
    if (serialized) {
        if (append_decoded_request_headers(out, HTTP1_MAX_REQUEST, &length, serialized) != 0) {
            return -1;
        }
    } else {
        for (size_t i = 0; i < request->headers->count; i++) {
            const char *name = request->headers->fields[i].name;
            if (name[0] == ':' || !forward_request_header(name)) {
                continue;
            }
            if (append_header(out, HTTP1_MAX_REQUEST, &length, name,
                              request->headers->fields[i].value) != 0) {
                return -1;
            }
        }
    }
    if (body_length > 0U) {
        char content_length[32];
        const int written = snprintf(content_length, sizeof(content_length),
                                     "Content-Length: %zu\r\n", body_length);
        if (written <= 0 || append(out, HTTP1_MAX_REQUEST, &length, content_length) != 0) {
            return -1;
        }
    }
    if (append(out, HTTP1_MAX_REQUEST, &length, "Connection: close\r\n\r\n") != 0) return -1;
    if (body_length > 0U && length + body_length >= HTTP1_MAX_REQUEST) return -1;
    if (body_length > 0U) {
        memcpy(out + length, body, body_length);
        length += body_length;
    }

    uint32_t handle = 0;
    if (io->connect(io->user, "127.0.0.1", port, &handle) != 0) {
        last_error = "connect";
        return -1;
    }
    int result = io->send(io->user, handle, out, length);
    if (result != 0) {
        io->close(io->user, handle);
        last_error = "send";
        return -1;
    }
    char *raw = NULL;
    if (io->alloc == NULL) {
        io->close(io->user, handle);
        return -1;
    }
    raw = io->alloc(io->user, HTTP1_MAX_RESPONSE);
    if (!raw) {
        io->close(io->user, handle);
        last_error = "alloc";
        return -1;
    }
    size_t raw_length = 0;
    result = read_response(io, handle, raw, HTTP1_MAX_RESPONSE, &raw_length);
    io->close(io->user, handle);
    if (result != 0) {
        if (io->free) io->free(io->user, raw);
        last_error = "read";
        return -1;
    }
    char *header_end = strstr(raw, "\r\n\r\n");
    if (!header_end) {
        if (io->free) io->free(io->user, raw);
        last_error = "header";
        return -1;
    }
    const int status = parse_status(raw, raw_length);
    if (status < 100 || status > 599) {
        if (io->free) io->free(io->user, raw);
        last_error = "status";
        return -1;
    }
    *header_end = 0;
    const char *body_start = header_end + 4;
    const size_t body_bytes = raw_length - (size_t)(body_start - raw);

    bool chunked = false;
    size_t content_length_value = 0;
    bool has_content_length = false;
    char *serialized_headers = serialized_buffer;
    size_t serialized_length = 0;
    serialized_headers[0] = 0;
    bool first = true;
    char *line = strstr(raw, "\r\n");
    if (!line) {
        if (io->free) io->free(io->user, raw);
        return -1;
    }
    line += 2;
    while (*line) {
        char *end = strstr(line, "\r\n");
        const bool final_line = end == NULL;
        if (final_line) end = line + strlen(line);
        *end = 0;
        if (strncasecmp(line, "Transfer-Encoding:", 18) == 0 &&
            contains_case_insensitive(line + 18, "chunked")) {
            chunked = true;
        } else if (strncasecmp(line, "Content-Length:", 15) == 0) {
            content_length_value = (size_t)strtoul(line + 15, NULL, 10);
            has_content_length = true;
        }
        const char *colon = strchr(line, ':');
        if (colon) {
            *((char *)colon) = 0;
            const char *name = line;
            const char *value = colon + 1;
            while (*value == ' ' || *value == '\t') value++;
            if (append_serialized(serialized_headers, HTTP1_SERIALIZED_MAX,
                                  &serialized_length, &first, name, value) != 0) {
                if (io->free) io->free(io->user, raw);
                return -1;
            }
        }
        if (final_line) break;
        line = end + 2;
    }
    response->status = status;
    memcpy(response->serialized_headers, serialized_headers,
           serialized_length + 1U);
    response->serialized_length = serialized_length;

    uint8_t *body_copy = NULL;
    size_t body_copy_length = 0;
    if (chunked) {
        body_copy = io->alloc(io->user, body_bytes ? body_bytes : 1U);
        if (!body_copy) {
            if (io->free) io->free(io->user, raw);
            return -1;
        }
        if (dechunk(body_start, body_bytes, body_copy, body_bytes,
                    &body_copy_length) != 0) {
            io->free(io->user, body_copy);
            io->free(io->user, raw);
            last_error = "dechunk";
            return -1;
        }
    } else {
        body_copy_length = has_content_length && content_length_value < body_bytes
                               ? content_length_value : body_bytes;
        body_copy = io->alloc(io->user, body_copy_length ? body_copy_length : 1U);
        if (!body_copy) {
            if (io->free) io->free(io->user, raw);
            return -1;
        }
        memcpy(body_copy, body_start, body_copy_length);
    }
    response->body = body_copy;
    response->body_length = body_copy_length;
    if (has_content_length) {
        snprintf(response->content_length, sizeof(response->content_length), "%zu",
                 content_length_value);
    } else {
        snprintf(response->content_length, sizeof(response->content_length), "%zu",
                 body_copy_length);
    }
    if (io->free) io->free(io->user, raw);
    return 0;
}

struct http1_stream {
    const http1_io *io;
    uint32_t handle;
    bool chunked;
    bool has_length;
    bool no_body;
    bool done;
    bool request_open;
    size_t remaining;
    uint8_t in[2048];
    size_t in_length;
    size_t in_offset;
    char header[8192];
    size_t chunk_remaining;
    uint8_t chunk_state;
    size_t trailer_line;
};

static int stream_receive(http1_stream *stream, void *data, size_t capacity)
{
    if (capacity == 0U) return 0;
    if (stream->in_offset < stream->in_length) {
        size_t amount = stream->in_length - stream->in_offset;
        if (amount > capacity) amount = capacity;
        memcpy(data, stream->in + stream->in_offset, amount);
        stream->in_offset += amount;
        return (int)amount;
    }
    const int received = stream->io->receive(stream->io->user, stream->handle,
                                             stream->in, sizeof(stream->in));
    if (received <= 0) return received;
    stream->in_length = (size_t)received;
    stream->in_offset = 0;
    size_t amount = stream->in_length;
    if (amount > capacity) amount = capacity;
    memcpy(data, stream->in, amount);
    stream->in_offset = amount;
    return (int)amount;
}

static int stream_byte(http1_stream *stream, uint8_t *value)
{
    const int result = stream_receive(stream, value, 1);
    return result == 1 ? 0 : (result < 0 ? -1 : 1);
}

static int parse_stream_headers(http1_stream *stream, tunnel_origin_response *response)
{
    char *raw = stream->header;
    char *header_end = strstr(raw, "\r\n\r\n");
    if (!header_end) return -1;
    const int status = parse_status(raw, (size_t)(header_end - raw) + 4U);
    if (status < 100 || status > 599) return -1;
    *header_end = 0;
    const char *after = header_end + 4;
    const size_t extra = strlen(after);
    if (extra >= sizeof(stream->in)) return -1;
    if (extra > 0U) memcpy(stream->in, after, extra);
    stream->in_length = extra;
    stream->in_offset = 0;

    size_t content_length = 0;
    bool has_content_length = false;
    bool chunked = false;
    size_t serialized_length = 0;
    response->serialized_headers[0] = 0;
    bool first = true;
    char *line = strstr(raw, "\r\n");
    if (!line) return -1;
    line += 2;
    while (*line) {
        char *end = strstr(line, "\r\n");
        const bool final_line = end == NULL;
        if (final_line) end = line + strlen(line);
        *end = 0;
        if (strncasecmp(line, "Transfer-Encoding:", 18) == 0 &&
            contains_case_insensitive(line + 18, "chunked")) {
            chunked = true;
        } else if (strncasecmp(line, "Content-Length:", 15) == 0) {
            content_length = (size_t)strtoul(line + 15, NULL, 10);
            has_content_length = true;
        }
        const char *colon = strchr(line, ':');
        if (colon) {
            *((char *)colon) = 0;
            const char *name = line;
            const char *value = colon + 1;
            while (*value == ' ' || *value == '\t') value++;
            if (append_serialized(response->serialized_headers, HTTP1_SERIALIZED_MAX,
                                  &serialized_length, &first, name, value) != 0) {
                return -1;
            }
        }
        if (final_line) break;
        line = end + 2;
    }
    response->status = status;
    response->serialized_length = serialized_length;
    response->body = NULL;
    response->body_length = 0;
    response->content_length[0] = 0;
    if (has_content_length) {
        snprintf(response->content_length, sizeof(response->content_length), "%zu",
                 content_length);
    }
    stream->chunked = chunked;
    stream->has_length = has_content_length;
    stream->remaining = content_length;
    stream->no_body = status == 204 || status == 304;
    if (!stream->chunked && stream->has_length && stream->remaining == 0U) {
        stream->done = true;
    }
    return 0;
}

static int read_stream_headers(http1_stream *stream)
{
    size_t length = 0;
    while (length + 1U < sizeof(stream->header)) {
        const int received = stream->io->receive(stream->io->user, stream->handle,
                                                 stream->header + length, 1);
        if (received < 0) return -1;
        if (received == 0) {
            if (length == 0U) return -1;
            continue;
        }
        length++;
        stream->header[length] = 0;
        if (length >= 4U &&
            memcmp(stream->header + length - 4U, "\r\n\r\n", 4) == 0) {
            return 0;
        }
    }
    return -1;
}

http1_stream *http1_stream_open(const http1_io *io, uint16_t port,
                                const h2_request *request,
                                const uint8_t *body, size_t body_length,
                                tunnel_origin_response *response)
{
    last_error = NULL;
    if (!io || !io->connect || !io->send || !io->receive || !io->close ||
        !io->alloc || !io->free || !request || !response) {
        last_error = "io";
        return NULL;
    }
    http1_stream *stream = io->alloc(io->user, sizeof(*stream));
    if (!stream) {
        last_error = "alloc";
        return NULL;
    }
    memset(stream, 0, sizeof(*stream));
    stream->io = io;

    char *out = io->alloc(io->user, HTTP1_MAX_REQUEST);
    if (!out) {
        io->free(io->user, stream);
        last_error = "alloc";
        return NULL;
    }
    size_t length = 0;
    out[0] = 0;
    if (append(out, HTTP1_MAX_REQUEST, &length, request->method) != 0 ||
        append(out, HTTP1_MAX_REQUEST, &length, " ") != 0 ||
        append(out, HTTP1_MAX_REQUEST, &length, request->path) != 0 ||
        append(out, HTTP1_MAX_REQUEST, &length, " HTTP/1.1\r\n") != 0) {
        io->free(io->user, out);
        io->free(io->user, stream);
        last_error = "request";
        return NULL;
    }
    if (request->authority[0]) {
        if (append(out, HTTP1_MAX_REQUEST, &length, "Host: ") != 0 ||
            append(out, HTTP1_MAX_REQUEST, &length, request->authority) != 0 ||
            append(out, HTTP1_MAX_REQUEST, &length, "\r\n") != 0) {
            io->free(io->user, out);
            io->free(io->user, stream);
            last_error = "request";
            return NULL;
        }
    }
    const char *serialized = find_header(request, "cf-cloudflared-request-headers");
    if (serialized) {
        if (append_decoded_request_headers(out, HTTP1_MAX_REQUEST, &length, serialized) != 0) {
            io->free(io->user, out);
            io->free(io->user, stream);
            last_error = "request";
            return NULL;
        }
    } else {
        for (size_t i = 0; i < request->headers->count; i++) {
            const char *name = request->headers->fields[i].name;
            if (name[0] == ':' || !forward_request_header(name)) continue;
            if (append_header(out, HTTP1_MAX_REQUEST, &length, name,
                              request->headers->fields[i].value) != 0) {
                io->free(io->user, out);
                io->free(io->user, stream);
                last_error = "request";
                return NULL;
            }
        }
    }
    if (body_length > 0U) {
        char content_length[32];
        const int written = snprintf(content_length, sizeof(content_length),
                                     "Content-Length: %zu\r\n", body_length);
        if (written <= 0 || append(out, HTTP1_MAX_REQUEST, &length, content_length) != 0) {
            io->free(io->user, out);
            io->free(io->user, stream);
            last_error = "request";
            return NULL;
        }
    }
    if (append(out, HTTP1_MAX_REQUEST, &length, "Connection: close\r\n\r\n") != 0 ||
        (body_length > 0U && length + body_length >= HTTP1_MAX_REQUEST)) {
        io->free(io->user, out);
        io->free(io->user, stream);
        last_error = "request";
        return NULL;
    }
    if (body_length > 0U) {
        memcpy(out + length, body, body_length);
        length += body_length;
    }
    if (io->connect(io->user, "127.0.0.1", port, &stream->handle) != 0) {
        io->free(io->user, out);
        io->free(io->user, stream);
        last_error = "connect";
        return NULL;
    }
    const int sent = io->send(io->user, stream->handle, out, length);
    io->free(io->user, out);
    if (sent != 0) {
        io->close(io->user, stream->handle);
        io->free(io->user, stream);
        last_error = "send";
        return NULL;
    }
    if (read_stream_headers(stream) != 0 ||
        parse_stream_headers(stream, response) != 0) {
        io->close(io->user, stream->handle);
        io->free(io->user, stream);
        last_error = "header";
        return NULL;
    }
    if (strcmp(request->method, "HEAD") == 0) stream->no_body = true;
    return stream;
}

static int read_chunk_size(http1_stream *stream)
{
    size_t value = 0;
    bool digits = false;
    for (;;) {
        uint8_t byte = 0;
        const int result = stream_byte(stream, &byte);
        if (result < 0) return -1;
        if (result > 0) return 0;
        if (byte == '\r') {
            uint8_t lf = 0;
            if (stream_byte(stream, &lf) != 0 || lf != '\n') return -1;
            break;
        }
        if (byte == ';') {
            for (;;) {
                const int skipped = stream_byte(stream, &byte);
                if (skipped < 0) return -1;
                if (skipped > 0) return 0;
                if (byte == '\r') {
                    uint8_t lf = 0;
                    if (stream_byte(stream, &lf) != 0 || lf != '\n') return -1;
                    break;
                }
            }
            break;
        }
        int digit = -1;
        if (byte >= '0' && byte <= '9') digit = byte - '0';
        else if (byte >= 'a' && byte <= 'f') digit = byte - 'a' + 10;
        else if (byte >= 'A' && byte <= 'F') digit = byte - 'A' + 10;
        if (digit < 0) return -1;
        value = value * 16U + (size_t)digit;
        digits = true;
    }
    if (!digits || value > (1U << 30)) return -1;
    stream->chunk_remaining = value;
    stream->chunk_state = value == 0U ? 3U : 1U;
    return value == 0U ? 2 : 1;
}

int http1_stream_read(http1_stream *stream, void *data, size_t capacity,
                      size_t *length, bool *done)
{
    if (!stream || !length || !done) return -1;
    *length = 0;
    *done = stream->done;
    if (stream->done || capacity == 0U) return 0;
    if (stream->no_body) {
        stream->done = true;
        *done = true;
        return 0;
    }
    if (!stream->chunked && stream->has_length) {
        size_t want = stream->remaining;
        if (want > capacity) want = capacity;
        if (want == 0U) {
            stream->done = true;
            *done = true;
            return 0;
        }
        const int got = stream_receive(stream, data, want);
        if (got < 0) return -1;
        if (got == 0) return 0;
        stream->remaining -= (size_t)got;
        *length = (size_t)got;
        if (stream->remaining == 0U) {
            stream->done = true;
            *done = true;
        }
        return 0;
    }
    if (!stream->chunked) {
        const int got = stream_receive(stream, data, capacity);
        if (got < 0) return -1;
        if (got == 0) {
            stream->done = true;
            *done = true;
            return 0;
        }
        *length = (size_t)got;
        return 0;
    }
    for (;;) {
        if (stream->chunk_state == 0U) {
            const int result = read_chunk_size(stream);
            if (result < 0) return -1;
            if (result == 0) return 0;
            if (result == 2) {
                stream->chunk_state = 3U;
            }
        }
        if (stream->chunk_state == 1U) {
            size_t want = stream->chunk_remaining;
            if (want > capacity - *length) want = capacity - *length;
            const int got = stream_receive(stream, (uint8_t *)data + *length, want);
            if (got < 0) return -1;
            if (got == 0) return 0;
            *length += (size_t)got;
            stream->chunk_remaining -= (size_t)got;
            if (stream->chunk_remaining == 0U) stream->chunk_state = 2U;
            if (*length == capacity) return 0;
            continue;
        }
        if (stream->chunk_state == 2U) {
            uint8_t cr = 0, lf = 0;
            const int cr_result = stream_byte(stream, &cr);
            if (cr_result < 0) return -1;
            if (cr_result > 0) return 0;
            const int lf_result = stream_byte(stream, &lf);
            if (lf_result < 0) return -1;
            if (lf_result > 0) return 0;
            if (cr != '\r' || lf != '\n') return -1;
            stream->chunk_state = 0U;
            continue;
        }
        if (stream->chunk_state == 3U) {
            uint8_t byte = 0;
            const int result = stream_byte(stream, &byte);
            if (result < 0) return -1;
            if (result > 0) return 0;
            if (byte == '\r') {
                uint8_t lf = 0;
                if (stream_byte(stream, &lf) != 0) return -1;
                if (lf != '\n') return -1;
                if (stream->trailer_line == 0U) {
                    stream->done = true;
                    *done = true;
                    return 0;
                }
                stream->trailer_line = 0;
            } else {
                stream->trailer_line++;
            }
            continue;
        }
    }
}

void http1_stream_close(http1_stream *stream)
{
    if (!stream) return;
    if (stream->io && stream->io->close && stream->handle) {
        stream->io->close(stream->io->user, stream->handle);
    }
    if (stream->io && stream->io->free) stream->io->free(stream->io->user, stream);
}

http1_stream *http1_stream_open_upload(const http1_io *io, uint16_t port,
                                       const h2_request *request)
{
    last_error = NULL;
    if (!io || !io->connect || !io->send || !io->receive || !io->close ||
        !io->alloc || !io->free || !request) {
        last_error = "io";
        return NULL;
    }
    http1_stream *stream = io->alloc(io->user, sizeof(*stream));
    if (!stream) {
        last_error = "alloc";
        return NULL;
    }
    memset(stream, 0, sizeof(*stream));
    stream->io = io;

    char *out = io->alloc(io->user, HTTP1_MAX_REQUEST);
    if (!out) {
        io->free(io->user, stream);
        last_error = "alloc";
        return NULL;
    }
    size_t length = 0;
    out[0] = 0;
    if (append(out, HTTP1_MAX_REQUEST, &length, request->method) != 0 ||
        append(out, HTTP1_MAX_REQUEST, &length, " ") != 0 ||
        append(out, HTTP1_MAX_REQUEST, &length, request->path) != 0 ||
        append(out, HTTP1_MAX_REQUEST, &length, " HTTP/1.1\r\n") != 0) {
        io->free(io->user, out);
        io->free(io->user, stream);
        last_error = "request";
        return NULL;
    }
    if (request->authority[0]) {
        if (append(out, HTTP1_MAX_REQUEST, &length, "Host: ") != 0 ||
            append(out, HTTP1_MAX_REQUEST, &length, request->authority) != 0 ||
            append(out, HTTP1_MAX_REQUEST, &length, "\r\n") != 0) {
            io->free(io->user, out);
            io->free(io->user, stream);
            last_error = "request";
            return NULL;
        }
    }
    const char *serialized = find_header(request, "cf-cloudflared-request-headers");
    if (serialized) {
        if (append_decoded_request_headers(out, HTTP1_MAX_REQUEST, &length, serialized) != 0) {
            io->free(io->user, out);
            io->free(io->user, stream);
            last_error = "request";
            return NULL;
        }
    } else {
        for (size_t i = 0; i < request->headers->count; i++) {
            const char *name = request->headers->fields[i].name;
            if (name[0] == ':' || !forward_request_header(name)) continue;
            if (append_header(out, HTTP1_MAX_REQUEST, &length, name,
                              request->headers->fields[i].value) != 0) {
                io->free(io->user, out);
                io->free(io->user, stream);
                last_error = "request";
                return NULL;
            }
        }
    }
    if (append(out, HTTP1_MAX_REQUEST, &length, "Transfer-Encoding: chunked\r\n") != 0 ||
        append(out, HTTP1_MAX_REQUEST, &length, "Connection: close\r\n\r\n") != 0) {
        io->free(io->user, out);
        io->free(io->user, stream);
        last_error = "request";
        return NULL;
    }
    if (io->connect(io->user, "127.0.0.1", port, &stream->handle) != 0) {
        io->free(io->user, out);
        io->free(io->user, stream);
        last_error = "connect";
        return NULL;
    }
    if (io->send(io->user, stream->handle, out, length) != 0) {
        io->close(io->user, stream->handle);
        io->free(io->user, out);
        io->free(io->user, stream);
        last_error = "send";
        return NULL;
    }
    io->free(io->user, out);
    stream->request_open = true;
    return stream;
}

int http1_stream_write(http1_stream *stream, const uint8_t *data, size_t length)
{
    if (!stream || !stream->request_open || !stream->io || !stream->io->send) return -1;
    if (length == 0U) return 0;
    char header[32];
    const int header_length = snprintf(header, sizeof(header), "%zx\r\n", length);
    if (header_length <= 0) return -1;
    if (stream->io->send(stream->io->user, stream->handle, header,
                         (size_t)header_length) != 0 ||
        stream->io->send(stream->io->user, stream->handle, data, length) != 0 ||
        stream->io->send(stream->io->user, stream->handle, "\r\n", 2) != 0) {
        stream->request_open = false;
        return -1;
    }
    return 0;
}

int http1_stream_finish(http1_stream *stream, tunnel_origin_response *response)
{
    if (!stream || !stream->request_open || !response) return -1;
    static const char final_chunk[] = "0\r\n\r\n";
    if (stream->io->send(stream->io->user, stream->handle, final_chunk,
                         sizeof(final_chunk) - 1U) != 0) {
        stream->request_open = false;
        return -1;
    }
    stream->request_open = false;
    if (read_stream_headers(stream) != 0 ||
        parse_stream_headers(stream, response) != 0) {
        return -1;
    }
    return 0;
}
