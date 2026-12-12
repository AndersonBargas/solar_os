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
