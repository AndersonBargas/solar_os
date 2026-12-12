#include "ws.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "util.h"

#define WS_REQUEST_MAX 8192U
#define WS_RESPONSE_MAX 8192U
#define WS_HEADER_COPY_MAX 4096U
#define WS_SERIALIZED_MAX 4096U

static char ws_request[WS_REQUEST_MAX];
static char ws_response[WS_RESPONSE_MAX];
static char ws_header_copy[WS_HEADER_COPY_MAX];
static char ws_serialized[WS_SERIALIZED_MAX];
static char ws_header_block[WS_RESPONSE_MAX];
static char ws_encoded_name[256];
static char ws_encoded_value[2048];

static int append(char *buffer, size_t capacity, size_t *length, const char *text)
{
    const size_t amount = strlen(text);
    if (*length + amount >= capacity) return -1;
    memcpy(buffer + *length, text, amount);
    *length += amount;
    buffer[*length] = 0;
    return 0;
}

static int append_line(char *buffer, size_t capacity, size_t *length,
                       const char *name, const char *value)
{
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

static int serialize_header(bool *first, const char *name, const char *value)
{
    const size_t name_length = strlen(name);
    const size_t value_length = strlen(value);
    if (!util_base64_encode_nopad((const uint8_t *)name, name_length,
                                  ws_encoded_name, sizeof(ws_encoded_name)) ||
        !util_base64_encode_nopad((const uint8_t *)value, value_length,
                                  ws_encoded_value, sizeof(ws_encoded_value))) {
        return -1;
    }
    const size_t encoded_name = strlen(ws_encoded_name);
    const size_t encoded_value = strlen(ws_encoded_value);
    const size_t current = strlen(ws_serialized);
    if (current + encoded_name + encoded_value + 2U >= sizeof(ws_serialized)) return -1;
    if (!*first) ws_serialized[current] = ';';
    size_t position = current + (*first ? 0U : 1U);
    memcpy(ws_serialized + position, ws_encoded_name, encoded_name);
    position += encoded_name;
    ws_serialized[position++] = ':';
    memcpy(ws_serialized + position, ws_encoded_value, encoded_value);
    position += encoded_value;
    ws_serialized[position] = 0;
    *first = false;
    return 0;
}

static int append_authority(char *buffer, size_t capacity, size_t *length,
                            const h2_request *request, uint16_t port)
{
    if (append(buffer, capacity, length, "Host: ") != 0) return -1;
    if (request->authority[0]) {
        if (append(buffer, capacity, length, request->authority) != 0) return -1;
    } else {
        char fallback[32];
        snprintf(fallback, sizeof(fallback), "127.0.0.1:%u", (unsigned)port);
        if (append(buffer, capacity, length, fallback) != 0) return -1;
    }
    return append(buffer, capacity, length, "\r\n");
}

static int decode_request_headers(const h2_request *request, char *buffer,
                                  size_t capacity, size_t *length,
                                  bool *upgrade, bool *connection,
                                  bool *version, bool *key)
{
    const char *serialized = NULL;
    for (size_t i = 0; i < request->headers->count; i++) {
        if (strcmp(request->headers->fields[i].name,
                   "cf-cloudflared-request-headers") == 0) {
            serialized = request->headers->fields[i].value;
            break;
        }
    }
    if (serialized) {
        if (strlen(serialized) >= sizeof(ws_header_copy)) return -1;
        strcpy(ws_header_copy, serialized);
        char *save = NULL;
        for (char *pair = strtok_r(ws_header_copy, ";", &save); pair;
             pair = strtok_r(NULL, ";", &save)) {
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
            if (name_length == 0U || strcasecmp((const char *)name, "host") == 0 ||
                strcasecmp((const char *)name, "content-length") == 0) {
                continue;
            }
            if (append_line(buffer, capacity, length, (const char *)name,
                            (const char *)value) != 0) {
                return -1;
            }
            if (strcasecmp((const char *)name, "upgrade") == 0) *upgrade = true;
            if (strcasecmp((const char *)name, "connection") == 0) *connection = true;
            if (strcasecmp((const char *)name, "sec-websocket-version") == 0) *version = true;
            if (strcasecmp((const char *)name, "sec-websocket-key") == 0) *key = true;
        }
    } else {
        for (size_t i = 0; i < request->headers->count; i++) {
            const char *name = request->headers->fields[i].name;
            if (name[0] == ':' || strncasecmp(name, "cf-", 3) == 0 ||
                strcasecmp(name, "host") == 0 ||
                strcasecmp(name, "content-length") == 0) {
                continue;
            }
            if (append_line(buffer, capacity, length, name,
                            request->headers->fields[i].value) != 0) {
                return -1;
            }
            if (strcasecmp(name, "upgrade") == 0) *upgrade = true;
            if (strcasecmp(name, "connection") == 0) *connection = true;
            if (strcasecmp(name, "sec-websocket-version") == 0) *version = true;
            if (strcasecmp(name, "sec-websocket-key") == 0) *key = true;
        }
    }
    return 0;
}

static int parse_status(const char *response)
{
    if (strncmp(response, "HTTP/", 5) != 0) return -1;
    const char *space = strchr(response, ' ');
    return space ? atoi(space + 1) : -1;
}

int ws_open(const ws_io *io, uint16_t port, const h2_request *request,
            ws_open_result *result)
{
    if (!io || !request || !result || !io->connect || !io->send ||
        !io->receive || !io->close || port == 0U) {
        return -1;
    }
    memset(result, 0, sizeof(*result));
    ws_serialized[0] = 0;

    size_t length = 0;
    ws_request[0] = 0;
    if (append(ws_request, sizeof(ws_request), &length, request->method) != 0 ||
        append(ws_request, sizeof(ws_request), &length, " ") != 0 ||
        append(ws_request, sizeof(ws_request), &length, request->path) != 0 ||
        append(ws_request, sizeof(ws_request), &length, " HTTP/1.1\r\n") != 0 ||
        append_authority(ws_request, sizeof(ws_request), &length, request, port) != 0) {
        return -1;
    }
    bool upgrade = false;
    bool connection = false;
    bool version = false;
    bool key = false;
    if (decode_request_headers(request, ws_request, sizeof(ws_request), &length,
                               &upgrade, &connection, &version, &key) != 0) {
        return -1;
    }
    if (!upgrade && append(ws_request, sizeof(ws_request), &length,
                           "Upgrade: websocket\r\n") != 0) return -1;
    if (!connection && append(ws_request, sizeof(ws_request), &length,
                              "Connection: Upgrade\r\n") != 0) return -1;
    if (!version && append(ws_request, sizeof(ws_request), &length,
                           "Sec-WebSocket-Version: 13\r\n") != 0) return -1;
    if (!key) return -1;
    if (append(ws_request, sizeof(ws_request), &length, "\r\n") != 0) return -1;

    uint32_t handle = 0;
    if (io->connect(io->user, "127.0.0.1", port, &handle) != 0) return -1;
    if (io->send(io->user, handle, ws_request, length) != 0) {
        io->close(io->user, handle);
        return -1;
    }
    size_t response_length = 0;
    ws_response[0] = 0;
    int status = -1;
    for (unsigned attempt = 0; attempt < 30U; attempt++) {
        const int received = io->receive(io->user, handle,
                                         ws_response + response_length,
                                         sizeof(ws_response) - 1U - response_length,
                                         1000);
        if (received < 0) {
            io->close(io->user, handle);
            return -1;
        }
        if (received > 0) response_length += (size_t)received;
        ws_response[response_length] = 0;
        char *end = strstr(ws_response, "\r\n\r\n");
        if (end) {
            status = parse_status(ws_response);
            if (status != 101) {
                io->close(io->user, handle);
                return -1;
            }
            const size_t header_length = (size_t)(end - ws_response) + 2U;
            if (header_length >= sizeof(ws_header_block)) {
                io->close(io->user, handle);
                return -1;
            }
            memcpy(ws_header_block, ws_response, header_length);
            ws_header_block[header_length] = 0;
            bool first = true;
            char *line = strstr(ws_header_block, "\r\n");
            if (!line) {
                io->close(io->user, handle);
                return -1;
            }
            line += 2;
            while (*line) {
                char *line_end = strstr(line, "\r\n");
                if (!line_end) break;
                *line_end = 0;
                char *colon = strchr(line, ':');
                if (colon) {
                    *colon = 0;
                    const char *value = colon + 1;
                    while (*value == ' ' || *value == '\t') value++;
                    if (serialize_header(&first, line, value) != 0) {
                        io->close(io->user, handle);
                        return -1;
                    }
                }
                line = line_end + 2;
            }
            strcpy(result->serialized_headers, ws_serialized);
            result->serialized_length = strlen(ws_serialized);
            const uint8_t *pending = (const uint8_t *)end + 4;
            const size_t pending_length = response_length - (size_t)(pending -
                (const uint8_t *)ws_response);
            if (pending_length > sizeof(result->pending)) {
                io->close(io->user, handle);
                return -1;
            }
            memcpy(result->pending, pending, pending_length);
            result->pending_length = pending_length;
            result->status = status;
            result->handle = handle;
            return 0;
        }
        if (response_length + 1U >= sizeof(ws_response)) break;
    }
    io->close(io->user, handle);
    return -1;
}
