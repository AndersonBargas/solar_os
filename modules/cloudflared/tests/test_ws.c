#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "util.h"
#include "ws.h"

static int c_connect(void *user, const char *host, uint16_t port, uint32_t *handle)
{
    (void)user;
    (void)host;
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(fd);
        return -1;
    }
    *handle = (uint32_t)fd;
    return 0;
}

static int c_send(void *user, uint32_t handle, const void *data, size_t length)
{
    (void)user;
    size_t offset = 0;
    while (offset < length) {
        const ssize_t written = write((int)handle, (const uint8_t *)data + offset,
                                      length - offset);
        if (written < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        offset += (size_t)written;
    }
    return 0;
}

static int c_receive(void *user, uint32_t handle, void *data, size_t capacity,
                     uint32_t timeout_ms)
{
    (void)user;
    struct pollfd descriptor = {.fd = (int)handle, .events = POLLIN, .revents = 0};
    const int ready = poll(&descriptor, 1, (int)timeout_ms);
    if (ready == 0) return 0;
    if (ready < 0) return errno == EINTR ? 0 : -1;
    const ssize_t got = read((int)handle, data, capacity);
    if (got < 0) return errno == EINTR ? 0 : -1;
    return (int)got;
}

static void c_close(void *user, uint32_t handle)
{
    (void)user;
    close((int)handle);
}

static void pair(char *out, size_t capacity, const char *name, const char *value)
{
    char encoded_name[128];
    char encoded_value[256];
    assert(util_base64_encode_nopad((const uint8_t *)name, strlen(name),
                                    encoded_name, sizeof(encoded_name)) != NULL);
    assert(util_base64_encode_nopad((const uint8_t *)value, strlen(value),
                                    encoded_value, sizeof(encoded_value)) != NULL);
    snprintf(out, capacity, "%s:%s", encoded_name, encoded_value);
}

int main(void)
{
    ws_io io = {
        .connect = c_connect,
        .send = c_send,
        .receive = c_receive,
        .close = c_close,
    };
    char headers[1024] = "";
    char pair_buffer[512];
    pair(pair_buffer, sizeof(pair_buffer), "Upgrade", "websocket");
    strcat(headers, pair_buffer);
    strcat(headers, ";");
    pair(pair_buffer, sizeof(pair_buffer), "Connection", "Upgrade");
    strcat(headers, pair_buffer);
    strcat(headers, ";");
    pair(pair_buffer, sizeof(pair_buffer), "Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==");
    strcat(headers, pair_buffer);
    strcat(headers, ";");
    pair(pair_buffer, sizeof(pair_buffer), "Sec-WebSocket-Version", "13");
    strcat(headers, pair_buffer);

    hpack_list fields;
    memset(&fields, 0, sizeof(fields));
    strcpy(fields.fields[0].name, "cf-cloudflared-request-headers");
    strcpy(fields.fields[0].value, headers);
    fields.count = 1;
    h2_request request = {
        .method = "GET", .path = "/ws", .authority = "127.0.0.1:8781",
        .headers = &fields, .body_overflow = false,
    };
    ws_open_result result;
    memset(&result, 0, sizeof(result));
    const int opened = ws_open(&io, 8781, &request, &result);
    printf("opened=%d status=%d serialized=%zu pending=%zu\n",
           opened, result.status, result.serialized_length, result.pending_length);
    printf("serialized=%.200s\n", result.serialized_headers);
    if (opened == 0) {
        c_close(NULL, result.handle);
    }
    return opened == 0 && result.status == 101 ? 0 : 1;
}
