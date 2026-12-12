#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "http1.h"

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
        const ssize_t written = write((int)handle, (const uint8_t *)data + offset, length - offset);
        if (written < 0) return errno == EINTR ? 0 : -1;
        offset += (size_t)written;
    }
    return 0;
}

static int c_receive(void *user, uint32_t handle, void *data, size_t capacity)
{
    (void)user;
    const ssize_t got = read((int)handle, data, capacity);
    if (got < 0) return errno == EINTR ? 0 : -1;
    return (int)got;
}

static void c_close(void *user, uint32_t handle) { (void)user; close((int)handle); }
static void *c_alloc(void *user, size_t size) { (void)user; return malloc(size); }
static void c_free(void *user, void *pointer) { (void)user; free(pointer); }

int main(void)
{
    http1_io io = {
        .connect = c_connect, .send = c_send, .receive = c_receive,
        .close = c_close, .alloc = c_alloc, .free = c_free,
    };
    hpack_list headers;
    memset(&headers, 0, sizeof(headers));
    strcpy(headers.fields[0].name, "accept");
    strcpy(headers.fields[0].value, "*/*");
    headers.count = 1;
    h2_request request = {
        .method = "GET", .path = "/", .authority = "127.0.0.1:8766",
        .headers = &headers, .body_overflow = false,
    };
    tunnel_origin_response response;
    memset(&response, 0, sizeof(response));
    const int result = http1_fetch(&io, 8766, &request, NULL, 0, &response);
    printf("result=%d status=%d body=%zu headers=%zu\n", result, response.status,
           response.body_length, response.serialized_length);
    if (result != 0) return 1;
    printf("serialized=%.120s\n", response.serialized_headers);
    c_free(NULL, response.body);
    return response.status == 200 ? 0 : 1;
}
