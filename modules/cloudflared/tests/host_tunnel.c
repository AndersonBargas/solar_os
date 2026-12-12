#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "http1.h"
#include "quick.h"
#include "rpc.h"
#include "tls.h"
#include "tunnel.h"
#include "ws.h"

typedef struct {
    tls_connection tls;
    uint16_t origin_port;
    http1_io io;
    ws_io websocket;
    tunnel *tunnel;
    int requests;
} host_state;

static int host_read(void *user, void *buffer, size_t capacity)
{
    host_state *state = user;
    if (state->tunnel) tunnel_poll(state->tunnel);
    struct pollfd descriptor = {.fd = state->tls.fd, .events = POLLIN, .revents = 0};
    const int ready = poll(&descriptor, 1, 50);
    if (ready == 0) return 0;
    if (ready < 0) return errno == EINTR ? 0 : -1;
    const ssize_t got = tls_read(&state->tls, buffer, capacity);
    if (got < 0) fprintf(stderr, "host read failed\n");
    return got < 0 ? -1 : (int)got;
}

static int host_write(void *user, const void *buffer, size_t length)
{
    host_state *state = user;
    const ssize_t written = tls_write(&state->tls, buffer, length);
    if (written < 0) fprintf(stderr, "host write failed\n");
    return written < 0 ? -1 : (int)length;
}

static void host_log(void *user, const char *message)
{
    (void)user;
    fprintf(stderr, "%s\n", message);
}

static int origin_connect(void *user, const char *host, uint16_t port, uint32_t *handle)
{
    (void)user;
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    (void)host;
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(fd);
        return -1;
    }
    *handle = (uint32_t)fd;
    return 0;
}

static int origin_send(void *user, uint32_t handle, const void *data, size_t length)
{
    (void)user;
    const int fd = (int)handle;
    size_t offset = 0;
    while (offset < length) {
        const ssize_t written = write(fd, (const uint8_t *)data + offset, length - offset);
        if (written < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        offset += (size_t)written;
    }
    return 0;
}

static int origin_receive(void *user, uint32_t handle, void *data, size_t capacity)
{
    (void)user;
    const ssize_t got = read((int)handle, data, capacity);
    if (got < 0) return errno == EINTR ? 0 : -1;
    return (int)got;
}

static void origin_close(void *user, uint32_t handle)
{
    (void)user;
    close((int)handle);
}

static void *origin_alloc(void *user, size_t size)
{
    (void)user;
    return malloc(size);
}

static void origin_free(void *user, void *pointer)
{
    (void)user;
    free(pointer);
}

static int host_ws_connect(void *user, const char *host, uint16_t port,
                           uint32_t *handle)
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

static int host_ws_send(void *user, uint32_t handle, const void *data, size_t length)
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

static int host_ws_receive(void *user, uint32_t handle, void *data, size_t capacity,
                           uint32_t timeout_ms)
{
    (void)user;
    struct pollfd descriptor = {.fd = (int)handle, .events = POLLIN, .revents = 0};
    const int ready = poll(&descriptor, 1, (int)timeout_ms);
    if (ready == 0) return 0;
    if (ready < 0) return errno == EINTR ? 0 : -1;
    if ((descriptor.revents & POLLIN) == 0) return -1;
    const ssize_t got = read((int)handle, data, capacity);
    if (got < 0) return errno == EINTR ? 0 : -1;
    return (int)got;
}

static void host_ws_close(void *user, uint32_t handle)
{
    (void)user;
    close((int)handle);
}

static int host_websocket_open(void *user, int32_t stream_id,
                               const h2_request *request, ws_open_result *result)
{
    (void)stream_id;
    host_state *state = user;
    return ws_open(&state->websocket, state->origin_port, request, result);
}

static int host_websocket_send(void *user, uint32_t handle, const uint8_t *data,
                               size_t length)
{
    return host_ws_send(user, handle, data, length);
}

static int host_websocket_receive(void *user, uint32_t handle, void *data,
                                  size_t capacity, uint32_t timeout_ms)
{
    return host_ws_receive(user, handle, data, capacity, timeout_ms);
}

static void host_websocket_close(void *user, uint32_t handle)
{
    host_ws_close(user, handle);
}

static int host_origin(void *user, const h2_request *request,
                       const uint8_t *body, size_t body_length,
                       tunnel_origin_response *response)
{
    host_state *state = user;
    state->requests++;
    return http1_fetch(&state->io, state->origin_port, request, body, body_length, response);
}

static int host_origin_stream_open(void *user, const h2_request *request,
                                  const uint8_t *body, size_t body_length,
                                  tunnel_origin_response *response, void **handle)
{
    host_state *state = user;
    http1_stream *stream = http1_stream_open(&state->io, state->origin_port,
                                             request, body, body_length, response);
    if (!stream) return -1;
    *handle = stream;
    return 0;
}

static int host_origin_stream_open_upload(void *user, const h2_request *request,
                                         void **handle)
{
    host_state *state = user;
    http1_stream *stream = http1_stream_open_upload(&state->io, state->origin_port,
                                                   request);
    if (!stream) return -1;
    *handle = stream;
    return 0;
}

static int host_origin_stream_write(void *user, void *handle,
                                    const uint8_t *data, size_t length)
{
    (void)user;
    return http1_stream_write((http1_stream *)handle, data, length);
}

static int host_origin_stream_finish(void *user, void *handle,
                                     tunnel_origin_response *response)
{
    (void)user;
    return http1_stream_finish((http1_stream *)handle, response);
}

static int host_origin_stream_read(void *user, void *handle, uint8_t *data,
                                   size_t capacity, size_t *length, bool *done)
{
    (void)user;
    return http1_stream_read((http1_stream *)handle, data, capacity, length, done);
}

static void host_origin_stream_close(void *user, void *handle)
{
    (void)user;
    http1_stream_close((http1_stream *)handle);
}

static void host_free_response(void *user, uint8_t *body)
{
    (void)user;
    free(body);
}

static void host_stopped(void *user)
{
    (void)user;
    fprintf(stderr, "tunnel stopped\n");
}

int main(int argc, char **argv)
{
    bool quick = false;
    int port = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--quick") == 0) quick = true;
        else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) port = atoi(argv[++i]);
    }
    if (!quick || port <= 0 || port > 65535) {
        fprintf(stderr, "usage: %s --quick --port PORT\n", argv[0]);
        return 2;
    }

    quick_tunnel quick_context;
    memset(&quick_context, 0, sizeof(quick_context));
    char error[512];
    if (quick_create(&quick_context, error, sizeof(error)) != 0) {
        fprintf(stderr, "quick tunnel failed: %s\n", error);
        return 1;
    }
    fprintf(stderr, "quick tunnel: https://%s -> http://127.0.0.1:%d\n",
            quick_context.hostname, port);

    host_state state;
    memset(&state, 0, sizeof(state));
    state.origin_port = (uint16_t)port;
    state.io.user = &state;
    state.io.connect = origin_connect;
    state.io.send = origin_send;
    state.io.receive = origin_receive;
    state.io.close = origin_close;
    state.io.alloc = origin_alloc;
    state.io.free = origin_free;
    state.websocket.user = &state;
    state.websocket.connect = host_ws_connect;
    state.websocket.send = host_ws_send;
    state.websocket.receive = host_ws_receive;
    state.websocket.close = host_ws_close;

    if (tls_connect(&state.tls, "region1.v2.argotunnel.com", "7844",
                    "h2.cftunnel.com", NULL, error, sizeof(error)) != 0) {
        fprintf(stderr, "TLS failed: %s\n", error);
        return 1;
    }
    fprintf(stderr, "TLS connected\n");

    tunnel_platform platform;
    memset(&platform, 0, sizeof(platform));
    platform.user = &state;
    platform.read = host_read;
    platform.write = host_write;
    platform.origin_request = host_origin;
    platform.free_response = host_free_response;
    platform.origin_stream_open = host_origin_stream_open;
    platform.origin_stream_read = host_origin_stream_read;
    platform.origin_stream_close = host_origin_stream_close;
    platform.origin_stream_open_upload = host_origin_stream_open_upload;
    platform.origin_stream_write = host_origin_stream_write;
    platform.origin_stream_finish = host_origin_stream_finish;
    platform.websocket_open = host_websocket_open;
    platform.websocket_send = host_websocket_send;
    platform.websocket_receive = host_websocket_receive;
    platform.websocket_close = host_websocket_close;
    platform.log = host_log;
    platform.stopped = host_stopped;

    static tunnel t;
    if (tunnel_init(&t, &platform, &quick_context.credentials) != 0) {
        fprintf(stderr, "tunnel init failed\n");
        return 1;
    }
    state.tunnel = &t;
    const int result = tunnel_run(&t);
    tls_close(&state.tls);
    quick_clear(&quick_context);
    return result == 0 ? 0 : 1;
}
