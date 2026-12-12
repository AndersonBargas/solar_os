#ifndef CLOUDFLARED_WS_H
#define CLOUDFLARED_WS_H

#include <stddef.h>
#include <stdint.h>

#include "h2.h"

typedef struct {
    void *user;
    int (*connect)(void *user, const char *host, uint16_t port, uint32_t *handle);
    int (*send)(void *user, uint32_t handle, const void *data, size_t length);
    /* >0 bytes, 0 timeout, -1 closed or error. */
    int (*receive)(void *user, uint32_t handle, void *data, size_t capacity,
                   uint32_t timeout_ms);
    void (*close)(void *user, uint32_t handle);
} ws_io;

typedef struct {
    int status;
    char serialized_headers[4096];
    size_t serialized_length;
    uint8_t pending[1024];
    size_t pending_length;
    uint32_t handle;
} ws_open_result;

/* Performs the HTTP/1.1 Upgrade handshake against 127.0.0.1:port. On success
 * the returned handle is an open byte stream positioned after the response
 * headers. On failure the handle is closed. */
int ws_open(const ws_io *io, uint16_t port, const h2_request *request,
            ws_open_result *result);

#endif
