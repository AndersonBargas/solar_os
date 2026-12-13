#ifndef CLOUDFLARED_HTTP1_H
#define CLOUDFLARED_HTTP1_H

#include <stddef.h>
#include <stdint.h>

#include "tunnel.h"

typedef struct {
    void *user;
    int (*connect)(void *user, const char *host, uint16_t port, uint32_t *handle);
    int (*send)(void *user, uint32_t handle, const void *data, size_t length);
    /* >0 bytes, 0 closed, -1 error. */
    int (*receive)(void *user, uint32_t handle, void *data, size_t capacity);
    void (*close)(void *user, uint32_t handle);
    void *(*alloc)(void *user, size_t size);
    void (*free)(void *user, void *pointer);
} http1_io;

typedef struct http1_stream http1_stream;

const char *http1_last_error(void);
int http1_fetch(const http1_io *io, uint16_t port, const h2_request *request,
                const uint8_t *body, size_t body_length,
                tunnel_origin_response *response);

/* Streaming origin client. open() sends the request and reads only the
 * response headers; the body is pulled with read() until done. close()
 * releases the stream. */
http1_stream *http1_stream_open(const http1_io *io, uint16_t port,
                                const h2_request *request,
                                const uint8_t *body, size_t body_length,
                                tunnel_origin_response *response);
int http1_stream_read(http1_stream *stream, void *data, size_t capacity,
                      size_t *length, bool *done);
http1_stream *http1_stream_open_upload(const http1_io *io, uint16_t port,
                                       const h2_request *request);
int http1_stream_write(http1_stream *stream, const uint8_t *data, size_t length);
int http1_stream_finish(http1_stream *stream, tunnel_origin_response *response);
void http1_stream_close(http1_stream *stream);

#endif
