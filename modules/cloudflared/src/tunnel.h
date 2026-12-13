#ifndef CLOUDFLARED_TUNNEL_H
#define CLOUDFLARED_TUNNEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "h2.h"
#include "rpc.h"
#include "ws.h"

typedef struct {
    int status;
    char serialized_headers[4096];
    size_t serialized_length;
    char content_length[32];
    uint8_t *body;
    size_t body_length;
} tunnel_origin_response;

typedef struct {
    void *user;
    int (*read)(void *user, void *buffer, size_t capacity);
    int (*write)(void *user, const void *buffer, size_t length);
    /* The platform owns the response until free_response is called. */
    int (*origin_request)(void *user, const h2_request *request,
                          const uint8_t *body, size_t body_length,
                          tunnel_origin_response *response);
    void (*free_response)(void *user, uint8_t *body);
    /* Optional streaming origin. open() connects and reads the response
     * headers; read() pulls body bytes until done; close() releases it. */
    int (*origin_stream_open)(void *user, const h2_request *request,
                              const uint8_t *body, size_t body_length,
                              tunnel_origin_response *response, void **handle);
    int (*origin_stream_read)(void *user, void *handle, uint8_t *data,
                              size_t capacity, size_t *length, bool *done);
    void (*origin_stream_close)(void *user, void *handle);
    /* Optional streaming request upload. open_upload sends the request
     * headers with chunked encoding; write sends one body chunk; finish sends
     * the terminal chunk and reads the response headers. */
    int (*origin_stream_open_upload)(void *user, const h2_request *request,
                                     void **handle);
    int (*origin_stream_write)(void *user, void *handle, const uint8_t *data,
                               size_t length);
    int (*origin_stream_finish)(void *user, void *handle,
                                tunnel_origin_response *response);
    int (*websocket_open)(void *user, int32_t stream_id, const h2_request *request,
                          ws_open_result *result);
    int (*websocket_send)(void *user, uint32_t handle, const uint8_t *data,
                          size_t length);
    int (*websocket_receive)(void *user, uint32_t handle, void *data,
                             size_t capacity, uint32_t timeout_ms);
    void (*websocket_close)(void *user, uint32_t handle);
    void (*log)(void *user, const char *message);
    void (*stopped)(void *user);
} tunnel_platform;

#define TUNNEL_CONTROL_MAX 65536

typedef struct {
    int32_t stream_id;
    uint8_t *body;
} tunnel_response_slot;

typedef struct {
    int32_t stream_id;
    uint32_t handle;
    bool active;
} tunnel_websocket_slot;

typedef struct tunnel tunnel;

typedef struct {
    int32_t stream_id;
    void *handle;
    tunnel *owner;
    bool active;
    bool upload;
    bool failed;
} tunnel_stream_slot;

struct tunnel {
    h2_conn h2;
    tunnel_platform platform;
    rpc_credentials credentials;
    rpc_registration registration;
    uint8_t control_in[TUNNEL_CONTROL_MAX];
    size_t control_in_length;
    uint8_t client_id[16];
    bool bootstrap_sent;
    bool registered;
    bool stopped;
    uint16_t origin_port;
    uint16_t *shared_origin_port;
    uint8_t connection_index;
    tunnel_response_slot responses[H2_MAX_STREAMS];
    tunnel_websocket_slot websockets[H2_MAX_STREAMS];
    tunnel_stream_slot streams[H2_MAX_STREAMS];
    char config_request[4096];
    char config_response[64];
};

void tunnel_reset(tunnel *tunnel);
int tunnel_init(tunnel *tunnel, const tunnel_platform *platform,
                const rpc_credentials *credentials);
int tunnel_init_connection(tunnel *tunnel, const tunnel_platform *platform,
                           const rpc_credentials *credentials,
                           uint8_t connection_index,
                           const uint8_t client_id[16]);
void tunnel_poll(tunnel *tunnel);
int tunnel_run(tunnel *tunnel);
void tunnel_stop(tunnel *tunnel);
void tunnel_log(tunnel *tunnel, const char *message);

#endif
