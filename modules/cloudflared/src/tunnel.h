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

typedef struct {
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
    tunnel_response_slot responses[H2_MAX_STREAMS];
    tunnel_websocket_slot websockets[H2_MAX_STREAMS];
    char config_request[4096];
    char config_response[64];
} tunnel;

void tunnel_reset(tunnel *tunnel);
int tunnel_init(tunnel *tunnel, const tunnel_platform *platform,
                const rpc_credentials *credentials);
void tunnel_poll(tunnel *tunnel);
int tunnel_run(tunnel *tunnel);
void tunnel_stop(tunnel *tunnel);
void tunnel_log(tunnel *tunnel, const char *message);

#endif
