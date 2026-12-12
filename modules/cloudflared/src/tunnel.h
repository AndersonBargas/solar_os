#ifndef CLOUDFLARED_TUNNEL_H
#define CLOUDFLARED_TUNNEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "h2.h"
#include "rpc.h"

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
    void (*log)(void *user, const char *message);
    void (*stopped)(void *user);
} tunnel_platform;

#define TUNNEL_CONTROL_MAX 65536

typedef struct {
    int32_t stream_id;
    uint8_t *body;
} tunnel_response_slot;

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
} tunnel;

void tunnel_reset(tunnel *tunnel);
int tunnel_init(tunnel *tunnel, const tunnel_platform *platform,
                const rpc_credentials *credentials);
int tunnel_run(tunnel *tunnel);
void tunnel_stop(tunnel *tunnel);
void tunnel_log(tunnel *tunnel, const char *message);

#endif
