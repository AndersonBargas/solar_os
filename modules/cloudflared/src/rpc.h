#ifndef CLOUDFLARED_SPIKE_RPC_H
#define CLOUDFLARED_SPIKE_RPC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RPC_MAX_MESSAGE (256U * 1024U)

typedef struct {
    char account_tag[64];
    uint8_t tunnel_id[16];
    uint8_t tunnel_secret[64];
    size_t tunnel_secret_len;
} rpc_credentials;

typedef struct {
    bool registered;
    bool remotely_managed;
    uint8_t uuid[16];
    char location[64];
    char error[256];
} rpc_registration;

typedef enum {
    RPC_ACTION_NONE = 0,
    RPC_ACTION_REGISTER,
    RPC_ACTION_RETURN_BOOTSTRAP,
    RPC_ACTION_RETURN_UNIMPLEMENTED,
} rpc_action;

typedef struct {
    rpc_action action;
    uint32_t question_id;
    uint32_t interface_id;
    uint16_t method_id;
} rpc_outcome;

void rpc_credentials_clear(rpc_credentials *credentials);
int rpc_build_bootstrap(uint8_t *out, size_t capacity, size_t *out_length);
int rpc_build_register(uint8_t *out, size_t capacity, size_t *out_length,
                       const rpc_credentials *credentials, uint8_t connection_index,
                       const uint8_t client_id[16], const char *version,
                       const char *architecture);
int rpc_build_return_bootstrap(uint8_t *out, size_t capacity, size_t *out_length,
                               uint32_t question_id);
int rpc_build_return_exception(uint8_t *out, size_t capacity, size_t *out_length,
                               uint32_t question_id, const char *reason);
int rpc_build_finish(uint8_t *out, size_t capacity, size_t *out_length,
                     uint32_t question_id);
int rpc_handle_message(const uint8_t *message, size_t length,
                       rpc_registration *registration, rpc_outcome *outcome);

#endif
