#ifndef CLOUDFLARED_SPIKE_QUICK_H
#define CLOUDFLARED_SPIKE_QUICK_H

#include <stddef.h>

#include "rpc.h"

typedef struct {
    char hostname[256];
    rpc_credentials credentials;
} quick_tunnel;

int quick_create(quick_tunnel *tunnel, char *error, size_t error_capacity);
int quick_parse_token(const char *token, quick_tunnel *tunnel,
                      char *error, size_t error_capacity);
void quick_clear(quick_tunnel *tunnel);

#endif
