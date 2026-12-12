#ifndef CLOUDFLARED_SPIKE_HTTP2_H
#define CLOUDFLARED_SPIKE_HTTP2_H

#include <stdbool.h>
#include <stddef.h>

#include "rpc.h"
#include "tls.h"

typedef struct h2_server h2_server;

h2_server *h2_server_new(tls_connection *tls, int origin_port,
                         const rpc_credentials *credentials, bool verbose,
                         char *error, size_t error_capacity);
int h2_server_run(h2_server *server);
void h2_server_free(h2_server *server);

#endif
