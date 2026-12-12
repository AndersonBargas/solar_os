#ifndef CLOUDFLARED_SPIKE_TLS_H
#define CLOUDFLARED_SPIKE_TLS_H

#include <stddef.h>
#include <sys/types.h>

typedef struct {
    int fd;
    void *context;
    void *ssl;
} tls_connection;

int tls_connect(tls_connection *connection, const char *host, const char *port,
                const char *server_name, const char *alpn,
                char *error, size_t error_capacity);
ssize_t tls_read(tls_connection *connection, void *buffer, size_t capacity);
ssize_t tls_write(tls_connection *connection, const void *buffer, size_t length);
void tls_close(tls_connection *connection);

#endif
