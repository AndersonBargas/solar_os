#ifndef CLOUDFLARED_TLS_CLIENT_H
#define CLOUDFLARED_TLS_CLIENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "solar_os_native_clock_abi.h"
#include "solar_os_native_crypto_abi.h"
#include "solar_os_native_net_abi.h"
#include "solar_os_native_service_abi.h"
#include "solar_os_native_time_abi.h"

typedef struct tls_client tls_client;

/* Open a TLS 1.2 client connection over a raw TCP channel. The TCP address and
 * the TLS server name (SNI and certificate identity) are independent. Only the
 * caller-provided PEM trust anchors are used; the firmware bundle is not. */
int tls_client_connect(tls_client **out,
                       const solar_os_native_net_api_v1_t *net,
                       solar_os_native_handle_t net_context,
                       const solar_os_native_memory_api_v1_t *memory,
                       const solar_os_native_crypto_api_v1_t *crypto,
                       const solar_os_native_time_api_v1_t *time,
                       const solar_os_native_clock_api_v1_t *clock,
                       const char *address, uint16_t port,
                       const char *server_name, const char *ca_pem,
                       uint32_t timeout_ms,
                       bool (*cancelled)(void *user), void *cancel_user,
                       char *error, size_t error_capacity);

/* Return >0 bytes, 0 on timeout, -1 on a closed or failed connection. */
int tls_client_read(tls_client *client, void *buffer, size_t capacity,
                    uint32_t timeout_ms, size_t *length,
                    bool (*cancelled)(void *user), void *cancel_user);

/* Return 0 when the whole buffer was written, -1 otherwise. */
int tls_client_write(tls_client *client, const void *buffer, size_t length,
                     uint32_t timeout_ms,
                     bool (*cancelled)(void *user), void *cancel_user);

void tls_client_close(tls_client *client);

/* Diagnostic stage of the last tls_client_connect() failure. */
int tls_client_last_stage(void);

#endif
