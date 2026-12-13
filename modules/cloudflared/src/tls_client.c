#include "tls_client.h"

#include <stdio.h>
#include <string.h>

#include "compat.h"
#include "mbedtls/error.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "platform_mbedtls.h"
#include "psa/crypto.h"

#define TLS_DEFAULT_TIMEOUT_MS 20000U
#define TLS_MAX_TIMEOUT_MS 60000U

struct tls_client {
    const solar_os_native_net_api_v1_t *net;
    const solar_os_native_memory_api_v1_t *memory;
    const solar_os_native_crypto_api_v1_t *crypto;
    const solar_os_native_time_api_v1_t *time;
    const solar_os_native_clock_api_v1_t *clock;
    solar_os_native_handle_t net_context;
    uint32_t channel;
    uint32_t timeout_ms;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca;
    bool ssl_ready;
    bool conf_ready;
    bool ca_ready;
    bool psa_acquired;
    bool (*cancelled)(void *user);
    void *cancel_user;
};

static int last_stage;
static unsigned psa_users;

int tls_client_last_stage(void)
{
    return last_stage;
}

static bool tls_cancel_requested(tls_client *client)
{
    return client->cancelled && client->cancelled(client->cancel_user);
}

static uint32_t tls_remaining_ms(tls_client *client, int64_t deadline_us)
{
    const int64_t now = client->time->now_us();
    if (now >= deadline_us) return 0;
    const int64_t remaining = (deadline_us - now) / 1000;
    if (remaining <= 0) return 1;
    return remaining > UINT32_MAX ? UINT32_MAX : (uint32_t)remaining;
}

static int tls_psa_acquire(void)
{
    if (psa_users == 0) {
        if (psa_crypto_init() != PSA_SUCCESS) return -1;
    }
    psa_users++;
    return 0;
}

static void tls_psa_release(void)
{
    if (psa_users == 0) return;
    psa_users--;
    if (psa_users == 0) mbedtls_psa_crypto_free();
}

static int tls_random(void *user, unsigned char *output, size_t length)
{
    tls_client *client = user;
    if (!client->crypto || !client->crypto->random ||
        client->crypto->random(output, length) != SOLAR_OS_NATIVE_OK) {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    return 0;
}

static int tls_send(void *user, const unsigned char *buffer, size_t length)
{
    tls_client *client = user;
    if (tls_cancel_requested(client)) return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    const uint32_t timeout = client->timeout_ms;
    const int result = client->net->send(client->net_context, client->channel,
                                         SOLAR_OS_NATIVE_NET_TCP, NULL, 0,
                                         buffer, length, false, timeout);
    return result == SOLAR_OS_NATIVE_OK ? (int)length : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

static int tls_receive(void *user, unsigned char *buffer, size_t length)
{
    tls_client *client = user;
    if (tls_cancel_requested(client)) return MBEDTLS_ERR_SSL_TIMEOUT;
    solar_os_native_net_receive_v1_t received;
    memset(&received, 0, sizeof(received));
    const int result = client->net->receive(client->net_context, client->channel,
                                            SOLAR_OS_NATIVE_NET_TCP, buffer, length,
                                            client->timeout_ms, &received);
    if (result == SOLAR_OS_NATIVE_ERROR_TIMEOUT ||
        (result == SOLAR_OS_NATIVE_OK &&
         (received.flags & SOLAR_OS_NATIVE_NET_TIMED_OUT))) {
        return MBEDTLS_ERR_SSL_TIMEOUT;
    }
    if (result != SOLAR_OS_NATIVE_OK) return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    if (received.bytes == 0 && (received.flags & SOLAR_OS_NATIVE_NET_CLOSED)) return 0;
    if (received.bytes > length) return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    return (int)received.bytes;
}

static void tls_set_error(char *error, size_t capacity, const char *text)
{
    if (error && capacity) snprintf(error, capacity, "%s", text ? text : "TLS error");
}

static void tls_client_free(tls_client *client)
{
    if (!client) return;
    if (client->ssl_ready) mbedtls_ssl_free(&client->ssl);
    if (client->conf_ready) mbedtls_ssl_config_free(&client->conf);
    if (client->ca_ready) mbedtls_x509_crt_free(&client->ca);
    if (client->channel && client->net) {
        client->net->channel_close(client->net_context, client->channel);
        client->channel = 0;
    }
    if (client->psa_acquired) tls_psa_release();
    if (client->memory) client->memory->free(client);
}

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
                       char *error, size_t error_capacity)
{
    last_stage = 0;
    if (!out || !net || !memory || !crypto || !time || !clock ||
        !address || !*address || !server_name || !*server_name || !ca_pem || !*ca_pem ||
        !port || !clock->epoch_ms) {
        tls_set_error(error, error_capacity, "TLS service or argument unavailable");
        last_stage = 1;
        return -1;
    }
    *out = NULL;
    if (timeout_ms == 0) timeout_ms = TLS_DEFAULT_TIMEOUT_MS;
    if (timeout_ms > TLS_MAX_TIMEOUT_MS) timeout_ms = TLS_MAX_TIMEOUT_MS;
    uint64_t wall_ms = 0;
    if (clock->epoch_ms(&wall_ms) != SOLAR_OS_NATIVE_OK || wall_ms < 1577836800000ULL) {
        tls_set_error(error, error_capacity, "TLS wall clock unavailable or invalid");
        last_stage = 3;
        return -1;
    }
    tls_client *client = memory->alloc(sizeof(*client));
    if (!client) {
        tls_set_error(error, error_capacity, "TLS context allocation failed");
        last_stage = 7;
        return -1;
    }
    memset(client, 0, sizeof(*client));
    client->net = net;
    client->net_context = net_context;
    client->memory = memory;
    client->crypto = crypto;
    client->time = time;
    client->clock = clock;
    client->timeout_ms = timeout_ms;
    client->cancelled = cancelled;
    client->cancel_user = cancel_user;
    platform_mbedtls_bind(memory, crypto, time, clock);
    if (cloudflared_mbedtls_platform_setup() != 0) {
        tls_set_error(error, error_capacity, "mbedTLS platform setup failed");
        last_stage = 1;
        memory->free(client);
        return -1;
    }
    if (tls_psa_acquire() != 0) {
        tls_set_error(error, error_capacity, "PSA crypto initialization failed");
        last_stage = 4;
        memory->free(client);
        return -1;
    }
    client->psa_acquired = true;
    mbedtls_ssl_init(&client->ssl);
    client->ssl_ready = true;
    mbedtls_ssl_config_init(&client->conf);
    client->conf_ready = true;
    mbedtls_x509_crt_init(&client->ca);
    client->ca_ready = true;
    const int parsed = mbedtls_x509_crt_parse(&client->ca,
        (const unsigned char *)ca_pem, strlen(ca_pem) + 1U);
    if (parsed != 0) {
        tls_set_error(error, error_capacity, "TLS CA parse failed");
        last_stage = 2;
        tls_client_free(client);
        return -1;
    }
    if (mbedtls_ssl_config_defaults(&client->conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
        tls_set_error(error, error_capacity, "mbedTLS client config failed");
        last_stage = 6;
        tls_client_free(client);
        return -1;
    }
    mbedtls_ssl_conf_min_tls_version(&client->conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(&client->conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_authmode(&client->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&client->conf, &client->ca, NULL);
    mbedtls_ssl_conf_rng(&client->conf, tls_random, client);
    if (mbedtls_ssl_setup(&client->ssl, &client->conf) != 0) {
        tls_set_error(error, error_capacity, "mbedTLS SSL setup failed");
        last_stage = 6;
        tls_client_free(client);
        return -1;
    }
    if (mbedtls_ssl_set_hostname(&client->ssl, server_name) != 0) {
        tls_set_error(error, error_capacity, "TLS hostname setup failed");
        last_stage = 6;
        tls_client_free(client);
        return -1;
    }
    mbedtls_ssl_set_bio(&client->ssl, client, tls_send, tls_receive, NULL);
    if (net->tcp_connect(net_context, address, port, timeout_ms, &client->channel) !=
        SOLAR_OS_NATIVE_OK) {
        tls_set_error(error, error_capacity, "TLS TCP connect failed");
        last_stage = 5;
        tls_client_free(client);
        return -1;
    }
    const int handshake = mbedtls_ssl_handshake(&client->ssl);
    if (handshake != 0) {
        tls_set_error(error, error_capacity, "TLS 1.3 handshake or certificate validation failed");
        if (handshake == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED ||
            handshake == MBEDTLS_ERR_SSL_BAD_CERTIFICATE) {
            last_stage = 8;
        } else if (handshake == MBEDTLS_ERR_SSL_BAD_PROTOCOL_VERSION) {
            last_stage = 10;
        } else {
            last_stage = 6;
        }
        tls_client_free(client);
        return -1;
    }
    *out = client;
    return 0;
}

int tls_client_read(tls_client *client, void *buffer, size_t capacity,
                    uint32_t timeout_ms, size_t *length,
                    bool (*cancelled)(void *user), void *cancel_user)
{
    (void)cancelled;
    (void)cancel_user;
    if (!client || !buffer || !length || capacity == 0) return -1;
    *length = 0;
    const int64_t deadline_us = client->time->now_us() +
        (int64_t)(timeout_ms ? timeout_ms : client->timeout_ms) * 1000;
    for (;;) {
        if (tls_cancel_requested(client) || tls_remaining_ms(client, deadline_us) == 0) return 0;
        const int result = mbedtls_ssl_read(&client->ssl, buffer, capacity);
        if (result > 0) {
            *length = (size_t)result;
            return 1;
        }
        if (result == MBEDTLS_ERR_SSL_WANT_READ || result == MBEDTLS_ERR_SSL_WANT_WRITE) {
            continue;
        }
        if (result == MBEDTLS_ERR_SSL_TIMEOUT) return 0;
        return -1;
    }
}

int tls_client_write(tls_client *client, const void *buffer, size_t length,
                     uint32_t timeout_ms,
                     bool (*cancelled)(void *user), void *cancel_user)
{
    (void)cancelled;
    (void)cancel_user;
    if (!client || (!buffer && length)) return -1;
    const int64_t deadline_us = client->time->now_us() +
        (int64_t)(timeout_ms ? timeout_ms : client->timeout_ms) * 1000;
    const unsigned char *input = buffer;
    size_t offset = 0;
    while (offset < length) {
        if (tls_cancel_requested(client) || tls_remaining_ms(client, deadline_us) == 0) return -1;
        const int result = mbedtls_ssl_write(&client->ssl, input + offset,
                                             length - offset);
        if (result > 0) {
            offset += (size_t)result;
            continue;
        }
        if (result == MBEDTLS_ERR_SSL_WANT_READ || result == MBEDTLS_ERR_SSL_WANT_WRITE) {
            continue;
        }
        return -1;
    }
    return 0;
}

void tls_client_close(tls_client *client)
{
    if (!client) return;
    (void)mbedtls_ssl_close_notify(&client->ssl);
    tls_client_free(client);
}
