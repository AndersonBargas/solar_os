#include "solar_os_tls.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <stdio.h>
#include <sys/time.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#include "esp_crt_bundle.h"
#include "esp_random.h"
#include "mbedtls/net_sockets.h"
#include "esp_timer.h"
#include "esp_tls.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "solar_os_memory.h"

#define TLS_HOST_MAX 255U
#define TLS_TIMEOUT_MAX_MS 60000U
#define TLS_RETRY_MS 20U
#define TLS_CONNECT_POLL_MAX_MS 1000U

typedef struct {
    mbedtls_net_context socket;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config config;
    mbedtls_x509_crt ca;
    bool ca_loaded;
} tls_upgraded_t;

struct solar_os_tls_connection {
    esp_tls_t *tls;
    size_t record_bytes;
    tls_upgraded_t *upgraded;
};

static void tls_wait(int64_t deadline)
{
    const int64_t left_us = deadline - esp_timer_get_time();
    if (left_us <= 0) return;
    uint32_t wait_ms = (uint32_t)((left_us + 999) / 1000);
    if (wait_ms > TLS_RETRY_MS) wait_ms = TLS_RETRY_MS;
    TickType_t ticks = pdMS_TO_TICKS(wait_ms);
    vTaskDelay(ticks ? ticks : 1);
}

static void tls_disconnect(solar_os_tls_connection_t *connection)
{
    if (connection->tls) {
        (void)esp_tls_conn_destroy(connection->tls);
        connection->tls = NULL;
    }
    if (connection->upgraded) {
        tls_upgraded_t *upgraded = connection->upgraded;
        mbedtls_ssl_free(&upgraded->ssl);
        mbedtls_ssl_config_free(&upgraded->config);
        if (upgraded->ca_loaded) mbedtls_x509_crt_free(&upgraded->ca);
        mbedtls_net_free(&upgraded->socket);
        solar_os_memory_free(upgraded);
        connection->upgraded = NULL;
    }
}

void solar_os_tls_close(solar_os_tls_connection_t *connection)
{
    if (!connection) return;
    tls_disconnect(connection);
    solar_os_memory_free(connection);
}

esp_err_t solar_os_tls_connect(const char *host, uint16_t port, uint32_t timeout_ms,
    solar_os_tls_cancel_fn cancel, void *user, solar_os_tls_connection_t **out)
{
    if (!out) return ESP_ERR_INVALID_ARG;
    *out = NULL;
    if (!host || !*host || !port || !timeout_ms || timeout_ms > TLS_TIMEOUT_MAX_MS)
        return ESP_ERR_INVALID_ARG;
    const size_t host_length = strnlen(host, TLS_HOST_MAX + 1U);
    if (host_length > TLS_HOST_MAX) return ESP_ERR_INVALID_ARG;
    if (cancel && cancel(user)) return ESP_ERR_INVALID_STATE;

    solar_os_tls_connection_t *connection = solar_os_memory_alloc(sizeof(*connection),
        SOLAR_OS_MEMORY_EXTERNAL_PREFERRED, "tls.connection");
    if (!connection) return ESP_ERR_NO_MEM;
    *connection = (solar_os_tls_connection_t){0};
    connection->tls = esp_tls_init();
    if (!connection->tls) {
        solar_os_tls_close(connection);
        return ESP_ERR_NO_MEM;
    }

    const esp_tls_cfg_t options = {.crt_bundle_attach = esp_crt_bundle_attach,
                                   .non_block = true,
                                   .timeout_ms = (int)(timeout_ms < TLS_CONNECT_POLL_MAX_MS ?
                                                       timeout_ms : TLS_CONNECT_POLL_MAX_MS)};
    const int64_t deadline = esp_timer_get_time() + (int64_t)timeout_ms * 1000;
    esp_err_t error = ESP_ERR_TIMEOUT;
    while (esp_timer_get_time() < deadline) {
        if (cancel && cancel(user)) {
            error = ESP_ERR_INVALID_STATE;
            break;
        }
        const int connected = esp_tls_conn_new_async(host, (int)host_length, port, &options, connection->tls);
        if (connected < 0) {
            error = ESP_FAIL;
            break;
        }
        if (connected == 1) {
            if (cancel && cancel(user)) {
                error = ESP_ERR_INVALID_STATE;
                break;
            }
            if (esp_timer_get_time() >= deadline) break;
            const mbedtls_ssl_context *ssl = esp_tls_get_ssl_context(connection->tls);
            const int record_bytes = ssl ? mbedtls_ssl_get_max_out_record_payload(ssl) : 0;
            if (record_bytes <= 0) {
                error = ESP_FAIL;
                break;
            }
            connection->record_bytes = (size_t)record_bytes;
            *out = connection;
            return ESP_OK;
        }
        tls_wait(deadline);
    }

    solar_os_tls_close(connection);
    return error;
}

static int tls_random(void *user, unsigned char *bytes, size_t length)
{
    (void)user;
    esp_fill_random(bytes, length);
    return 0;
}

static esp_err_t tls_upgrade_socket(int fd, const char *host, const char *ca_pem,
    uint32_t timeout_ms, solar_os_tls_cancel_fn cancel, void *user,
    solar_os_tls_connection_t **out);

static esp_err_t tls_open_tcp(const char *host, uint16_t port, uint32_t timeout_ms,
    solar_os_tls_cancel_fn cancel, void *user, int *out_fd)
{
    *out_fd = -1;
    struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM};
    struct addrinfo *addresses = NULL;
    char service[6];
    snprintf(service, sizeof(service), "%u", (unsigned)port);
    if (getaddrinfo(host, service, &hints, &addresses) != 0) return ESP_ERR_NOT_FOUND;
    const int64_t deadline = esp_timer_get_time() + (int64_t)timeout_ms * 1000;
    esp_err_t error = ESP_ERR_TIMEOUT;
    for (struct addrinfo *address = addresses; address; address = address->ai_next) {
        if (cancel && cancel(user)) {
            error = ESP_ERR_INVALID_STATE;
            break;
        }
        const int fd = socket(address->ai_family, address->ai_socktype, address->ai_protocol);
        if (fd < 0) continue;
        if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
            close(fd);
            continue;
        }
        if (connect(fd, address->ai_addr, address->ai_addrlen) == 0) {
            *out_fd = fd;
            error = ESP_OK;
            break;
        }
        if (errno != EINPROGRESS && errno != EWOULDBLOCK) {
            close(fd);
            continue;
        }
        error = ESP_ERR_TIMEOUT;
        while (esp_timer_get_time() < deadline) {
            if (cancel && cancel(user)) {
                error = ESP_ERR_INVALID_STATE;
                break;
            }
            fd_set writable;
            FD_ZERO(&writable);
            FD_SET(fd, &writable);
            struct timeval wait = {.tv_sec = 0, .tv_usec = 50000};
            const int ready = select(fd + 1, NULL, &writable, NULL, &wait);
            if (ready < 0) {
                if (errno == EINTR) continue;
                error = ESP_FAIL;
                break;
            }
            if (ready == 0) continue;
            int socket_error = 0;
            socklen_t socket_error_length = sizeof(socket_error);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error,
                           &socket_error_length) != 0 || socket_error != 0) {
                error = ESP_FAIL;
                break;
            }
            *out_fd = fd;
            error = ESP_OK;
            break;
        }
        if (error == ESP_OK) break;
        close(fd);
        if (error == ESP_ERR_INVALID_STATE || esp_timer_get_time() >= deadline) break;
    }
    freeaddrinfo(addresses);
    return error;
}

esp_err_t solar_os_tls_connect_ca(const char *address, uint16_t port,
    const char *server_name, const char *ca_pem, uint32_t timeout_ms,
    solar_os_tls_cancel_fn cancel, void *user, solar_os_tls_connection_t **out)
{
    if (!out) return ESP_ERR_INVALID_ARG;
    *out = NULL;
    if (!address || !*address || !server_name || !*server_name ||
        !ca_pem || !*ca_pem || !port || !timeout_ms ||
        timeout_ms > TLS_TIMEOUT_MAX_MS ||
        strlen(server_name) > TLS_HOST_MAX) {
        return ESP_ERR_INVALID_ARG;
    }
    if (cancel && cancel(user)) return ESP_ERR_INVALID_STATE;
    int fd = -1;
    const esp_err_t error = tls_open_tcp(address, port, timeout_ms, cancel, user, &fd);
    if (error != ESP_OK) return error;
    return tls_upgrade_socket(fd, server_name, ca_pem, timeout_ms, cancel, user, out);
}

static esp_err_t tls_upgrade_socket(int fd, const char *host, const char *ca_pem,
    uint32_t timeout_ms, solar_os_tls_cancel_fn cancel, void *user,
    solar_os_tls_connection_t **out)
{
    mbedtls_net_context socket = {.fd = fd};
    if (out) *out = NULL;
    if (fd < 0 || !out || !host || !*host || strlen(host) > TLS_HOST_MAX ||
        !timeout_ms || timeout_ms > TLS_TIMEOUT_MAX_MS) {
        mbedtls_net_free(&socket);
        return ESP_ERR_INVALID_ARG;
    }
    solar_os_tls_connection_t *connection = solar_os_memory_calloc(1U, sizeof(*connection),
        SOLAR_OS_MEMORY_EXTERNAL_PREFERRED, "tls.connection");
    tls_upgraded_t *upgraded = solar_os_memory_alloc(sizeof(*upgraded),
        SOLAR_OS_MEMORY_EXTERNAL_PREFERRED, "tls.upgraded");
    if (!connection || !upgraded) {
        solar_os_memory_free(connection);
        solar_os_memory_free(upgraded);
        mbedtls_net_free(&socket);
        return ESP_ERR_NO_MEM;
    }
    memset(upgraded, 0, sizeof(*upgraded));
    connection->upgraded = upgraded;
    upgraded->socket = socket;
    mbedtls_ssl_init(&upgraded->ssl);
    mbedtls_ssl_config_init(&upgraded->config);

    esp_err_t error = ESP_FAIL;
    bool ca_ready = false;
    if (mbedtls_ssl_config_defaults(&upgraded->config, MBEDTLS_SSL_IS_CLIENT,
        MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0) {
        if (ca_pem) {
            mbedtls_x509_crt_init(&upgraded->ca);
            upgraded->ca_loaded = true;
            const int parsed = mbedtls_x509_crt_parse(&upgraded->ca,
                (const unsigned char *)ca_pem, strlen(ca_pem) + 1U);
            if (parsed == 0) {
                mbedtls_ssl_conf_ca_chain(&upgraded->config, &upgraded->ca, NULL);
                ca_ready = true;
            }
        } else {
            ca_ready = esp_crt_bundle_attach(&upgraded->config) == ESP_OK;
        }
    }
    if (ca_ready) {
        mbedtls_ssl_conf_authmode(&upgraded->config, MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_rng(&upgraded->config, tls_random, NULL);
        if (mbedtls_ssl_setup(&upgraded->ssl, &upgraded->config) == 0 &&
            mbedtls_ssl_set_hostname(&upgraded->ssl, host) == 0) {
            mbedtls_ssl_set_bio(&upgraded->ssl, &upgraded->socket,
                                mbedtls_net_send, mbedtls_net_recv, NULL);
            const int64_t deadline = esp_timer_get_time() + (int64_t)timeout_ms * 1000;
            error = ESP_ERR_TIMEOUT;
            while (esp_timer_get_time() < deadline) {
                if (cancel && cancel(user)) {
                    error = ESP_ERR_INVALID_STATE;
                    break;
                }
                const int result = mbedtls_ssl_handshake(&upgraded->ssl);
                if (!result) {
                    const int record = mbedtls_ssl_get_max_out_record_payload(&upgraded->ssl);
                    if (record > 0) {
                        connection->record_bytes = (size_t)record;
                        *out = connection;
                        return ESP_OK;
                    }
                }
                if (result != MBEDTLS_ERR_SSL_WANT_READ && result != MBEDTLS_ERR_SSL_WANT_WRITE) {
                    error = ESP_FAIL;
                    break;
                }
                tls_wait(deadline);
            }
        }
    }
    solar_os_tls_close(connection);
    return error;
}

esp_err_t solar_os_tls_upgrade_socket(int fd, const char *host, uint32_t timeout_ms,
    solar_os_tls_cancel_fn cancel, void *user, solar_os_tls_connection_t **out)
{
    return tls_upgrade_socket(fd, host, NULL, timeout_ms, cancel, user, out);
}

static esp_err_t tls_io(solar_os_tls_connection_t *connection, void *buffer, size_t size,
    uint32_t timeout_ms, bool write, solar_os_tls_cancel_fn cancel, void *user, size_t *transferred)
{
    if (!transferred) return ESP_ERR_INVALID_ARG;
    *transferred = 0;
    if (!connection || (!buffer && size) || size > INT_MAX || timeout_ms > TLS_TIMEOUT_MAX_MS)
        return ESP_ERR_INVALID_ARG;
    if ((!connection->tls && !connection->upgraded) || (cancel && cancel(user))) return ESP_ERR_INVALID_STATE;
    if (!size) return ESP_OK;
    /* Keep each write within one record so a positive result does not leave
     * a following record pending in the SDK. */
    if (write && size > connection->record_bytes) size = connection->record_bytes;

    const int64_t deadline = esp_timer_get_time() + (int64_t)timeout_ms * 1000;
    esp_err_t error = ESP_ERR_TIMEOUT;
    do {
        const ssize_t count = connection->upgraded ?
            (write ? mbedtls_ssl_write(&connection->upgraded->ssl, buffer, size) :
                     mbedtls_ssl_read(&connection->upgraded->ssl, buffer, size)) :
            (write ? esp_tls_conn_write(connection->tls, buffer, size) :
                     esp_tls_conn_read(connection->tls, buffer, size));
        if (count >= 0 && (!write || count > 0) && (size_t)count <= size) {
            *transferred = (size_t)count;
            return ESP_OK;
        }
        if (count != ESP_TLS_ERR_SSL_WANT_READ && count != ESP_TLS_ERR_SSL_WANT_WRITE) {
            error = ESP_FAIL;
            break;
        }
        tls_wait(deadline);
        if (cancel && cancel(user)) {
            error = ESP_ERR_INVALID_STATE;
            break;
        }
    } while (esp_timer_get_time() < deadline);

    if (write || error == ESP_FAIL) tls_disconnect(connection);
    return error;
}

esp_err_t solar_os_tls_read(solar_os_tls_connection_t *connection, void *buffer, size_t size,
    uint32_t timeout_ms, solar_os_tls_cancel_fn cancel, void *user, size_t *transferred)
{
    return tls_io(connection, buffer, size, timeout_ms, false, cancel, user, transferred);
}

esp_err_t solar_os_tls_write(solar_os_tls_connection_t *connection, const void *buffer, size_t size,
    uint32_t timeout_ms, solar_os_tls_cancel_fn cancel, void *user, size_t *transferred)
{
    return tls_io(connection, (void *)buffer, size, timeout_ms, true, cancel, user, transferred);
}
