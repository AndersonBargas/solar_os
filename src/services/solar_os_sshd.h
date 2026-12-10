#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * SSH-2 server transport used by the sshd job.
 *
 * The protocol engine is independent of FreeRTOS, lwIP and SolarOS storage:
 * callers supply the byte-stream transport, the clock and the random source,
 * then attach a shell to the session channel.  The engine runs entirely in
 * the caller's task, so the port read and port write callbacks must be
 * invoked from the same task.
 */

#define SOLAR_OS_SSHD_DEFAULT_PORT 22U
#define SOLAR_OS_SSHD_DEFAULT_COLS 80U
#define SOLAR_OS_SSHD_DEFAULT_ROWS 24U
#define SOLAR_OS_SSHD_PASSWORD_MAX 64U
#define SOLAR_OS_SSHD_TERMINAL_MAX 32U
#define SOLAR_OS_SSHD_MAX_PACKET_LIMIT 16384U

typedef esp_err_t (*solar_os_sshd_read_fn)(void *user,
                                           uint8_t *data,
                                           size_t len,
                                           uint32_t timeout_ms,
                                           size_t *read_len);
/* Non-blocking transport write: store as much as possible in *written and
 * return ESP_ERR_TIMEOUT when the transport cannot accept more right now. */
typedef esp_err_t (*solar_os_sshd_write_fn)(void *user,
                                            const uint8_t *data,
                                            size_t len,
                                            size_t *written);
typedef int (*solar_os_sshd_rng_fn)(void *user, unsigned char *out, size_t len);
typedef uint32_t (*solar_os_sshd_now_fn)(void *user);
typedef void (*solar_os_sshd_window_fn)(void *user,
                                        uint16_t cols,
                                        uint16_t rows);

typedef struct {
    solar_os_sshd_read_fn read;
    solar_os_sshd_write_fn write;
    void *io_user;
    solar_os_sshd_rng_fn rng;
    void *rng_user;
    solar_os_sshd_now_fn now_ms;
    void *time_user;
    /* Optional terminal resize notification for an attached shell. */
    solar_os_sshd_window_fn window_change;
    void *window_user;
    /* 32-byte big-endian P-256 private scalar.  The matching public point is
     * derived during create.  The caller owns the buffer. */
    const uint8_t *host_key_secret;
    size_t host_key_secret_len;
    /* Identity shown in the pre-authentication banner.  Any SSH user name is
     * accepted; a NULL or empty password enables unauthenticated login. */
    const char *host_name;
    const char *password;
    /* Software version without the "SSH-2.0-" prefix. */
    const char *software_version;
    uint32_t handshake_timeout_ms;
    uint32_t auth_timeout_ms;
    uint16_t max_packet;
} solar_os_sshd_config_t;

typedef struct solar_os_sshd solar_os_sshd_t;

/* Storage size and alignment are provided so callers can place the engine in
 * SolarOS memory.  Pass a zeroed, suitably aligned region of at least
 * solar_os_sshd_size() bytes. */
size_t solar_os_sshd_size(void);
esp_err_t solar_os_sshd_create(void *storage,
                               size_t storage_size,
                               const solar_os_sshd_config_t *config,
                               solar_os_sshd_t **server);
void solar_os_sshd_destroy(solar_os_sshd_t *server);

/* Version exchange, key exchange and user authentication. */
esp_err_t solar_os_sshd_handshake(solar_os_sshd_t *server, uint32_t timeout_ms);
/* After authentication, wait for the client to open the session channel and
 * request the interactive shell.  Other channel requests are answered here. */
esp_err_t solar_os_sshd_wait_shell(solar_os_sshd_t *server, uint32_t timeout_ms);

bool solar_os_sshd_has_pty(const solar_os_sshd_t *server);
uint16_t solar_os_sshd_cols(const solar_os_sshd_t *server);
uint16_t solar_os_sshd_rows(const solar_os_sshd_t *server);
void solar_os_sshd_terminal_type(const solar_os_sshd_t *server,
                                 char *buffer,
                                 size_t buffer_len);
bool solar_os_sshd_is_disconnected(const solar_os_sshd_t *server);

/* Session channel byte stream, normally mapped to a SolarOS port. */
esp_err_t solar_os_sshd_read_channel(solar_os_sshd_t *server,
                                     uint8_t *data,
                                     size_t len,
                                     uint32_t timeout_ms,
                                     size_t *read_len);
esp_err_t solar_os_sshd_write_channel(solar_os_sshd_t *server,
                                      const uint8_t *data,
                                      size_t len,
                                      uint32_t timeout_ms);

/* Drain coalesced channel data and queued transport bytes, processing inbound
 * packets (including a client rekey) when the peer needs to catch up.  Returns
 * ESP_OK only when both buffers are empty; ESP_ERR_TIMEOUT when output remains
 * at the deadline. */
esp_err_t solar_os_sshd_flush(solar_os_sshd_t *server, uint32_t timeout_ms);

/* Best-effort EOF/CLOSE for the session channel and a disconnect notice. */
void solar_os_sshd_shutdown(solar_os_sshd_t *server);

#ifdef SSHD_TEST
bool solar_os_sshd_test_channel_packet_limit(uint32_t advertised,
                                             uint32_t *limit);
void solar_os_sshd_test_clear_rx(solar_os_sshd_t *server);
void solar_os_sshd_test_set_local_window(solar_os_sshd_t *server,
                                         uint32_t remaining);
uint32_t solar_os_sshd_test_local_window(const solar_os_sshd_t *server);
esp_err_t solar_os_sshd_test_inject_channel_data(solar_os_sshd_t *server,
                                                  const uint8_t *data,
                                                  size_t len);
typedef struct {
    uint32_t tx_seq;
    size_t tx_len;
    bool tx_active;
    uint8_t tx_nonce[16];
} solar_os_sshd_test_tx_state_t;

void solar_os_sshd_test_tx_state(const solar_os_sshd_t *server,
                                 solar_os_sshd_test_tx_state_t *state);
void solar_os_sshd_test_saturate_tx(solar_os_sshd_t *server);
#endif

/* OpenSSH-style "SHA256:<base64>" host key fingerprint. */
esp_err_t solar_os_sshd_fingerprint(const solar_os_sshd_t *server,
                                    char *buffer,
                                    size_t buffer_len);

#ifdef __cplusplus
}
#endif
