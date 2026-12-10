/*
 * Minimal SSH-2 server transport for SolarOS.
 *
 * Supported algorithms:
 *   key exchange: curve25519-sha256, curve25519-sha256@libssh.org
 *   host key:     ecdsa-sha2-nistp256
 *   encryption:   aes128-ctr, aes256-ctr
 *   integrity:    hmac-sha2-256
 *   compression:  none
 *
 * The implementation follows RFC 4251-4254, RFC 5656, RFC 8731 and the
 * OpenSSH channel protocol.  It deliberately runs in the caller's task and
 * performs no allocation of its own.
 */

#include "solar_os_sshd.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "mbedtls/aes.h"
#include "mbedtls/base64.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"

#define SSHD_MAGIC 0x534F5344U
#define SSHD_RX_CAP (SOLAR_OS_SSHD_MAX_PACKET_LIMIT + 4U + 255U + 32U + 16U)
#define SSHD_TX_CAP SSHD_RX_CAP
#define SSHD_KEXINIT_CAP 8192U
#define SSHD_HOST_BLOB_CAP 128U
#define SSHD_VERSION_CAP 128U
#define SSHD_INPUT_CAP 12288U
#define SSHD_TX_QUEUE_CAP 32768U
#define SSHD_TX_CONTROL_RESERVE 4096U
#define SSHD_TX_DATA_LIMIT (SSHD_TX_QUEUE_CAP - SSHD_TX_CONTROL_RESERVE)
#define SSHD_PENDING_CAP 8192U
#define SSHD_INPUT_ADJUST_THRESHOLD 2048U
#define SSHD_LOCAL_WINDOW 8192U
#define SSHD_REMOTE_WINDOW_CAP 0x7FFFFFFFU
#define SSHD_CHANNEL_DATA_MAX 8192U
#define SSHD_MAC_LEN 32U
#define SSHD_MAX_AUTH_FAILURES 6U
#define SSHD_DEFAULT_HANDSHAKE_TIMEOUT_MS 30000U
#define SSHD_DEFAULT_AUTH_TIMEOUT_MS 30000U
#define SSHD_IO_TIMEOUT_MS 100U

/* Transport message numbers (RFC 4253, RFC 4254, RFC 5656). */
enum {
    SSHD_MSG_DISCONNECT = 1,
    SSHD_MSG_IGNORE = 2,
    SSHD_MSG_UNIMPLEMENTED = 3,
    SSHD_MSG_DEBUG = 4,
    SSHD_MSG_SERVICE_REQUEST = 5,
    SSHD_MSG_SERVICE_ACCEPT = 6,
    SSHD_MSG_EXT_INFO = 7,
    SSHD_MSG_KEXINIT = 20,
    SSHD_MSG_NEWKEYS = 21,
    SSHD_MSG_KEX_ECDH_INIT = 30,
    SSHD_MSG_KEX_ECDH_REPLY = 31,
    SSHD_MSG_USERAUTH_REQUEST = 50,
    SSHD_MSG_USERAUTH_FAILURE = 51,
    SSHD_MSG_USERAUTH_SUCCESS = 52,
    SSHD_MSG_USERAUTH_BANNER = 53,
    SSHD_MSG_GLOBAL_REQUEST = 80,
    SSHD_MSG_REQUEST_SUCCESS = 81,
    SSHD_MSG_REQUEST_FAILURE = 82,
    SSHD_MSG_CHANNEL_OPEN = 90,
    SSHD_MSG_CHANNEL_OPEN_CONFIRMATION = 91,
    SSHD_MSG_CHANNEL_OPEN_FAILURE = 92,
    SSHD_MSG_CHANNEL_WINDOW_ADJUST = 93,
    SSHD_MSG_CHANNEL_DATA = 94,
    SSHD_MSG_CHANNEL_EXTENDED_DATA = 95,
    SSHD_MSG_CHANNEL_EOF = 96,
    SSHD_MSG_CHANNEL_CLOSE = 97,
    SSHD_MSG_CHANNEL_REQUEST = 98,
    SSHD_MSG_CHANNEL_SUCCESS = 99,
    SSHD_MSG_CHANNEL_FAILURE = 100,
};

enum {
    SSHD_DISCONNECT_PROTOCOL_ERROR = 2,
    SSHD_DISCONNECT_KEY_EXCHANGE_FAILED = 3,
    SSHD_DISCONNECT_MAC_ERROR = 5,
    SSHD_DISCONNECT_SERVICE_NOT_AVAILABLE = 7,
    SSHD_DISCONNECT_BY_APPLICATION = 11,
    SSHD_OPEN_ADMINISTRATIVELY_PROHIBITED = 1,
    SSHD_OPEN_UNKNOWN_CHANNEL_TYPE = 3,
    SSHD_OPEN_RESOURCE_SHORTAGE = 4,
};

typedef enum {
    SSHD_CIPHER_NONE = 0,
    SSHD_CIPHER_AES128_CTR,
    SSHD_CIPHER_AES256_CTR,
} sshd_cipher_t;

typedef struct {
    bool active;
    sshd_cipher_t cipher;
    uint8_t key[32];
    size_t key_len;
    uint8_t mac_key[32];
    uint8_t nonce[16];
    size_t nc_off;
    uint8_t stream_block[16];
    uint32_t seq;
    mbedtls_aes_context aes;
    mbedtls_md_context_t hmac;
    bool hmac_ready;
} sshd_direction_t;

typedef struct {
    bool valid;
    sshd_cipher_t cipher;
    uint8_t key[32];
    size_t key_len;
    uint8_t mac_key[32];
    uint8_t iv[16];
} sshd_pending_keys_t;

struct solar_os_sshd {
    uint32_t magic;
    solar_os_sshd_config_t cfg;
    char host_name[64];
    char password[SOLAR_OS_SSHD_PASSWORD_MAX + 1U];
    char software_version[80];
    char server_version[SSHD_VERSION_CAP];
    char client_version[SSHD_VERSION_CAP];
    size_t server_version_len;
    size_t client_version_len;

    bool initialized;
    bool version_exchanged;
    bool authenticated;
    bool service_requested;
    bool channel_open;
    bool shell_requested;
    bool pty_requested;
    bool client_eof;
    bool client_closed;
    bool disconnected;
    bool sent_disconnect;

    bool kexinit_sent;
    bool kex_ready;
    bool newkeys_sent;
    bool newkeys_received;
    bool ignore_next_kex_packet;
    bool first_kex_done;
    size_t kexinit_client_len;
    size_t kexinit_server_len;
    uint8_t kexinit_client[SSHD_KEXINIT_CAP];
    uint8_t kexinit_server[SSHD_KEXINIT_CAP];
    uint8_t session_id[32];
    bool session_id_valid;
    uint8_t exchange_hash[32];
    uint8_t shared_be[32];
    size_t shared_be_len;
    uint8_t host_key_blob[SSHD_HOST_BLOB_CAP];
    size_t host_key_blob_len;
    sshd_cipher_t enc_c2s;
    sshd_cipher_t enc_s2c;

    mbedtls_ecp_group p256;
    mbedtls_mpi host_d;
    mbedtls_ecp_point host_q;
    mbedtls_ecp_group x25519;

    sshd_direction_t rx;
    sshd_direction_t tx;
    sshd_pending_keys_t pending_c2s;
    sshd_pending_keys_t pending_s2c;

    uint8_t rx_raw[SSHD_RX_CAP];
    size_t rx_len;
    size_t rx_plain;
    uint8_t tx_raw[SSHD_TX_CAP];
    uint8_t tx_queue[SSHD_TX_QUEUE_CAP];
    size_t tx_head;
    size_t tx_tail;
    size_t tx_len;
    bool tx_pumping;
    uint8_t payload[SOLAR_OS_SSHD_MAX_PACKET_LIMIT + 512U];
    uint8_t channel_payload[SSHD_CHANNEL_DATA_MAX + 16U];
    uint8_t pending[SSHD_PENDING_CAP];
    size_t pending_len;

    uint32_t local_channel;
    uint32_t remote_channel;
    bool remote_channel_valid;
    uint32_t remote_window;
    uint32_t remote_max_packet;
    uint32_t local_window_adjust;
    uint32_t local_window_remaining;

    char terminal_type[SOLAR_OS_SSHD_TERMINAL_MAX];
    uint16_t cols;
    uint16_t rows;

    uint8_t input[SSHD_INPUT_CAP];
    size_t input_head;
    size_t input_tail;
    size_t input_len;

    uint8_t auth_failures;
};

typedef struct {
    uint8_t *data;
    size_t capacity;
    size_t length;
    bool overflow;
} sshd_writer_t;

typedef struct {
    const uint8_t *data;
    size_t length;
    size_t offset;
    bool bad;
} sshd_reader_t;

static void sshd_writer_init(sshd_writer_t *writer, uint8_t *data, size_t capacity)
{
    writer->data = data;
    writer->capacity = capacity;
    writer->length = 0;
    writer->overflow = false;
}

static void sshd_writer_bytes(sshd_writer_t *writer, const void *data, size_t len)
{
    if (writer->overflow || len > writer->capacity - writer->length) {
        writer->overflow = true;
        return;
    }
    if (len > 0) {
        memcpy(writer->data + writer->length, data, len);
        writer->length += len;
    }
}

static void sshd_writer_u8(sshd_writer_t *writer, uint8_t value)
{
    sshd_writer_bytes(writer, &value, 1);
}

static void sshd_writer_u32(sshd_writer_t *writer, uint32_t value)
{
    const uint8_t bytes[4] = {
        (uint8_t)(value >> 24),
        (uint8_t)(value >> 16),
        (uint8_t)(value >> 8),
        (uint8_t)value,
    };
    sshd_writer_bytes(writer, bytes, sizeof(bytes));
}

static void sshd_writer_string(sshd_writer_t *writer, const void *data, size_t len)
{
    sshd_writer_u32(writer, (uint32_t)len);
    sshd_writer_bytes(writer, data, len);
}

static void sshd_writer_cstring(sshd_writer_t *writer, const char *text)
{
    sshd_writer_string(writer, text, text != NULL ? strlen(text) : 0);
}

/* Positive mpint: minimal big-endian magnitude with a sign octet when bit 7
 * of the first magnitude byte is set. */
static void sshd_writer_mpint_bytes(sshd_writer_t *writer,
                                    const uint8_t *data,
                                    size_t len)
{
    while (len > 0 && data[0] == 0) {
        data++;
        len--;
    }
    if (len == 0) {
        sshd_writer_u32(writer, 0);
        return;
    }
    if ((data[0] & 0x80U) != 0) {
        const uint8_t zero = 0;
        if (writer->overflow || len + 1U > writer->capacity - writer->length) {
            writer->overflow = true;
            return;
        }
        sshd_writer_u32(writer, (uint32_t)(len + 1U));
        sshd_writer_bytes(writer, &zero, 1);
        sshd_writer_bytes(writer, data, len);
        return;
    }
    sshd_writer_string(writer, data, len);
}

static void sshd_writer_mpint_mpi(sshd_writer_t *writer, const mbedtls_mpi *value)
{
    uint8_t buffer[33];
    const size_t size = mbedtls_mpi_size(value);
    if (size > sizeof(buffer) - 1U) {
        writer->overflow = true;
        return;
    }
    if (mbedtls_mpi_write_binary(value, buffer, size) != 0) {
        writer->overflow = true;
        return;
    }
    sshd_writer_mpint_bytes(writer, buffer, size);
}

static bool sshd_reader_bytes(sshd_reader_t *reader, void *out, size_t len)
{
    if (reader->bad || len > reader->length - reader->offset) {
        reader->bad = true;
        return false;
    }
    if (out != NULL && len > 0) {
        memcpy(out, reader->data + reader->offset, len);
    }
    reader->offset += len;
    return true;
}

static bool sshd_reader_u8(sshd_reader_t *reader, uint8_t *value)
{
    return sshd_reader_bytes(reader, value, 1);
}

static bool sshd_reader_u32(sshd_reader_t *reader, uint32_t *value)
{
    uint8_t bytes[4];
    if (!sshd_reader_bytes(reader, bytes, sizeof(bytes))) {
        return false;
    }
    *value = ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
             ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
    return true;
}

static bool sshd_reader_string(sshd_reader_t *reader,
                               const uint8_t **data,
                               size_t *len)
{
    uint32_t size = 0;
    if (!sshd_reader_u32(reader, &size)) {
        return false;
    }
    if (size > reader->length - reader->offset) {
        reader->bad = true;
        return false;
    }
    if (data != NULL) {
        *data = reader->data + reader->offset;
    }
    if (len != NULL) {
        *len = size;
    }
    reader->offset += size;
    return true;
}

static uint32_t sshd_now_ms(solar_os_sshd_t *server)
{
    return server->cfg.now_ms != NULL ? server->cfg.now_ms(server->cfg.time_user) : 0;
}

static int32_t sshd_ms_remaining(solar_os_sshd_t *server, uint32_t deadline)
{
    return (int32_t)(deadline - sshd_now_ms(server));
}

static int sshd_random(solar_os_sshd_t *server, uint8_t *data, size_t len)
{
    if (server->cfg.rng == NULL) {
        return -1;
    }
    return server->cfg.rng(server->cfg.rng_user, data, len);
}

static bool sshd_constant_time_equal(const uint8_t *a,
                                     const uint8_t *b,
                                     size_t len)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static bool sshd_password_equal(const char *entered, const char *expected)
{
    const size_t entered_len = strlen(entered);
    const size_t expected_len = strlen(expected);
    if (entered_len != expected_len) {
        return false;
    }
    return sshd_constant_time_equal((const uint8_t *)entered,
                                    (const uint8_t *)expected,
                                    entered_len);
}

/* Returns the index in choices of the first name in the client's
 * comma-separated list that the server supports, or -1. */
static int sshd_pick_name(const uint8_t *list,
                          size_t list_len,
                          const char *const *choices,
                          size_t choice_count)
{
    size_t start = 0;
    while (start <= list_len) {
        size_t end = start;
        while (end < list_len && list[end] != ',') {
            end++;
        }
        const size_t token_len = end - start;
        for (size_t i = 0; i < choice_count; i++) {
            const size_t choice_len = strlen(choices[i]);
            if (token_len == choice_len &&
                memcmp(list + start, choices[i], choice_len) == 0) {
                return (int)i;
            }
        }
        if (end >= list_len) {
            break;
        }
        start = end + 1U;
    }
    return -1;
}

static bool sshd_first_name_is(const uint8_t *list,
                               size_t list_len,
                               const char *name)
{
    size_t end = 0;
    while (end < list_len && list[end] != ',') {
        end++;
    }
    const size_t name_len = strlen(name);
    return end == name_len && memcmp(list, name, name_len) == 0;
}

static size_t sshd_cipher_key_len(sshd_cipher_t cipher){
    switch (cipher) {
    case SSHD_CIPHER_AES128_CTR:
        return 16;
    case SSHD_CIPHER_AES256_CTR:
        return 32;
    default:
        return 0;
    }
}

static void sshd_direction_reset(sshd_direction_t *direction)
{
    direction->active = false;
    direction->cipher = SSHD_CIPHER_NONE;
    direction->key_len = 0;
    memset(direction->key, 0, sizeof(direction->key));
    memset(direction->mac_key, 0, sizeof(direction->mac_key));
    memset(direction->nonce, 0, sizeof(direction->nonce));
    direction->nc_off = 0;
    memset(direction->stream_block, 0, sizeof(direction->stream_block));
    direction->seq = 0;
}

static esp_err_t sshd_input_append(solar_os_sshd_t *server,
                                   const uint8_t *data,
                                   size_t len)
{
    if (len == 0) {
        return ESP_OK;
    }
    if (len > SSHD_INPUT_CAP - server->input_len) {
        return ESP_ERR_NO_MEM;
    }
    const size_t first = SSHD_INPUT_CAP - server->input_head;
    const size_t head_len = len < first ? len : first;
    memcpy(server->input + server->input_head, data, head_len);
    if (len > head_len) {
        memcpy(server->input, data + head_len, len - head_len);
    }
    server->input_head = (server->input_head + len) % SSHD_INPUT_CAP;
    server->input_len += len;
    return ESP_OK;
}

static size_t sshd_input_take(solar_os_sshd_t *server, uint8_t *data, size_t len)
{
    const size_t count = len < server->input_len ? len : server->input_len;
    if (count == 0) {
        return 0;
    }
    const size_t first = SSHD_INPUT_CAP - server->input_tail;
    const size_t tail_len = count < first ? count : first;
    memcpy(data, server->input + server->input_tail, tail_len);
    if (count > tail_len) {
        memcpy(data + tail_len, server->input, count - tail_len);
    }
    server->input_tail = (server->input_tail + count) % SSHD_INPUT_CAP;
    server->input_len -= count;
    return count;
}

static esp_err_t sshd_process_one(solar_os_sshd_t *server, uint32_t timeout_ms);

static esp_err_t sshd_flush_tx(solar_os_sshd_t *server)
{
    while (server->tx_len > 0) {
        size_t chunk = SSHD_TX_QUEUE_CAP - server->tx_head;
        if (chunk > server->tx_len) {
            chunk = server->tx_len;
        }
        size_t written = 0;
        const esp_err_t err =
            server->cfg.write(server->cfg.io_user,
                              server->tx_queue + server->tx_head,
                              chunk,
                              &written);
        if (written > chunk) {
            server->disconnected = true;
            return ESP_FAIL;
        }
        if (written > 0) {
            server->tx_head = (server->tx_head + written) % SSHD_TX_QUEUE_CAP;
            server->tx_len -= written;
        }
        if (err == ESP_ERR_TIMEOUT) {
            return ESP_ERR_TIMEOUT;
        }
        if (err != ESP_OK) {
            server->disconnected = true;
            return ESP_FAIL;
        }
        if (written == 0) {
            return ESP_ERR_TIMEOUT;
        }
    }
    return ESP_OK;
}

static esp_err_t sshd_tx_ensure_space(solar_os_sshd_t *server,
                                      size_t needed,
                                      uint32_t timeout_ms)
{
    const uint32_t start = sshd_now_ms(server);
    for (;;) {
        const esp_err_t flush_err = sshd_flush_tx(server);
        if (flush_err == ESP_FAIL) {
            return flush_err;
        }
        if (needed <= SSHD_TX_QUEUE_CAP - server->tx_len) {
            return ESP_OK;
        }
        uint32_t remaining = UINT32_MAX;
        if (timeout_ms != UINT32_MAX) {
            const uint32_t elapsed = sshd_now_ms(server) - start;
            if (elapsed >= timeout_ms) {
                return ESP_ERR_TIMEOUT;
            }
            remaining = timeout_ms - elapsed;
        }
        if (server->tx_pumping) {
            return ESP_ERR_TIMEOUT;
        }
        const uint32_t slice = remaining < SSHD_IO_TIMEOUT_MS ?
            remaining : SSHD_IO_TIMEOUT_MS;
        server->tx_pumping = true;
        const esp_err_t err = sshd_process_one(server, slice);
        server->tx_pumping = false;
        if (err == ESP_ERR_TIMEOUT) {
            continue;
        }
        if (err != ESP_OK) {
            return err;
        }
    }
}

/* Queue an already encrypted packet.  This never processes inbound packets:
 * the caller must have reserved queue space first.  Re-entering the receive
 * path here would allow a control reply to take the sequence number of the
 * packet still waiting to be queued. */
static esp_err_t sshd_queue_tx(solar_os_sshd_t *server,
                               const uint8_t *data,
                               size_t len)
{
    if (data == NULL || len == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (len > SSHD_TX_QUEUE_CAP) {
        return ESP_ERR_INVALID_SIZE;
    }
    const esp_err_t flush_err = sshd_flush_tx(server);
    if (flush_err == ESP_FAIL) {
        return flush_err;
    }
    if (len > SSHD_TX_QUEUE_CAP - server->tx_len) {
        return ESP_ERR_TIMEOUT;
    }
    const size_t first = SSHD_TX_QUEUE_CAP - server->tx_tail;
    const size_t tail_len = len < first ? len : first;
    memcpy(server->tx_queue + server->tx_tail, data, tail_len);
    if (len > tail_len) {
        memcpy(server->tx_queue, data + tail_len, len - tail_len);
    }
    server->tx_tail = (server->tx_tail + len) % SSHD_TX_QUEUE_CAP;
    server->tx_len += len;
    const esp_err_t err = sshd_flush_tx(server);
    return err == ESP_ERR_TIMEOUT ? ESP_OK : err;
}

static esp_err_t sshd_read_raw(solar_os_sshd_t *server,
                               uint32_t timeout_ms,
                               size_t *read_len)
{
    if (read_len != NULL) {
        *read_len = 0;
    }
    if (server->cfg.read == NULL) {
        return ESP_ERR_INVALID_STATE;
    }
    if (server->rx_len >= sizeof(server->rx_raw)) {
        server->disconnected = true;
        return ESP_ERR_NO_MEM;
    }

    size_t got = 0;
    const esp_err_t err =
        server->cfg.read(server->cfg.io_user,
                         server->rx_raw + server->rx_len,
                         sizeof(server->rx_raw) - server->rx_len,
                         timeout_ms,
                         &got);
    if (got > 0) {
        server->rx_len += got;
        if (read_len != NULL) {
            *read_len = got;
        }
        return ESP_OK;
    }
    if (err == ESP_ERR_TIMEOUT || err == ESP_OK) {
        return ESP_ERR_TIMEOUT;
    }
    server->disconnected = true;
    return ESP_FAIL;
}

static esp_err_t sshd_send_packet_ex(solar_os_sshd_t *server,
                                     const uint8_t *payload,
                                     size_t payload_len,
                                     bool allow_after_close)
{
    if (payload == NULL || payload_len == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (server->disconnected && !allow_after_close) {
        return ESP_ERR_INVALID_STATE;
    }

    /* Reserve before computing padding or touching the cipher state: ensure
     * may process a peer NEWKEYS and change the cipher block size and MAC.
     * Use the largest padding (19) and always include a MAC; the actual
     * packet is never larger than this bound. */
    const size_t reserve_len =
        5U + payload_len + 19U + SSHD_MAC_LEN;
    const esp_err_t space_err =
        sshd_tx_ensure_space(server, reserve_len, SSHD_IO_TIMEOUT_MS);
    if (space_err != ESP_OK) {
        return space_err;
    }

    const size_t block_size = server->tx.active ? 16U : 8U;
    size_t padding = block_size - ((4U + 1U + payload_len) % block_size);
    if (padding < 4U) {
        padding += block_size;
    }
    const size_t packet_length = 1U + payload_len + padding;
    const size_t total = 4U + packet_length;
    if (packet_length > 0xFFFFFFFFU || total + SSHD_MAC_LEN > sizeof(server->tx_raw)) {
        return ESP_ERR_INVALID_SIZE;
    }

    uint8_t *packet = server->tx_raw;
    packet[0] = (uint8_t)(packet_length >> 24);
    packet[1] = (uint8_t)(packet_length >> 16);
    packet[2] = (uint8_t)(packet_length >> 8);
    packet[3] = (uint8_t)packet_length;
    packet[4] = (uint8_t)padding;
    memcpy(packet + 5, payload, payload_len);
    if (sshd_random(server, packet + 5 + payload_len, padding) != 0) {
        memset(packet + 5 + payload_len, 0, padding);
    }

    size_t mac_len = 0;
    if (server->tx.active) {
        if (!server->tx.hmac_ready) {
            return ESP_ERR_INVALID_STATE;
        }
        uint8_t mac[SSHD_MAC_LEN];
        uint8_t seq_bytes[4] = {
            (uint8_t)(server->tx.seq >> 24),
            (uint8_t)(server->tx.seq >> 16),
            (uint8_t)(server->tx.seq >> 8),
            (uint8_t)server->tx.seq,
        };
        int ret = mbedtls_md_hmac_reset(&server->tx.hmac);
        if (ret == 0) {
            ret = mbedtls_md_hmac_update(&server->tx.hmac,
                                         seq_bytes,
                                         sizeof(seq_bytes));
        }
        if (ret == 0) {
            ret = mbedtls_md_hmac_update(&server->tx.hmac, packet, total);
        }
        if (ret == 0) {
            ret = mbedtls_md_hmac_finish(&server->tx.hmac, mac);
        }
        if (ret != 0) {
            return ESP_FAIL;
        }

        size_t nc_off = 0;
        uint8_t stream_block[16];
        mbedtls_aes_crypt_ctr(&server->tx.aes,
                              total,
                              &nc_off,
                              server->tx.nonce,
                              stream_block,
                              packet,
                              packet);
        memcpy(packet + total, mac, sizeof(mac));
        mac_len = sizeof(mac);
    }

    const esp_err_t err = sshd_queue_tx(server, packet, total + mac_len);
    if (err != ESP_OK) {
        return err;
    }
    server->tx.seq++;
    return ESP_OK;
}

static esp_err_t sshd_send_packet(solar_os_sshd_t *server,
                                  const uint8_t *payload,
                                  size_t payload_len)
{
    return sshd_send_packet_ex(server, payload, payload_len, false);
}

static esp_err_t sshd_send_disconnect(solar_os_sshd_t *server,
                                      uint32_t reason,
                                      const char *message)
{
    if (server->sent_disconnect || server->disconnected) {
        return ESP_OK;
    }
    server->sent_disconnect = true;
    uint8_t payload[256];
    sshd_writer_t writer;
    sshd_writer_init(&writer, payload, sizeof(payload));
    sshd_writer_u8(&writer, SSHD_MSG_DISCONNECT);
    sshd_writer_u32(&writer, reason);
    sshd_writer_cstring(&writer, message != NULL ? message : "");
    sshd_writer_cstring(&writer, "");
    if (writer.overflow) {
        return ESP_ERR_INVALID_SIZE;
    }
    return sshd_send_packet_ex(server, payload, writer.length, true);
}

static esp_err_t sshd_decrypt_rx_prefix(solar_os_sshd_t *server, size_t target)
{
    if (!server->rx.active || target <= server->rx_plain) {
        return ESP_OK;
    }
    if (target > server->rx_len) {
        return ESP_ERR_INVALID_SIZE;
    }
    uint8_t *data = server->rx_raw + server->rx_plain;
    const size_t len = target - server->rx_plain;
    mbedtls_aes_crypt_ctr(&server->rx.aes,
                          len,
                          &server->rx.nc_off,
                          server->rx.nonce,
                          server->rx.stream_block,
                          data,
                          data);
    server->rx_plain = target;
    return ESP_OK;
}

/* Returns 1 when a complete packet is available in *payload, 0 when more
 * octets are needed, and -1 on a fatal protocol error. */
static int sshd_try_parse_packet(solar_os_sshd_t *server,
                                 const uint8_t **payload,
                                 size_t *payload_len)
{
    *payload = NULL;
    *payload_len = 0;

    if (server->rx_len < 4) {
        return 0;
    }
    if (server->rx.active && sshd_decrypt_rx_prefix(server, 4) != ESP_OK) {
        return -1;
    }
    const uint32_t packet_length =
        ((uint32_t)server->rx_raw[0] << 24) |
        ((uint32_t)server->rx_raw[1] << 16) |
        ((uint32_t)server->rx_raw[2] << 8) |
        (uint32_t)server->rx_raw[3];
    if (packet_length < 6U ||
        packet_length > (uint32_t)server->cfg.max_packet + 512U ||
        4U + packet_length + SSHD_MAC_LEN > sizeof(server->rx_raw)) {
        (void)sshd_send_disconnect(server,
                                   SSHD_DISCONNECT_PROTOCOL_ERROR,
                                   "invalid packet length");
        return -1;
    }
    const size_t plain_total = 4U + packet_length;
    const size_t mac_len = server->rx.active ? SSHD_MAC_LEN : 0U;
    if (server->rx_len < plain_total + mac_len) {
        return 0;
    }
    if (sshd_decrypt_rx_prefix(server, plain_total) != ESP_OK) {
        return -1;
    }

    if (server->rx.active) {
        if (!server->rx.hmac_ready) {
            return -1;
        }
        uint8_t expected[SSHD_MAC_LEN];
        uint8_t seq_bytes[4] = {
            (uint8_t)(server->rx.seq >> 24),
            (uint8_t)(server->rx.seq >> 16),
            (uint8_t)(server->rx.seq >> 8),
            (uint8_t)server->rx.seq,
        };
        int ret = mbedtls_md_hmac_reset(&server->rx.hmac);
        if (ret == 0) {
            ret = mbedtls_md_hmac_update(&server->rx.hmac,
                                         seq_bytes,
                                         sizeof(seq_bytes));
        }
        if (ret == 0) {
            ret = mbedtls_md_hmac_update(&server->rx.hmac,
                                         server->rx_raw,
                                         plain_total);
        }
        if (ret == 0) {
            ret = mbedtls_md_hmac_finish(&server->rx.hmac, expected);
        }
        if (ret != 0) {
            return -1;
        }
        if (!sshd_constant_time_equal(expected,
                                      server->rx_raw + plain_total,
                                      SSHD_MAC_LEN)) {
            (void)sshd_send_disconnect(server,
                                       SSHD_DISCONNECT_MAC_ERROR,
                                       "corrupted packet");
            return -1;
        }
    }

    const uint8_t padding_len = server->rx_raw[4];
    if (padding_len < 4U || (size_t)padding_len + 2U > (size_t)packet_length) {
        return -1;
    }
    const size_t body_len = (size_t)packet_length - 1U - padding_len;
    if (body_len == 0) {
        return -1;
    }
    if (body_len > sizeof(server->payload)) {
        return -1;
    }
    memcpy(server->payload, server->rx_raw + 5, body_len);
    *payload = server->payload;
    *payload_len = body_len;

    const size_t consumed = plain_total + mac_len;
    const size_t remaining = server->rx_len - consumed;
    if (remaining > 0) {
        memmove(server->rx_raw, server->rx_raw + consumed, remaining);
    }
    server->rx_len = remaining;
    server->rx_plain = 0;
    server->rx.seq++;
    return 1;
}

static esp_err_t sshd_wait_for_packet(solar_os_sshd_t *server,
                                      uint32_t timeout_ms,
                                      const uint8_t **payload,
                                      size_t *payload_len)
{
    const uint32_t start = sshd_now_ms(server);
    for (;;) {
        const int parsed = sshd_try_parse_packet(server, payload, payload_len);
        if (parsed > 0) {
            return ESP_OK;
        }
        if (parsed < 0) {
            return ESP_FAIL;
        }

        uint32_t remaining = timeout_ms;
        if (timeout_ms != UINT32_MAX) {
            const uint32_t elapsed = sshd_now_ms(server) - start;
            if (elapsed >= timeout_ms) {
                return ESP_ERR_TIMEOUT;
            }
            remaining = timeout_ms - elapsed;
        }
        if (remaining > SSHD_IO_TIMEOUT_MS) {
            remaining = SSHD_IO_TIMEOUT_MS;
        }
        const esp_err_t err = sshd_read_raw(server, remaining, NULL);
        if (err != ESP_OK && err != ESP_ERR_TIMEOUT) {
            return err;
        }
    }
}

static esp_err_t sshd_hash_exchange(solar_os_sshd_t *server,
                                    const uint8_t *q_client,
                                    size_t q_client_len,
                                    const uint8_t *q_server,
                                    size_t q_server_len,
                                    uint8_t hash[32])
{
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    if (mbedtls_sha256_starts(&ctx, 0) != 0) {
        mbedtls_sha256_free(&ctx);
        return ESP_FAIL;
    }

    uint8_t header[4];
    const struct {
        const uint8_t *data;
        size_t len;
    } strings[] = {
        {(const uint8_t *)server->client_version, server->client_version_len},
        {(const uint8_t *)server->server_version, server->server_version_len},
        {server->kexinit_client, server->kexinit_client_len},
        {server->kexinit_server, server->kexinit_server_len},
        {server->host_key_blob, server->host_key_blob_len},
        {q_client, q_client_len},
        {q_server, q_server_len},
    };
    for (size_t i = 0; i < sizeof(strings) / sizeof(strings[0]); i++) {
        const uint32_t len = (uint32_t)strings[i].len;
        header[0] = (uint8_t)(len >> 24);
        header[1] = (uint8_t)(len >> 16);
        header[2] = (uint8_t)(len >> 8);
        header[3] = (uint8_t)len;
        (void)mbedtls_sha256_update(&ctx, header, sizeof(header));
        (void)mbedtls_sha256_update(&ctx, strings[i].data, strings[i].len);
    }

    /* K is the X25519 output reinterpreted as a big-endian integer. */
    uint8_t mpint[34];
    size_t mpint_len = 0;
    {
        size_t first = 0;
        while (first < server->shared_be_len && server->shared_be[first] == 0) {
            first++;
        }
        size_t magnitude = server->shared_be_len - first;
        const bool sign = magnitude > 0 &&
            (server->shared_be[first] & 0x80U) != 0;
        mpint_len = magnitude + (sign ? 1U : 0U);
        if (mpint_len > sizeof(mpint)) {
            mbedtls_sha256_free(&ctx);
            return ESP_ERR_INVALID_SIZE;
        }
        size_t offset = 0;
        if (sign) {
            mpint[offset++] = 0;
        }
        if (magnitude > 0) {
            memcpy(mpint + offset, server->shared_be + first, magnitude);
        }
    }
    header[0] = (uint8_t)(mpint_len >> 24);
    header[1] = (uint8_t)(mpint_len >> 16);
    header[2] = (uint8_t)(mpint_len >> 8);
    header[3] = (uint8_t)mpint_len;
    (void)mbedtls_sha256_update(&ctx, header, sizeof(header));
    (void)mbedtls_sha256_update(&ctx, mpint, mpint_len);

    const int ret = mbedtls_sha256_finish(&ctx, hash);
    mbedtls_sha256_free(&ctx);
    return ret == 0 ? ESP_OK : ESP_FAIL;
}

static esp_err_t sshd_derive_key(solar_os_sshd_t *server,
                                 char letter,
                                 uint8_t *out,
                                 size_t need)
{
    if (need > 32U) {
        return ESP_ERR_INVALID_SIZE;
    }
    uint8_t mpint[34];
    size_t mpint_len = 0;
    size_t first = 0;
    while (first < server->shared_be_len && server->shared_be[first] == 0) {
        first++;
    }
    const size_t magnitude = server->shared_be_len - first;
    const bool sign = magnitude > 0 && (server->shared_be[first] & 0x80U) != 0;
    mpint_len = magnitude + (sign ? 1U : 0U);
    if (mpint_len > sizeof(mpint)) {
        return ESP_ERR_INVALID_SIZE;
    }
    size_t offset = 0;
    if (sign) {
        mpint[offset++] = 0;
    }
    if (magnitude > 0) {
        memcpy(mpint + offset, server->shared_be + first, magnitude);
    }

    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    if (mbedtls_sha256_starts(&ctx, 0) != 0) {
        mbedtls_sha256_free(&ctx);
        return ESP_FAIL;
    }
    uint8_t header[4] = {
        (uint8_t)(mpint_len >> 24),
        (uint8_t)(mpint_len >> 16),
        (uint8_t)(mpint_len >> 8),
        (uint8_t)mpint_len,
    };
    (void)mbedtls_sha256_update(&ctx, header, sizeof(header));
    (void)mbedtls_sha256_update(&ctx, mpint, mpint_len);
    (void)mbedtls_sha256_update(&ctx, server->exchange_hash, 32);
    (void)mbedtls_sha256_update(&ctx, (const uint8_t *)&letter, 1);
    (void)mbedtls_sha256_update(&ctx, server->session_id, 32);
    uint8_t digest[32];
    const int ret = mbedtls_sha256_finish(&ctx, digest);
    mbedtls_sha256_free(&ctx);
    if (ret != 0) {
        return ESP_FAIL;
    }
    memcpy(out, digest, need);
    return ESP_OK;
}

static esp_err_t sshd_install_keys(sshd_direction_t *direction,
                                   const sshd_pending_keys_t *pending)
{
    if (!pending->valid || pending->key_len == 0) {
        return ESP_ERR_INVALID_STATE;
    }
    const int bits = (int)(pending->key_len * 8U);
    const int ret = mbedtls_aes_setkey_enc(&direction->aes, pending->key, bits);
    if (ret != 0) {
        return ESP_FAIL;
    }
    direction->cipher = pending->cipher;
    memcpy(direction->key, pending->key, pending->key_len);
    direction->key_len = pending->key_len;
    memcpy(direction->mac_key, pending->mac_key, sizeof(direction->mac_key));
    if (mbedtls_md_hmac_starts(&direction->hmac,
                               direction->mac_key,
                               sizeof(direction->mac_key)) != 0) {
        return ESP_FAIL;
    }
    direction->hmac_ready = true;
    memcpy(direction->nonce, pending->iv, sizeof(direction->nonce));
    direction->nc_off = 0;
    memset(direction->stream_block, 0, sizeof(direction->stream_block));
    direction->active = true;
    return ESP_OK;
}

static esp_err_t sshd_send_kexinit(solar_os_sshd_t *server)
{
    static const char kex_list[] =
        "curve25519-sha256,curve25519-sha256@libssh.org";
    static const char host_list[] = "ecdsa-sha2-nistp256";
    static const char enc_list[] = "aes128-ctr,aes256-ctr";
    static const char mac_list[] = "hmac-sha2-256";
    static const char comp_list[] = "none";

    uint8_t cookie[16];
    if (sshd_random(server, cookie, sizeof(cookie)) != 0) {
        memset(cookie, 0, sizeof(cookie));
    }
    uint8_t payload[1024];
    sshd_writer_t writer;
    sshd_writer_init(&writer, payload, sizeof(payload));
    sshd_writer_u8(&writer, SSHD_MSG_KEXINIT);
    sshd_writer_bytes(&writer, cookie, sizeof(cookie));
    sshd_writer_cstring(&writer, kex_list);
    sshd_writer_cstring(&writer, host_list);
    sshd_writer_cstring(&writer, enc_list);
    sshd_writer_cstring(&writer, enc_list);
    sshd_writer_cstring(&writer, mac_list);
    sshd_writer_cstring(&writer, mac_list);
    sshd_writer_cstring(&writer, comp_list);
    sshd_writer_cstring(&writer, comp_list);
    sshd_writer_cstring(&writer, "");
    sshd_writer_cstring(&writer, "");
    sshd_writer_u8(&writer, 0);
    sshd_writer_u32(&writer, 0);
    if (writer.overflow || writer.length > sizeof(server->kexinit_server)) {
        return ESP_ERR_INVALID_SIZE;
    }
    memcpy(server->kexinit_server, payload, writer.length);
    server->kexinit_server_len = writer.length;

    const esp_err_t err = sshd_send_packet(server, payload, writer.length);
    if (err != ESP_OK) {
        return err;
    }
    server->kexinit_sent = true;
    return ESP_OK;
}

static esp_err_t sshd_handle_kexinit(solar_os_sshd_t *server,
                                     const uint8_t *payload,
                                     size_t payload_len)
{
    static const char *const kex_choices[] = {
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
    };
    static const char *const host_choices[] = {
        "ecdsa-sha2-nistp256",
    };
    static const char *const enc_choices[] = {
        "aes128-ctr",
        "aes256-ctr",
    };
    static const char *const mac_choices[] = {
        "hmac-sha2-256",
    };
    static const char *const comp_choices[] = {
        "none",
    };

    if (payload_len < 17U || payload_len > sizeof(server->kexinit_client)) {
        return ESP_ERR_INVALID_SIZE;
    }
    memcpy(server->kexinit_client, payload, payload_len);
    server->kexinit_client_len = payload_len;

    const bool rekey = server->first_kex_done;
    if (rekey) {
        server->kexinit_sent = false;
        server->newkeys_sent = false;
        server->newkeys_received = false;
        server->kex_ready = false;
        server->ignore_next_kex_packet = false;
    }

    sshd_reader_t reader = {
        .data = payload,
        .length = payload_len,
        .offset = 17, /* message type and 16-byte cookie */
        .bad = false,
    };
    const uint8_t *kex = NULL;
    const uint8_t *host = NULL;
    const uint8_t *enc_c2s = NULL;
    const uint8_t *enc_s2c = NULL;
    const uint8_t *mac_c2s = NULL;
    const uint8_t *mac_s2c = NULL;
    const uint8_t *comp_c2s = NULL;
    const uint8_t *comp_s2c = NULL;
    size_t kex_len = 0, host_len = 0, enc_c2s_len = 0, enc_s2c_len = 0;
    size_t mac_c2s_len = 0, mac_s2c_len = 0, comp_c2s_len = 0, comp_s2c_len = 0;
    const uint8_t *lang = NULL;
    size_t lang_len = 0;
    if (!sshd_reader_string(&reader, &kex, &kex_len) ||
        !sshd_reader_string(&reader, &host, &host_len) ||
        !sshd_reader_string(&reader, &enc_c2s, &enc_c2s_len) ||
        !sshd_reader_string(&reader, &enc_s2c, &enc_s2c_len) ||
        !sshd_reader_string(&reader, &mac_c2s, &mac_c2s_len) ||
        !sshd_reader_string(&reader, &mac_s2c, &mac_s2c_len) ||
        !sshd_reader_string(&reader, &comp_c2s, &comp_c2s_len) ||
        !sshd_reader_string(&reader, &comp_s2c, &comp_s2c_len) ||
        !sshd_reader_string(&reader, &lang, &lang_len) ||
        !sshd_reader_string(&reader, &lang, &lang_len)) {
        (void)sshd_send_disconnect(server,
                                   SSHD_DISCONNECT_KEY_EXCHANGE_FAILED,
                                   "malformed KEXINIT");
        return ESP_FAIL;
    }
    uint8_t first_kex_follows = 0;
    uint32_t reserved = 0;
    if (!sshd_reader_u8(&reader, &first_kex_follows) ||
        !sshd_reader_u32(&reader, &reserved)) {
        (void)sshd_send_disconnect(server,
                                   SSHD_DISCONNECT_KEY_EXCHANGE_FAILED,
                                   "malformed KEXINIT");
        return ESP_FAIL;
    }

    const int kex_choice = sshd_pick_name(kex, kex_len, kex_choices, 2);
    const int host_choice = sshd_pick_name(host, host_len, host_choices, 1);
    const int enc_c2s_choice = sshd_pick_name(enc_c2s, enc_c2s_len, enc_choices, 2);
    const int enc_s2c_choice = sshd_pick_name(enc_s2c, enc_s2c_len, enc_choices, 2);
    const int mac_c2s_choice = sshd_pick_name(mac_c2s, mac_c2s_len, mac_choices, 1);
    const int mac_s2c_choice = sshd_pick_name(mac_s2c, mac_s2c_len, mac_choices, 1);
    const int comp_c2s_choice =
        sshd_pick_name(comp_c2s, comp_c2s_len, comp_choices, 1);
    const int comp_s2c_choice =
        sshd_pick_name(comp_s2c, comp_s2c_len, comp_choices, 1);
    if (kex_choice < 0 || host_choice < 0 || enc_c2s_choice < 0 ||
        enc_s2c_choice < 0 || mac_c2s_choice < 0 || mac_s2c_choice < 0 ||
        comp_c2s_choice < 0 || comp_s2c_choice < 0) {
        (void)sshd_send_disconnect(server,
                                   SSHD_DISCONNECT_KEY_EXCHANGE_FAILED,
                                   "no matching algorithms");
        return ESP_FAIL;
    }
    server->enc_c2s = enc_c2s_choice == 0 ?
        SSHD_CIPHER_AES128_CTR : SSHD_CIPHER_AES256_CTR;
    server->enc_s2c = enc_s2c_choice == 0 ?
        SSHD_CIPHER_AES128_CTR : SSHD_CIPHER_AES256_CTR;

    if (first_kex_follows) {
        const char *selected_kex = kex_choice == 0 ?
            "curve25519-sha256" : "curve25519-sha256@libssh.org";
        const bool guess_ok =
            sshd_first_name_is(kex, kex_len, selected_kex) &&
            sshd_first_name_is(host, host_len, host_choices[0]);
        server->ignore_next_kex_packet = !guess_ok;
    }

    if (!server->kexinit_sent) {
        const esp_err_t err = sshd_send_kexinit(server);
        if (err != ESP_OK) {
            return err;
        }
    }
    server->kex_ready = true;
    return ESP_OK;
}

static esp_err_t sshd_build_host_signature(solar_os_sshd_t *server,
                                           const uint8_t hash[32],
                                           uint8_t *signature,
                                           size_t signature_cap,
                                           size_t *signature_len)
{
    uint8_t digest[32];
    if (mbedtls_sha256(hash, 32, digest, 0) != 0) {
        return ESP_FAIL;
    }

    int ret = 0;
    mbedtls_mpi r;
    mbedtls_mpi s;
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    ret = mbedtls_ecdsa_sign(&server->p256,
                             &r,
                             &s,
                             &server->host_d,
                             digest,
                             sizeof(digest),
                             server->cfg.rng,
                             server->cfg.rng_user);
    if (ret != 0) {
        mbedtls_mpi_free(&r);
        mbedtls_mpi_free(&s);
        return ESP_FAIL;
    }

    uint8_t inner[160];
    sshd_writer_t inner_writer;
    sshd_writer_init(&inner_writer, inner, sizeof(inner));
    sshd_writer_mpint_mpi(&inner_writer, &r);
    sshd_writer_mpint_mpi(&inner_writer, &s);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);

    uint8_t blob[220];
    sshd_writer_t blob_writer;
    sshd_writer_init(&blob_writer, blob, sizeof(blob));
    sshd_writer_cstring(&blob_writer, "ecdsa-sha2-nistp256");
    sshd_writer_string(&blob_writer, inner, inner_writer.length);
    if (inner_writer.overflow || blob_writer.overflow ||
        blob_writer.length > signature_cap) {
        return ESP_ERR_INVALID_SIZE;
    }
    memcpy(signature, blob, blob_writer.length);
    *signature_len = blob_writer.length;
    return ESP_OK;
}

static esp_err_t sshd_send_newkeys(solar_os_sshd_t *server)
{
    const uint8_t payload[] = {SSHD_MSG_NEWKEYS};
    const esp_err_t err = sshd_send_packet(server, payload, sizeof(payload));
    if (err != ESP_OK) {
        return err;
    }
    server->newkeys_sent = true;
    return sshd_install_keys(&server->tx, &server->pending_s2c);
}

static esp_err_t sshd_handle_kex_ecdh_init(solar_os_sshd_t *server,
                                           const uint8_t *payload,
                                           size_t payload_len)
{
    if (!server->kex_ready || !server->kexinit_sent ||
        server->newkeys_sent) {
        return ESP_FAIL;
    }
    if (server->ignore_next_kex_packet) {
        server->ignore_next_kex_packet = false;
        return ESP_OK;
    }

    sshd_reader_t reader = {
        .data = payload,
        .length = payload_len,
        .offset = 1,
        .bad = false,
    };
    const uint8_t *q_client = NULL;
    size_t q_client_len = 0;
    if (!sshd_reader_string(&reader, &q_client, &q_client_len) ||
        q_client_len != 32) {
        (void)sshd_send_disconnect(server,
                                   SSHD_DISCONNECT_KEY_EXCHANGE_FAILED,
                                   "invalid Curve25519 public key");
        return ESP_FAIL;
    }

    mbedtls_mpi d;
    mbedtls_mpi z;
    mbedtls_ecp_point q_server;
    mbedtls_ecp_point q_peer;
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);
    mbedtls_ecp_point_init(&q_server);
    mbedtls_ecp_point_init(&q_peer);

    int ret = mbedtls_ecp_gen_privkey(&server->x25519,
                                      &d,
                                      server->cfg.rng,
                                      server->cfg.rng_user);
    if (ret == 0) {
        ret = mbedtls_ecp_mul(&server->x25519,
                              &q_server,
                              &d,
                              &server->x25519.G,
                              server->cfg.rng,
                              server->cfg.rng_user);
    }
    if (ret == 0) {
        ret = mbedtls_ecp_point_read_binary(&server->x25519,
                                            &q_peer,
                                            q_client,
                                            q_client_len);
    }
    if (ret == 0) {
        ret = mbedtls_ecdh_compute_shared(&server->x25519,
                                          &z,
                                          &q_peer,
                                          &d,
                                          server->cfg.rng,
                                          server->cfg.rng_user);
    }
    uint8_t q_server_bytes[32];
    size_t q_server_len = 0;
    if (ret == 0) {
        ret = mbedtls_ecp_point_write_binary(&server->x25519,
                                             &q_server,
                                             MBEDTLS_ECP_PF_UNCOMPRESSED,
                                             &q_server_len,
                                             q_server_bytes,
                                             sizeof(q_server_bytes));
    }
    uint8_t shared_le[32];
    bool shared_zero = true;
    if (ret == 0 && q_server_len == 32) {
        ret = mbedtls_mpi_write_binary_le(&z, shared_le, sizeof(shared_le));
        for (size_t i = 0; i < sizeof(shared_le); i++) {
            if (shared_le[i] != 0) {
                shared_zero = false;
                break;
            }
        }
    }
    mbedtls_mpi_free(&d);
    mbedtls_mpi_free(&z);
    mbedtls_ecp_point_free(&q_server);
    mbedtls_ecp_point_free(&q_peer);
    if (ret != 0 || shared_zero) {
        (void)sshd_send_disconnect(server,
                                   SSHD_DISCONNECT_KEY_EXCHANGE_FAILED,
                                   "key exchange failed");
        return ESP_FAIL;
    }

    memcpy(server->shared_be, shared_le, sizeof(shared_le));
    server->shared_be_len = sizeof(shared_le);

    const esp_err_t hash_err =
        sshd_hash_exchange(server,
                           q_client,
                           q_client_len,
                           q_server_bytes,
                           q_server_len,
                           server->exchange_hash);
    if (hash_err != ESP_OK) {
        return hash_err;
    }
    if (!server->session_id_valid) {
        memcpy(server->session_id, server->exchange_hash, 32);
        server->session_id_valid = true;
    }

    uint8_t signature[256];
    size_t signature_len = 0;
    const esp_err_t sign_err =
        sshd_build_host_signature(server,
                                  server->exchange_hash,
                                  signature,
                                  sizeof(signature),
                                  &signature_len);
    if (sign_err != ESP_OK) {
        return sign_err;
    }

    uint8_t reply[512];
    sshd_writer_t writer;
    sshd_writer_init(&writer, reply, sizeof(reply));
    sshd_writer_u8(&writer, SSHD_MSG_KEX_ECDH_REPLY);
    sshd_writer_string(&writer, server->host_key_blob, server->host_key_blob_len);
    sshd_writer_string(&writer, q_server_bytes, q_server_len);
    sshd_writer_string(&writer, signature, signature_len);
    if (writer.overflow) {
        return ESP_ERR_INVALID_SIZE;
    }
    esp_err_t err = sshd_send_packet(server, reply, writer.length);
    if (err != ESP_OK) {
        return err;
    }

    sshd_pending_keys_t c2s;
    sshd_pending_keys_t s2c;
    memset(&c2s, 0, sizeof(c2s));
    memset(&s2c, 0, sizeof(s2c));
    c2s.valid = true;
    c2s.cipher = server->enc_c2s;
    c2s.key_len = sshd_cipher_key_len(c2s.cipher);
    s2c.valid = true;
    s2c.cipher = server->enc_s2c;
    s2c.key_len = sshd_cipher_key_len(s2c.cipher);
    if (c2s.key_len == 0 || s2c.key_len == 0) {
        return ESP_FAIL;
    }
    if (sshd_derive_key(server, 'A', c2s.iv, 16) != ESP_OK ||
        sshd_derive_key(server, 'B', s2c.iv, 16) != ESP_OK ||
        sshd_derive_key(server, 'C', c2s.key, c2s.key_len) != ESP_OK ||
        sshd_derive_key(server, 'D', s2c.key, s2c.key_len) != ESP_OK ||
        sshd_derive_key(server, 'E', c2s.mac_key, 32) != ESP_OK ||
        sshd_derive_key(server, 'F', s2c.mac_key, 32) != ESP_OK) {
        return ESP_FAIL;
    }
    server->pending_c2s = c2s;
    server->pending_s2c = s2c;

    err = sshd_send_newkeys(server);
    if (err != ESP_OK) {
        return err;
    }
    return ESP_OK;
}

static esp_err_t sshd_handle_newkeys(solar_os_sshd_t *server)
{
    if (!server->newkeys_sent || server->newkeys_received) {
        return ESP_FAIL;
    }
    const esp_err_t err = sshd_install_keys(&server->rx,
                                            &server->pending_c2s);
    if (err != ESP_OK) {
        return err;
    }
    server->newkeys_received = true;
    if (!server->first_kex_done) {
        server->first_kex_done = true;
    }
    return ESP_OK;
}

static esp_err_t sshd_send_channel_status(solar_os_sshd_t *server,
                                          uint8_t type,
                                          bool success)
{
    if (type != SSHD_MSG_CHANNEL_SUCCESS &&
        type != SSHD_MSG_CHANNEL_FAILURE) {
        return ESP_ERR_INVALID_ARG;
    }
    (void)success;
    uint8_t payload[16];
    sshd_writer_t writer;
    sshd_writer_init(&writer, payload, sizeof(payload));
    sshd_writer_u8(&writer, type);
    sshd_writer_u32(&writer, server->remote_channel);
    return sshd_send_packet(server, payload, writer.length);
}

static esp_err_t sshd_send_window_adjust(solar_os_sshd_t *server, uint32_t amount)
{
    if (!server->channel_open || amount == 0 ||
        !server->remote_channel_valid) {
        return ESP_OK;
    }
    uint8_t payload[16];
    sshd_writer_t writer;
    sshd_writer_init(&writer, payload, sizeof(payload));
    sshd_writer_u8(&writer, SSHD_MSG_CHANNEL_WINDOW_ADJUST);
    sshd_writer_u32(&writer, server->remote_channel);
    sshd_writer_u32(&writer, amount);
    if (writer.overflow) {
        return ESP_ERR_INVALID_SIZE;
    }
    return sshd_send_packet(server, payload, writer.length);
}

static esp_err_t sshd_send_channel_eof(solar_os_sshd_t *server)
{
    if (!server->channel_open || !server->remote_channel_valid) {
        return ESP_OK;
    }
    uint8_t payload[16];
    sshd_writer_t writer;
    sshd_writer_init(&writer, payload, sizeof(payload));
    sshd_writer_u8(&writer, SSHD_MSG_CHANNEL_EOF);
    sshd_writer_u32(&writer, server->remote_channel);
    return sshd_send_packet_ex(server, payload, writer.length, true);
}

static esp_err_t sshd_send_channel_close(solar_os_sshd_t *server)
{
    if (!server->channel_open || !server->remote_channel_valid ||
        server->client_closed) {
        return ESP_OK;
    }
    uint8_t payload[16];
    sshd_writer_t writer;
    sshd_writer_init(&writer, payload, sizeof(payload));
    sshd_writer_u8(&writer, SSHD_MSG_CHANNEL_CLOSE);
    sshd_writer_u32(&writer, server->remote_channel);
    const esp_err_t err = sshd_send_packet_ex(server, payload, writer.length, true);
    server->client_closed = true;
    return err;
}

static esp_err_t sshd_send_channel_open_failure(solar_os_sshd_t *server,
                                                uint32_t recipient,
                                                uint32_t reason,
                                                const char *description)
{
    uint8_t payload[128];
    sshd_writer_t writer;
    sshd_writer_init(&writer, payload, sizeof(payload));
    sshd_writer_u8(&writer, SSHD_MSG_CHANNEL_OPEN_FAILURE);
    sshd_writer_u32(&writer, recipient);
    sshd_writer_u32(&writer, reason);
    sshd_writer_cstring(&writer, description);
    sshd_writer_cstring(&writer, "");
    if (writer.overflow) {
        return ESP_ERR_INVALID_SIZE;
    }
    return sshd_send_packet(server, payload, writer.length);
}

/* The channel-open maximum packet size is the peer's receive limit.  Never
 * raise it: smaller values are valid and only 0 is unusable for data. */
static bool sshd_channel_packet_limit(uint32_t advertised, uint32_t *limit)
{
    if (advertised == 0 || limit == NULL) {
        return false;
    }
    *limit = advertised > SOLAR_OS_SSHD_MAX_PACKET_LIMIT ?
        SOLAR_OS_SSHD_MAX_PACKET_LIMIT : advertised;
    return true;
}

static esp_err_t sshd_handle_channel_open(solar_os_sshd_t *server,
                                          const uint8_t *payload,
                                          size_t payload_len)
{
    sshd_reader_t reader = {
        .data = payload,
        .length = payload_len,
        .offset = 1,
        .bad = false,
    };
    const uint8_t *channel_type = NULL;
    size_t type_len = 0;
    uint32_t sender_channel = 0;
    uint32_t window = 0;
    uint32_t max_packet = 0;
    if (!sshd_reader_string(&reader, &channel_type, &type_len) ||
        !sshd_reader_u32(&reader, &sender_channel) ||
        !sshd_reader_u32(&reader, &window) ||
        !sshd_reader_u32(&reader, &max_packet)) {
        return ESP_FAIL;
    }

    static const char session[] = "session";
    if (server->channel_open) {
        return sshd_send_channel_open_failure(server,
                                              sender_channel,
                                              SSHD_OPEN_ADMINISTRATIVELY_PROHIBITED,
                                              "only one session is available");
    }
    if (type_len != sizeof(session) - 1U ||
        memcmp(channel_type, session, sizeof(session) - 1U) != 0) {
        return sshd_send_channel_open_failure(server,
                                              sender_channel,
                                              SSHD_OPEN_UNKNOWN_CHANNEL_TYPE,
                                              "only session channels are supported");
    }
    uint32_t packet_limit = 0;
    if (!sshd_channel_packet_limit(max_packet, &packet_limit)) {
        return sshd_send_channel_open_failure(
            server,
            sender_channel,
            SSHD_OPEN_RESOURCE_SHORTAGE,
            "maximum packet size must be non-zero");
    }
    max_packet = packet_limit;
    server->channel_open = true;
    server->local_channel = 0;
    server->remote_channel = sender_channel;
    server->remote_channel_valid = true;
    server->remote_window = window;
    server->remote_max_packet = max_packet;
    server->local_window_adjust = 0;
    server->local_window_remaining = SSHD_LOCAL_WINDOW;

    uint8_t reply[32];
    sshd_writer_t writer;
    sshd_writer_init(&writer, reply, sizeof(reply));
    sshd_writer_u8(&writer, SSHD_MSG_CHANNEL_OPEN_CONFIRMATION);
    sshd_writer_u32(&writer, sender_channel);
    sshd_writer_u32(&writer, server->local_channel);
    sshd_writer_u32(&writer, SSHD_LOCAL_WINDOW);
    sshd_writer_u32(&writer, SOLAR_OS_SSHD_MAX_PACKET_LIMIT);
    if (writer.overflow) {
        return ESP_ERR_INVALID_SIZE;
    }
    return sshd_send_packet(server, reply, writer.length);
}

static void sshd_copy_terminal(solar_os_sshd_t *server,
                               const uint8_t *data,
                               size_t len)
{
    size_t copy = len;
    if (copy >= sizeof(server->terminal_type)) {
        copy = sizeof(server->terminal_type) - 1U;
    }
    for (size_t i = 0; i < copy; i++) {
        const uint8_t ch = data[i];
        server->terminal_type[i] =
            (ch >= 0x20U && ch < 0x7FU) ? (char)ch : '?';
    }
    server->terminal_type[copy] = '\0';
    if (copy == 0) {
        strlcpy(server->terminal_type, "vt100", sizeof(server->terminal_type));
    }
}

static void sshd_notify_window(solar_os_sshd_t *server)
{
    if (server->cfg.window_change != NULL) {
        server->cfg.window_change(server->cfg.window_user,
                                  server->cols,
                                  server->rows);
    }
}

static esp_err_t sshd_handle_channel_request(solar_os_sshd_t *server,
                                             const uint8_t *payload,
                                             size_t payload_len)
{
    sshd_reader_t reader = {
        .data = payload,
        .length = payload_len,
        .offset = 1,
        .bad = false,
    };
    uint32_t recipient = 0;
    const uint8_t *request = NULL;
    size_t request_len = 0;
    uint8_t want_reply = 0;
    if (!sshd_reader_u32(&reader, &recipient) ||
        !sshd_reader_string(&reader, &request, &request_len) ||
        !sshd_reader_u8(&reader, &want_reply)) {
        return ESP_FAIL;
    }

    bool success = false;
    if (server->channel_open && recipient == server->local_channel) {
        static const char pty_req[] = "pty-req";
        static const char window_change[] = "window-change";
        static const char shell_req[] = "shell";

        if (request_len == sizeof(pty_req) - 1U &&
            memcmp(request, pty_req, sizeof(pty_req) - 1U) == 0) {
            const uint8_t *term = NULL;
            size_t term_len = 0;
            uint32_t cols = 0;
            uint32_t rows = 0;
            uint32_t width = 0;
            uint32_t height = 0;
            const uint8_t *modes = NULL;
            size_t modes_len = 0;
            if (sshd_reader_string(&reader, &term, &term_len) &&
                sshd_reader_u32(&reader, &cols) &&
                sshd_reader_u32(&reader, &rows) &&
                sshd_reader_u32(&reader, &width) &&
                sshd_reader_u32(&reader, &height) &&
                sshd_reader_string(&reader, &modes, &modes_len)) {
                (void)width;
                (void)height;
                (void)modes;
                sshd_copy_terminal(server, term, term_len);
                server->cols = (uint16_t)(cols >= 20U && cols <= 500U ? cols : 80U);
                server->rows = (uint16_t)(rows >= 5U && rows <= 200U ? rows : 24U);
                server->pty_requested = true;
                sshd_notify_window(server);
                success = true;
            }
        } else if (request_len == sizeof(window_change) - 1U &&
                   memcmp(request, window_change, sizeof(window_change) - 1U) == 0) {
            uint32_t cols = 0;
            uint32_t rows = 0;
            uint32_t width = 0;
            uint32_t height = 0;
            if (sshd_reader_u32(&reader, &cols) &&
                sshd_reader_u32(&reader, &rows) &&
                sshd_reader_u32(&reader, &width) &&
                sshd_reader_u32(&reader, &height)) {
                (void)width;
                (void)height;
                if (cols >= 20U && cols <= 500U && rows >= 5U && rows <= 200U) {
                    server->cols = (uint16_t)cols;
                    server->rows = (uint16_t)rows;
                    sshd_notify_window(server);
                }
                success = true;
            }
        } else if (request_len == sizeof(shell_req) - 1U &&
                   memcmp(request, shell_req, sizeof(shell_req) - 1U) == 0) {
            if (!server->shell_requested) {
                server->shell_requested = true;
                success = true;
            }
        }
    }

    if (want_reply) {
        return sshd_send_channel_status(server,
                                        success ? SSHD_MSG_CHANNEL_SUCCESS :
                                                  SSHD_MSG_CHANNEL_FAILURE,
                                        success);
    }
    return ESP_OK;
}

static esp_err_t sshd_handle_channel_data(solar_os_sshd_t *server,
                                          uint8_t type,
                                          const uint8_t *payload,
                                          size_t payload_len)
{
    sshd_reader_t reader = {
        .data = payload,
        .length = payload_len,
        .offset = 1,
        .bad = false,
    };
    uint32_t recipient = 0;
    uint32_t data_type = 0;
    const uint8_t *data = NULL;
    size_t data_len = 0;
    if (!sshd_reader_u32(&reader, &recipient)) {
        return ESP_FAIL;
    }
    if (type == SSHD_MSG_CHANNEL_EXTENDED_DATA &&
        !sshd_reader_u32(&reader, &data_type)) {
        return ESP_FAIL;
    }
    if (!sshd_reader_string(&reader, &data, &data_len)) {
        return ESP_FAIL;
    }
    if (!server->channel_open || recipient != server->local_channel) {
        return ESP_OK;
    }
    if (type == SSHD_MSG_CHANNEL_EXTENDED_DATA && data_type != 1U) {
        return ESP_OK;
    }
    if (data_len > server->local_window_remaining) {
        (void)sshd_send_disconnect(server,
                                   SSHD_DISCONNECT_PROTOCOL_ERROR,
                                   "channel receive window exceeded");
        return ESP_FAIL;
    }
    server->local_window_remaining -= (uint32_t)data_len;
    if (data_len > UINT32_MAX - server->local_window_adjust) {
        return ESP_FAIL;
    }
    const esp_err_t err = sshd_input_append(server, data, data_len);
    if (err != ESP_OK) {
        (void)sshd_send_disconnect(server,
                                   SSHD_DISCONNECT_BY_APPLICATION,
                                   "channel buffer exhausted");
        return err;
    }
    return ESP_OK;
}

static esp_err_t sshd_handle_channel_window_adjust(solar_os_sshd_t *server,
                                                   const uint8_t *payload,
                                                   size_t payload_len)
{
    sshd_reader_t reader = {
        .data = payload,
        .length = payload_len,
        .offset = 1,
        .bad = false,
    };
    uint32_t recipient = 0;
    uint32_t amount = 0;
    if (!sshd_reader_u32(&reader, &recipient) ||
        !sshd_reader_u32(&reader, &amount)) {
        return ESP_FAIL;
    }
    if (server->channel_open && recipient == server->local_channel) {
        if (server->remote_window > SSHD_REMOTE_WINDOW_CAP - amount) {
            server->remote_window = SSHD_REMOTE_WINDOW_CAP;
        } else {
            server->remote_window += amount;
        }
    }
    return ESP_OK;
}

static esp_err_t sshd_handle_channel_eof(solar_os_sshd_t *server,
                                         const uint8_t *payload,
                                         size_t payload_len)
{
    sshd_reader_t reader = {
        .data = payload,
        .length = payload_len,
        .offset = 1,
        .bad = false,
    };
    uint32_t recipient = 0;
    if (!sshd_reader_u32(&reader, &recipient)) {
        return ESP_FAIL;
    }
    if (server->channel_open && recipient == server->local_channel) {
        server->client_eof = true;
    }
    return ESP_OK;
}

static esp_err_t sshd_handle_channel_close(solar_os_sshd_t *server,
                                           const uint8_t *payload,
                                           size_t payload_len)
{
    sshd_reader_t reader = {
        .data = payload,
        .length = payload_len,
        .offset = 1,
        .bad = false,
    };
    uint32_t recipient = 0;
    if (!sshd_reader_u32(&reader, &recipient)) {
        return ESP_FAIL;
    }
    if (server->channel_open && recipient == server->local_channel) {
        (void)sshd_send_channel_close(server);
        server->client_closed = true;
        server->client_eof = true;
    }
    return ESP_OK;
}

static esp_err_t sshd_handle_global_request(solar_os_sshd_t *server,
                                            const uint8_t *payload,
                                            size_t payload_len)
{
    sshd_reader_t reader = {
        .data = payload,
        .length = payload_len,
        .offset = 1,
        .bad = false,
    };
    const uint8_t *request = NULL;
    size_t request_len = 0;
    uint8_t want_reply = 0;
    if (!sshd_reader_string(&reader, &request, &request_len) ||
        !sshd_reader_u8(&reader, &want_reply)) {
        return ESP_FAIL;
    }
    (void)request;
    (void)request_len;
    if (want_reply) {
        const uint8_t reply[] = {SSHD_MSG_REQUEST_FAILURE};
        return sshd_send_packet(server, reply, sizeof(reply));
    }
    return ESP_OK;
}

static esp_err_t sshd_send_auth_banner(solar_os_sshd_t *server);

static esp_err_t sshd_handle_service_request(solar_os_sshd_t *server,
                                             const uint8_t *payload,
                                             size_t payload_len)
{
    sshd_reader_t reader = {
        .data = payload,
        .length = payload_len,
        .offset = 1,
        .bad = false,
    };
    const uint8_t *service = NULL;
    size_t service_len = 0;
    if (!sshd_reader_string(&reader, &service, &service_len)) {
        return ESP_FAIL;
    }
    static const char userauth[] = "ssh-userauth";
    static const char connection[] = "ssh-connection";
    const bool userauth_service =
        service_len == sizeof(userauth) - 1U &&
        memcmp(service, userauth, sizeof(userauth) - 1U) == 0;
    const bool connection_service =
        service_len == sizeof(connection) - 1U &&
        memcmp(service, connection, sizeof(connection) - 1U) == 0;
    if (!userauth_service && !connection_service) {
        (void)sshd_send_disconnect(server,
                                   SSHD_DISCONNECT_SERVICE_NOT_AVAILABLE,
                                   "service not available");
        return ESP_FAIL;
    }
    server->service_requested = true;

    uint8_t reply[64];
    sshd_writer_t writer;
    sshd_writer_init(&writer, reply, sizeof(reply));
    sshd_writer_u8(&writer, SSHD_MSG_SERVICE_ACCEPT);
    sshd_writer_string(&writer, service, service_len);
    if (writer.overflow) {
        return ESP_ERR_INVALID_SIZE;
    }
    const esp_err_t err = sshd_send_packet(server, reply, writer.length);
    if (err == ESP_OK && userauth_service) {
        (void)sshd_send_auth_banner(server);
    }
    return err;
}

static esp_err_t sshd_send_auth_banner(solar_os_sshd_t *server)
{
    char message[160];
    strlcpy(message, "SolarOS shell on ", sizeof(message));
    strlcat(message, server->host_name, sizeof(message));
    strlcat(message, "\r\n", sizeof(message));
    const size_t written = strlen(message);
    uint8_t payload[200];
    sshd_writer_t writer;
    sshd_writer_init(&writer, payload, sizeof(payload));
    sshd_writer_u8(&writer, SSHD_MSG_USERAUTH_BANNER);
    sshd_writer_string(&writer, message, written);
    sshd_writer_cstring(&writer, "");
    if (writer.overflow) {
        return ESP_ERR_INVALID_SIZE;
    }
    return sshd_send_packet(server, payload, writer.length);
}

static esp_err_t sshd_send_auth_failure(solar_os_sshd_t *server)
{
    uint8_t payload[32];
    sshd_writer_t writer;
    sshd_writer_init(&writer, payload, sizeof(payload));
    sshd_writer_u8(&writer, SSHD_MSG_USERAUTH_FAILURE);
    sshd_writer_cstring(&writer,
                        server->password[0] != '\0' ? "password" : "none");
    sshd_writer_u8(&writer, 0);
    if (writer.overflow) {
        return ESP_ERR_INVALID_SIZE;
    }
    return sshd_send_packet(server, payload, writer.length);
}

static esp_err_t sshd_handle_userauth_request(solar_os_sshd_t *server,
                                              const uint8_t *payload,
                                              size_t payload_len)
{
    sshd_reader_t reader = {
        .data = payload,
        .length = payload_len,
        .offset = 1,
        .bad = false,
    };
    const uint8_t *user = NULL;
    size_t user_len = 0;
    const uint8_t *service = NULL;
    size_t service_len = 0;
    const uint8_t *method = NULL;
    size_t method_len = 0;
    if (!sshd_reader_string(&reader, &user, &user_len) ||
        !sshd_reader_string(&reader, &service, &service_len) ||
        !sshd_reader_string(&reader, &method, &method_len)) {
        return ESP_FAIL;
    }
    (void)user;
    (void)user_len;
    (void)service_len;

    bool accepted = false;
    static const char none_method[] = "none";
    static const char password_method[] = "password";
    if (method_len == sizeof(none_method) - 1U &&
        memcmp(method, none_method, sizeof(none_method) - 1U) == 0) {
        accepted = server->password[0] == '\0';
    } else if (method_len == sizeof(password_method) - 1U &&
               memcmp(method, password_method, sizeof(password_method) - 1U) == 0) {
        uint8_t change = 0;
        const uint8_t *old_password = NULL;
        size_t old_password_len = 0;
        if (!sshd_reader_u8(&reader, &change) ||
            !sshd_reader_string(&reader, &old_password, &old_password_len)) {
            return ESP_FAIL;
        }
        if (server->password[0] == '\0') {
            accepted = true;
        } else if (change == 0 &&
                   old_password_len <= SOLAR_OS_SSHD_PASSWORD_MAX) {
            char entered[SOLAR_OS_SSHD_PASSWORD_MAX + 1U];
            memcpy(entered, old_password, old_password_len);
            entered[old_password_len] = '\0';
            accepted = sshd_password_equal(entered, server->password);
            memset(entered, 0, sizeof(entered));
        }
    }

    if (!accepted) {
        server->auth_failures++;
        if (server->auth_failures >= SSHD_MAX_AUTH_FAILURES) {
            (void)sshd_send_disconnect(server,
                                       SSHD_DISCONNECT_BY_APPLICATION,
                                       "too many authentication failures");
            return ESP_FAIL;
        }
        return sshd_send_auth_failure(server);
    }

    server->authenticated = true;
    const uint8_t success[] = {SSHD_MSG_USERAUTH_SUCCESS};
    return sshd_send_packet(server, success, sizeof(success));
}

static esp_err_t sshd_dispatch(solar_os_sshd_t *server,
                               const uint8_t *payload,
                               size_t payload_len)
{
    if (payload_len == 0) {
        return ESP_FAIL;
    }
    const uint8_t type = payload[0];
    switch (type) {
    case SSHD_MSG_DISCONNECT:
        server->disconnected = true;
        return ESP_ERR_INVALID_STATE;
    case SSHD_MSG_IGNORE:
    case SSHD_MSG_DEBUG:
    case SSHD_MSG_UNIMPLEMENTED:
    case SSHD_MSG_EXT_INFO:
        return ESP_OK;
    case SSHD_MSG_KEXINIT:
        return sshd_handle_kexinit(server, payload, payload_len);
    case SSHD_MSG_KEX_ECDH_INIT:
        return sshd_handle_kex_ecdh_init(server, payload, payload_len);
    case SSHD_MSG_NEWKEYS:
        return sshd_handle_newkeys(server);
    case SSHD_MSG_SERVICE_REQUEST:
        if (!server->first_kex_done || !server->newkeys_received) {
            return ESP_FAIL;
        }
        return sshd_handle_service_request(server, payload, payload_len);
    case SSHD_MSG_USERAUTH_REQUEST:
        if (!server->first_kex_done || !server->newkeys_received ||
            !server->service_requested) {
            return ESP_FAIL;
        }
        return sshd_handle_userauth_request(server, payload, payload_len);
    case SSHD_MSG_GLOBAL_REQUEST:
        return sshd_handle_global_request(server, payload, payload_len);
    case SSHD_MSG_CHANNEL_OPEN:
        if (!server->authenticated) {
            return ESP_FAIL;
        }
        return sshd_handle_channel_open(server, payload, payload_len);
    case SSHD_MSG_CHANNEL_WINDOW_ADJUST:
        return sshd_handle_channel_window_adjust(server, payload, payload_len);
    case SSHD_MSG_CHANNEL_DATA:
    case SSHD_MSG_CHANNEL_EXTENDED_DATA:
        return sshd_handle_channel_data(server, type, payload, payload_len);
    case SSHD_MSG_CHANNEL_EOF:
        return sshd_handle_channel_eof(server, payload, payload_len);
    case SSHD_MSG_CHANNEL_CLOSE:
        return sshd_handle_channel_close(server, payload, payload_len);
    case SSHD_MSG_CHANNEL_REQUEST:
        return sshd_handle_channel_request(server, payload, payload_len);
    default:
        if (server->newkeys_received) {
            uint8_t reply[16];
            sshd_writer_t writer;
            sshd_writer_init(&writer, reply, sizeof(reply));
            sshd_writer_u8(&writer, SSHD_MSG_UNIMPLEMENTED);
            sshd_writer_u32(&writer, server->rx.seq - 1U);
            if (writer.overflow) {
                return ESP_ERR_INVALID_SIZE;
            }
            return sshd_send_packet(server, reply, writer.length);
        }
        return ESP_OK;
    }
}

static esp_err_t sshd_process_one(solar_os_sshd_t *server, uint32_t timeout_ms)
{
    (void)sshd_flush_tx(server);
    const uint8_t *payload = NULL;
    size_t payload_len = 0;
    const esp_err_t err =
        sshd_wait_for_packet(server, timeout_ms, &payload, &payload_len);
    if (err != ESP_OK) {
        return err;
    }
    return sshd_dispatch(server, payload, payload_len);
}

static esp_err_t sshd_read_version(solar_os_sshd_t *server, uint32_t deadline)
{
    unsigned preamble_lines = 0;
    for (;;) {
        bool consumed_line = false;
        for (size_t i = 0; i < server->rx_len; i++) {
            if (server->rx_raw[i] != '\n') {
                continue;
            }
            size_t line_len = i;
            if (line_len > 0 && server->rx_raw[line_len - 1U] == '\r') {
                line_len--;
            }
            const bool ssh2 =
                line_len >= 8U && memcmp(server->rx_raw, "SSH-2.0-", 8) == 0;
            const bool ssh1_compat =
                line_len >= 9U && memcmp(server->rx_raw, "SSH-1.99-", 9) == 0;
            if (!ssh2 && !ssh1_compat) {
                /* Tolerate pre-identification lines from non-conforming
                 * peers, but bound the garbage we are willing to skip. */
                if (++preamble_lines > 32U) {
                    return ESP_ERR_INVALID_RESPONSE;
                }
                const size_t consume = i + 1U;
                memmove(server->rx_raw,
                        server->rx_raw + consume,
                        server->rx_len - consume);
                server->rx_len -= consume;
                consumed_line = true;
                break;
            }
            if (line_len >= SSHD_VERSION_CAP) {
                return ESP_ERR_INVALID_SIZE;
            }
            memcpy(server->client_version, server->rx_raw, line_len);
            server->client_version[line_len] = '\0';
            server->client_version_len = line_len;
            const size_t consume = i + 1U;
            memmove(server->rx_raw,
                    server->rx_raw + consume,
                    server->rx_len - consume);
            server->rx_len -= consume;
            server->version_exchanged = true;
            return ESP_OK;
        }
        if (consumed_line) {
            continue;
        }

        if (server->rx_len > SSHD_VERSION_CAP + 128U) {
            return ESP_ERR_INVALID_SIZE;
        }
        const int32_t remaining = sshd_ms_remaining(server, deadline);
        if (remaining <= 0) {
            return ESP_ERR_TIMEOUT;
        }
        const uint32_t slice = (uint32_t)remaining < SSHD_IO_TIMEOUT_MS ?
            (uint32_t)remaining : SSHD_IO_TIMEOUT_MS;
        const esp_err_t err = sshd_read_raw(server, slice, NULL);
        if (err != ESP_OK && err != ESP_ERR_TIMEOUT) {
            return err;
        }
    }
}

size_t solar_os_sshd_size(void)
{
    return sizeof(struct solar_os_sshd);
}

esp_err_t solar_os_sshd_create(void *storage,
                               size_t storage_size,
                               const solar_os_sshd_config_t *config,
                               solar_os_sshd_t **server)
{
    if (server != NULL) {
        *server = NULL;
    }
    if (storage == NULL || server == NULL || config == NULL ||
        storage_size < sizeof(struct solar_os_sshd) ||
        config->read == NULL || config->write == NULL ||
        config->rng == NULL || config->now_ms == NULL ||
        config->host_key_secret == NULL ||
        config->host_key_secret_len != 32U) {
        return ESP_ERR_INVALID_ARG;
    }

    solar_os_sshd_t *state = (solar_os_sshd_t *)storage;
    memset(state, 0, sizeof(*state));
    state->magic = SSHD_MAGIC;
    state->cfg = *config;
    if (state->cfg.max_packet == 0 ||
        state->cfg.max_packet > SOLAR_OS_SSHD_MAX_PACKET_LIMIT) {
        state->cfg.max_packet = SOLAR_OS_SSHD_MAX_PACKET_LIMIT;
    }
    if (state->cfg.handshake_timeout_ms == 0) {
        state->cfg.handshake_timeout_ms = SSHD_DEFAULT_HANDSHAKE_TIMEOUT_MS;
    }
    if (state->cfg.auth_timeout_ms == 0) {
        state->cfg.auth_timeout_ms = SSHD_DEFAULT_AUTH_TIMEOUT_MS;
    }
    if (state->cfg.host_name != NULL) {
        strlcpy(state->host_name, state->cfg.host_name, sizeof(state->host_name));
    } else {
        strlcpy(state->host_name, "sol", sizeof(state->host_name));
    }
    if (state->cfg.password != NULL) {
        if (strlen(state->cfg.password) >= sizeof(state->password)) {
            return ESP_ERR_INVALID_ARG;
        }
        strlcpy(state->password, state->cfg.password, sizeof(state->password));
    }
    if (state->cfg.software_version != NULL) {
        strlcpy(state->software_version,
                state->cfg.software_version,
                sizeof(state->software_version));
    } else {
        strlcpy(state->software_version, "SolarOS_sshd", sizeof(state->software_version));
    }
    if (strlen(state->software_version) + 8U >= sizeof(state->server_version)) {
        return ESP_ERR_INVALID_SIZE;
    }
    strlcpy(state->server_version, "SSH-2.0-", sizeof(state->server_version));
    strlcat(state->server_version,
            state->software_version,
            sizeof(state->server_version));
    state->server_version_len = strlen(state->server_version);

    state->cols = SOLAR_OS_SSHD_DEFAULT_COLS;
    state->rows = SOLAR_OS_SSHD_DEFAULT_ROWS;
    strlcpy(state->terminal_type, "vt100", sizeof(state->terminal_type));

    mbedtls_ecp_group_init(&state->p256);
    mbedtls_mpi_init(&state->host_d);
    mbedtls_ecp_point_init(&state->host_q);
    mbedtls_ecp_group_init(&state->x25519);
    mbedtls_aes_init(&state->rx.aes);
    mbedtls_aes_init(&state->tx.aes);
    mbedtls_md_init(&state->rx.hmac);
    mbedtls_md_init(&state->tx.hmac);
    sshd_direction_reset(&state->rx);
    sshd_direction_reset(&state->tx);

    const mbedtls_md_info_t *hmac_info =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    int ret = hmac_info != NULL ? 0 : -1;
    if (ret == 0) {
        ret = mbedtls_md_setup(&state->rx.hmac, hmac_info, 1);
    }
    if (ret == 0) {
        ret = mbedtls_md_setup(&state->tx.hmac, hmac_info, 1);
    }
    if (ret == 0) {
        ret = mbedtls_ecp_group_load(&state->p256, MBEDTLS_ECP_DP_SECP256R1);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_read_binary(&state->host_d,
                                      config->host_key_secret,
                                      config->host_key_secret_len);
    }
    if (ret == 0) {
        ret = mbedtls_ecp_check_privkey(&state->p256, &state->host_d);
    }
    if (ret == 0) {
        ret = mbedtls_ecp_mul(&state->p256,
                              &state->host_q,
                              &state->host_d,
                              &state->p256.G,
                              config->rng,
                              config->rng_user);
    }
    if (ret == 0) {
        ret = mbedtls_ecp_group_load(&state->x25519, MBEDTLS_ECP_DP_CURVE25519);
    }
    if (ret != 0) {
        solar_os_sshd_destroy(state);
        return ESP_FAIL;
    }

    uint8_t point[65];
    size_t point_len = 0;
    ret = mbedtls_ecp_point_write_binary(&state->p256,
                                         &state->host_q,
                                         MBEDTLS_ECP_PF_UNCOMPRESSED,
                                         &point_len,
                                         point,
                                         sizeof(point));
    if (ret != 0 || point_len != sizeof(point)) {
        solar_os_sshd_destroy(state);
        return ESP_FAIL;
    }

    sshd_writer_t writer;
    sshd_writer_init(&writer,
                     state->host_key_blob,
                     sizeof(state->host_key_blob));
    sshd_writer_cstring(&writer, "ecdsa-sha2-nistp256");
    sshd_writer_cstring(&writer, "nistp256");
    sshd_writer_string(&writer, point, point_len);
    if (writer.overflow) {
        solar_os_sshd_destroy(state);
        return ESP_ERR_INVALID_SIZE;
    }
    state->host_key_blob_len = writer.length;
    state->initialized = true;
    *server = state;
    return ESP_OK;
}

void solar_os_sshd_destroy(solar_os_sshd_t *server)
{
    if (server == NULL) {
        return;
    }
    mbedtls_aes_free(&server->rx.aes);
    mbedtls_aes_free(&server->tx.aes);
    mbedtls_md_free(&server->rx.hmac);
    mbedtls_md_free(&server->tx.hmac);
    mbedtls_ecp_group_free(&server->p256);
    mbedtls_ecp_group_free(&server->x25519);
    mbedtls_mpi_free(&server->host_d);
    mbedtls_ecp_point_free(&server->host_q);
    memset(server->password, 0, sizeof(server->password));
    memset(server->rx.key, 0, sizeof(server->rx.key));
    memset(server->rx.mac_key, 0, sizeof(server->rx.mac_key));
    memset(server->tx.key, 0, sizeof(server->tx.key));
    memset(server->tx.mac_key, 0, sizeof(server->tx.mac_key));
    memset(&server->pending_c2s, 0, sizeof(server->pending_c2s));
    memset(&server->pending_s2c, 0, sizeof(server->pending_s2c));
    memset(server->shared_be, 0, sizeof(server->shared_be));
    memset(server->exchange_hash, 0, sizeof(server->exchange_hash));
    memset(server->session_id, 0, sizeof(server->session_id));
    server->magic = 0;
}

esp_err_t solar_os_sshd_handshake(solar_os_sshd_t *server, uint32_t timeout_ms)
{
    if (server == NULL || server->magic != SSHD_MAGIC ||
        !server->initialized) {
        return ESP_ERR_INVALID_ARG;
    }
    if (server->authenticated) {
        return ESP_OK;
    }
    if (timeout_ms == 0) {
        timeout_ms = server->cfg.handshake_timeout_ms;
    }
    const uint32_t deadline = sshd_now_ms(server) + timeout_ms;

    uint8_t version_line[SSHD_VERSION_CAP + 2U];
    memcpy(version_line, server->server_version, server->server_version_len);
    version_line[server->server_version_len] = '\r';
    version_line[server->server_version_len + 1U] = '\n';
    const esp_err_t version_err =
        sshd_queue_tx(server,
                      version_line,
                      server->server_version_len + 2U);
    if (version_err != ESP_OK) {
        return version_err;
    }

    esp_err_t err = sshd_read_version(server, deadline);
    if (err != ESP_OK) {
        return err;
    }
    err = sshd_send_kexinit(server);
    if (err != ESP_OK) {
        return err;
    }

    while (!server->authenticated) {
        if (server->disconnected) {
            return ESP_ERR_INVALID_STATE;
        }
        const int32_t remaining = sshd_ms_remaining(server, deadline);
        if (remaining <= 0) {
            return ESP_ERR_TIMEOUT;
        }
        const uint32_t slice = (uint32_t)remaining < SSHD_IO_TIMEOUT_MS ?
            (uint32_t)remaining : SSHD_IO_TIMEOUT_MS;
        err = sshd_process_one(server, slice);
        if (err == ESP_ERR_TIMEOUT) {
            continue;
        }
        if (err != ESP_OK) {
            return err;
        }
    }
    return ESP_OK;
}

esp_err_t solar_os_sshd_wait_shell(solar_os_sshd_t *server, uint32_t timeout_ms)
{
    if (server == NULL || server->magic != SSHD_MAGIC ||
        !server->authenticated) {
        return ESP_ERR_INVALID_ARG;
    }
    if (timeout_ms == 0) {
        timeout_ms = server->cfg.auth_timeout_ms;
    }
    const uint32_t deadline = sshd_now_ms(server) + timeout_ms;
    while (!server->shell_requested) {
        if (server->disconnected || server->client_closed) {
            return ESP_ERR_INVALID_STATE;
        }
        const int32_t remaining = sshd_ms_remaining(server, deadline);
        if (remaining <= 0) {
            return ESP_ERR_TIMEOUT;
        }
        const uint32_t slice = (uint32_t)remaining < SSHD_IO_TIMEOUT_MS ?
            (uint32_t)remaining : SSHD_IO_TIMEOUT_MS;
        const esp_err_t err = sshd_process_one(server, slice);
        if (err == ESP_ERR_TIMEOUT) {
            continue;
        }
        if (err != ESP_OK) {
            return err;
        }
    }
    return server->disconnected ? ESP_ERR_INVALID_STATE : ESP_OK;
}

bool solar_os_sshd_has_pty(const solar_os_sshd_t *server)
{
    return server != NULL && server->pty_requested;
}

uint16_t solar_os_sshd_cols(const solar_os_sshd_t *server)
{
    return server != NULL ? server->cols : SOLAR_OS_SSHD_DEFAULT_COLS;
}

uint16_t solar_os_sshd_rows(const solar_os_sshd_t *server)
{
    return server != NULL ? server->rows : SOLAR_OS_SSHD_DEFAULT_ROWS;
}

void solar_os_sshd_terminal_type(const solar_os_sshd_t *server,
                                 char *buffer,
                                 size_t buffer_len)
{
    if (buffer == NULL || buffer_len == 0) {
        return;
    }
    buffer[0] = '\0';
    if (server != NULL) {
        strlcpy(buffer, server->terminal_type, buffer_len);
    }
}

bool solar_os_sshd_is_disconnected(const solar_os_sshd_t *server)
{
    return server == NULL || server->disconnected || server->client_closed;
}

static esp_err_t sshd_send_channel_chunk(solar_os_sshd_t *server,
                                         const uint8_t *data,
                                         size_t chunk,
                                         uint32_t timeout_ms)
{
    uint8_t *payload = server->channel_payload;
    const size_t payload_len = 9U + chunk;
    if (payload_len > sizeof(server->channel_payload) ||
        payload_len > SSHD_TX_DATA_LIMIT) {
        return ESP_ERR_INVALID_SIZE;
    }
    const esp_err_t space_err =
        sshd_tx_ensure_space(server, payload_len + 128U, timeout_ms);
    if (space_err != ESP_OK) {
        return space_err;
    }
    payload[0] = SSHD_MSG_CHANNEL_DATA;
    payload[1] = (uint8_t)(server->remote_channel >> 24);
    payload[2] = (uint8_t)(server->remote_channel >> 16);
    payload[3] = (uint8_t)(server->remote_channel >> 8);
    payload[4] = (uint8_t)server->remote_channel;
    payload[5] = (uint8_t)(chunk >> 24);
    payload[6] = (uint8_t)(chunk >> 16);
    payload[7] = (uint8_t)(chunk >> 8);
    payload[8] = (uint8_t)chunk;
    memcpy(payload + 9, data, chunk);
    return sshd_send_packet(server, payload, payload_len);
}

/* Shell and TUI writers often emit one byte or one escape sequence at a time.
 * Coalesce those writes so a full redraw does not become thousands of tiny
 * encrypted SSH packets. */
static esp_err_t sshd_flush_pending(solar_os_sshd_t *server, uint32_t timeout_ms)
{
    const uint32_t start = sshd_now_ms(server);
    while (server->pending_len > 0) {
        if (server->disconnected || server->client_closed) {
            return ESP_ERR_INVALID_STATE;
        }

        uint32_t remaining = UINT32_MAX;
        if (timeout_ms == 0) {
            /* Non-blocking flush: try what the transport accepts now. */
            remaining = 0;
        } else if (timeout_ms != UINT32_MAX) {
            const uint32_t elapsed = sshd_now_ms(server) - start;
            if (elapsed >= timeout_ms) {
                return ESP_ERR_TIMEOUT;
            }
            remaining = timeout_ms - elapsed;
        }

        if (server->remote_window == 0) {
            if (remaining == 0) {
                return ESP_ERR_TIMEOUT;
            }
            const uint32_t slice = remaining < SSHD_IO_TIMEOUT_MS ?
                remaining : SSHD_IO_TIMEOUT_MS;
            const esp_err_t err = sshd_process_one(server, slice);
            if (err == ESP_ERR_TIMEOUT) {
                continue;
            }
            if (err != ESP_OK) {
                return err;
            }
            continue;
        }

        size_t chunk = server->pending_len;
        if (chunk > server->remote_window) {
            chunk = server->remote_window;
        }
        if (chunk > server->remote_max_packet) {
            chunk = server->remote_max_packet;
        }
        if (chunk > SSHD_CHANNEL_DATA_MAX) {
            chunk = SSHD_CHANNEL_DATA_MAX;
        }
        if (chunk > SSHD_TX_DATA_LIMIT - 256U) {
            chunk = SSHD_TX_DATA_LIMIT - 256U;
        }
        const esp_err_t err =
            sshd_send_channel_chunk(server, server->pending, chunk, remaining);
        if (err != ESP_OK) {
            return err;
        }
        memmove(server->pending,
                server->pending + chunk,
                server->pending_len - chunk);
        server->pending_len -= chunk;
        server->remote_window -= (uint32_t)chunk;
    }
    return ESP_OK;
}

esp_err_t solar_os_sshd_read_channel(solar_os_sshd_t *server,
                                     uint8_t *data,
                                     size_t len,
                                     uint32_t timeout_ms,
                                     size_t *read_len)
{
    if (read_len != NULL) {
        *read_len = 0;
    }
    if (server == NULL || server->magic != SSHD_MAGIC || data == NULL ||
        len == 0 || read_len == NULL || !server->shell_requested) {
        return ESP_ERR_INVALID_ARG;
    }
    const uint32_t start = sshd_now_ms(server);
    for (;;) {
        const uint32_t elapsed = sshd_now_ms(server) - start;
        uint32_t remaining = UINT32_MAX;
        if (timeout_ms != UINT32_MAX) {
            remaining = elapsed >= timeout_ms ? 0 : timeout_ms - elapsed;
        }
        const uint32_t slice = remaining < SSHD_IO_TIMEOUT_MS ?
            remaining : SSHD_IO_TIMEOUT_MS;
        if (server->pending_len > 0) {
            (void)sshd_flush_pending(server, slice);
        }
        (void)sshd_flush_tx(server);
        const size_t available = sshd_input_take(server, data, len);
        if (available > 0) {
            if (available > UINT32_MAX - server->local_window_adjust) {
                server->local_window_adjust = 0;
            } else {
                server->local_window_adjust += (uint32_t)available;
            }
            if (server->local_window_adjust >= SSHD_INPUT_ADJUST_THRESHOLD) {
                const uint32_t amount = server->local_window_adjust;
                const esp_err_t adjust_err =
                    sshd_send_window_adjust(server, amount);
                if (adjust_err == ESP_OK) {
                    server->local_window_adjust = 0;
                    if (amount > UINT32_MAX - server->local_window_remaining) {
                        server->local_window_remaining = UINT32_MAX;
                    } else {
                        server->local_window_remaining += amount;
                    }
                }
            }
            *read_len = available;
            return ESP_OK;
        }
        if (server->disconnected || server->client_closed) {
            return ESP_ERR_INVALID_STATE;
        }
        if (server->client_eof) {
            return ESP_ERR_INVALID_STATE;
        }
        const uint32_t waited = sshd_now_ms(server) - start;
        if (timeout_ms != UINT32_MAX && waited >= timeout_ms) {
            return ESP_ERR_TIMEOUT;
        }
        uint32_t left = UINT32_MAX;
        if (timeout_ms != UINT32_MAX) {
            left = timeout_ms - waited;
        }
        const uint32_t wait_slice = left < SSHD_IO_TIMEOUT_MS ?
            left : SSHD_IO_TIMEOUT_MS;
        const esp_err_t err = sshd_process_one(server, wait_slice);
        if (err == ESP_ERR_TIMEOUT) {
            continue;
        }
        if (err != ESP_OK) {
            return err;
        }
    }
}

esp_err_t solar_os_sshd_write_channel(solar_os_sshd_t *server,
                                      const uint8_t *data,
                                      size_t len,
                                      uint32_t timeout_ms)
{
    if (server == NULL || server->magic != SSHD_MAGIC ||
        (data == NULL && len > 0) || !server->shell_requested) {
        return ESP_ERR_INVALID_ARG;
    }
    if (len == 0) {
        return ESP_OK;
    }
    const uint32_t start = sshd_now_ms(server);
    while (len > 0) {
        if (server->disconnected || server->client_closed) {
            return ESP_ERR_INVALID_STATE;
        }
        if (server->pending_len == SSHD_PENDING_CAP) {
            uint32_t remaining = UINT32_MAX;
            if (timeout_ms != UINT32_MAX) {
                const uint32_t elapsed = sshd_now_ms(server) - start;
                if (elapsed >= timeout_ms) {
                    return ESP_ERR_TIMEOUT;
                }
                remaining = timeout_ms - elapsed;
            }
            const esp_err_t err = sshd_flush_pending(server, remaining);
            if (err != ESP_OK) {
                return err;
            }
        }
        size_t space = SSHD_PENDING_CAP - server->pending_len;
        size_t take = len < space ? len : space;
        memcpy(server->pending + server->pending_len, data, take);
        server->pending_len += take;
        data += take;
        len -= take;
    }
    return ESP_OK;
}

static esp_err_t sshd_send_exit_status(solar_os_sshd_t *server, uint32_t status)
{
    if (!server->channel_open || !server->remote_channel_valid ||
        server->client_closed) {
        return ESP_OK;
    }
    uint8_t payload[64];
    sshd_writer_t writer;
    sshd_writer_init(&writer, payload, sizeof(payload));
    sshd_writer_u8(&writer, SSHD_MSG_CHANNEL_REQUEST);
    sshd_writer_u32(&writer, server->remote_channel);
    sshd_writer_cstring(&writer, "exit-status");
    sshd_writer_u8(&writer, 0);
    sshd_writer_u32(&writer, status);
    if (writer.overflow) {
        return ESP_ERR_INVALID_SIZE;
    }
    return sshd_send_packet_ex(server, payload, writer.length, true);
}

esp_err_t solar_os_sshd_flush(solar_os_sshd_t *server, uint32_t timeout_ms)
{
    if (server == NULL || server->magic != SSHD_MAGIC) {
        return ESP_ERR_INVALID_ARG;
    }
    const uint32_t start = sshd_now_ms(server);
    for (;;) {
        if (server->disconnected || server->client_closed) {
            return server->pending_len == 0 && server->tx_len == 0 ?
                ESP_OK : ESP_ERR_INVALID_STATE;
        }

        if (server->pending_len > 0) {
            uint32_t remaining = UINT32_MAX;
            if (timeout_ms != UINT32_MAX) {
                const uint32_t elapsed = sshd_now_ms(server) - start;
                remaining = elapsed >= timeout_ms ? 0 : timeout_ms - elapsed;
            }
            const esp_err_t pending_err =
                sshd_flush_pending(server, remaining);
            if (pending_err == ESP_FAIL ||
                pending_err == ESP_ERR_INVALID_STATE) {
                return pending_err;
            }
            if (pending_err != ESP_OK && pending_err != ESP_ERR_TIMEOUT) {
                return pending_err;
            }
        }

        const esp_err_t tx_err = sshd_flush_tx(server);
        if (server->pending_len == 0 && server->tx_len == 0) {
            return ESP_OK;
        }
        if (tx_err == ESP_FAIL) {
            return ESP_ERR_INVALID_STATE;
        }
        uint32_t remaining = UINT32_MAX;
        if (timeout_ms != UINT32_MAX) {
            const uint32_t elapsed = sshd_now_ms(server) - start;
            if (elapsed >= timeout_ms) {
                return ESP_ERR_TIMEOUT;
            }
            remaining = timeout_ms - elapsed;
        }
        if (server->tx_pumping) {
            return ESP_ERR_TIMEOUT;
        }
        const uint32_t slice = remaining < SSHD_IO_TIMEOUT_MS ?
            remaining : SSHD_IO_TIMEOUT_MS;
        server->tx_pumping = true;
        const esp_err_t recv_err =
            sshd_process_one(server, slice);
        server->tx_pumping = false;
        if (recv_err != ESP_OK && recv_err != ESP_ERR_TIMEOUT) {
            return recv_err;
        }
    }
}

void solar_os_sshd_shutdown(solar_os_sshd_t *server)
{
    if (server == NULL || server->magic != SSHD_MAGIC) {
        return;
    }
    /* Settle pending shell output and any client-initiated rekey before
     * announcing the end of the session. */
    (void)sshd_flush_pending(server, 1000);
    (void)solar_os_sshd_flush(server, 1000);
    (void)sshd_send_exit_status(server, 0);
    (void)sshd_send_channel_eof(server);
    (void)sshd_send_channel_close(server);
    (void)solar_os_sshd_flush(server, 2000);
    server->disconnected = true;
}

#ifdef SSHD_TEST
bool solar_os_sshd_test_channel_packet_limit(uint32_t advertised,
                                             uint32_t *limit)
{
    return sshd_channel_packet_limit(advertised, limit);
}

void solar_os_sshd_test_clear_rx(solar_os_sshd_t *server)
{
    if (server != NULL && server->magic == SSHD_MAGIC) {
        server->rx_len = 0;
        server->pending_len = 0;
    }
}

void solar_os_sshd_test_set_local_window(solar_os_sshd_t *server,
                                         uint32_t remaining)
{
    if (server != NULL && server->magic == SSHD_MAGIC) {
        server->local_window_remaining = remaining;
    }
}

uint32_t solar_os_sshd_test_local_window(const solar_os_sshd_t *server)
{
    return server != NULL && server->magic == SSHD_MAGIC ?
        server->local_window_remaining : 0;
}

esp_err_t solar_os_sshd_test_inject_channel_data(solar_os_sshd_t *server,
                                                  const uint8_t *data,
                                                  size_t len)
{
    if (server == NULL || server->magic != SSHD_MAGIC ||
        (data == NULL && len > 0) || len > 48U) {
        return ESP_ERR_INVALID_ARG;
    }
    uint8_t payload[64];
    payload[0] = SSHD_MSG_CHANNEL_DATA;
    payload[1] = (uint8_t)(server->local_channel >> 24);
    payload[2] = (uint8_t)(server->local_channel >> 16);
    payload[3] = (uint8_t)(server->local_channel >> 8);
    payload[4] = (uint8_t)server->local_channel;
    payload[5] = 0;
    payload[6] = 0;
    payload[7] = 0;
    payload[8] = (uint8_t)len;
    if (len > 0) {
        memcpy(payload + 9, data, len);
    }
    return sshd_handle_channel_data(server,
                                    SSHD_MSG_CHANNEL_DATA,
                                    payload,
                                    9U + len);
}

void solar_os_sshd_test_tx_state(const solar_os_sshd_t *server,
                                 solar_os_sshd_test_tx_state_t *state)
{
    memset(state, 0, sizeof(*state));
    if (server == NULL || server->magic != SSHD_MAGIC) {
        return;
    }
    state->tx_seq = server->tx.seq;
    state->tx_len = server->tx_len;
    state->tx_active = server->tx.active;
    memcpy(state->tx_nonce, server->tx.nonce, sizeof(state->tx_nonce));
}

void solar_os_sshd_test_saturate_tx(solar_os_sshd_t *server)
{
    if (server == NULL || server->magic != SSHD_MAGIC) {
        return;
    }
    server->tx_head = 0;
    server->tx_tail = 0;
    server->tx_len = SSHD_TX_QUEUE_CAP;
}
#endif

esp_err_t solar_os_sshd_fingerprint(const solar_os_sshd_t *server,
                                    char *buffer,
                                    size_t buffer_len)
{
    if (server == NULL || server->magic != SSHD_MAGIC ||
        buffer == NULL || buffer_len < 8U) {
        return ESP_ERR_INVALID_ARG;
    }
    uint8_t digest[32];
    if (mbedtls_sha256(server->host_key_blob,
                       server->host_key_blob_len,
                       digest,
                       0) != 0) {
        return ESP_FAIL;
    }
    uint8_t encoded[64];
    size_t encoded_len = 0;
    if (mbedtls_base64_encode(encoded,
                              sizeof(encoded),
                              &encoded_len,
                              digest,
                              sizeof(digest)) != 0) {
        return ESP_FAIL;
    }
    while (encoded_len > 0 && encoded[encoded_len - 1U] == '=') {
        encoded_len--;
    }
    if (encoded_len + 8U > buffer_len) {
        return ESP_ERR_INVALID_SIZE;
    }
    memcpy(buffer, "SHA256:", 7);
    memcpy(buffer + 7, encoded, encoded_len);
    buffer[7 + encoded_len] = '\0';
    return ESP_OK;
}
