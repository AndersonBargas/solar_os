#include "tls_client.h"

#include <stdio.h>
#include <string.h>

#include "bearssl.h"
#include "cloudflare_ca.h"
#include "compat.h"

#define TLS_CA_MAX 4U
#define TLS_CA_DN_MAX 256U
#define TLS_CA_KEY_MAX 520U
#define TLS_CA_EXP_MAX 8U
#define TLS_CERT_MAX 4096U
#define TLS_BUFFER_SIZE BR_SSL_BUFSIZE_BIDI
#define TLS_DEFAULT_TIMEOUT_MS 20000U
#define TLS_MAX_TIMEOUT_MS 60000U

typedef struct {
    br_x509_trust_anchor anchor;
    uint8_t dn[TLS_CA_DN_MAX];
    uint8_t key[TLS_CA_KEY_MAX];
    uint8_t exponent[TLS_CA_EXP_MAX];
} tls_ca_slot;

static int last_stage;

int tls_client_last_stage(void)
{
    return last_stage;
}

struct tls_client {
    const solar_os_native_net_api_v1_t *net;
    const solar_os_native_memory_api_v1_t *memory;
    const solar_os_native_crypto_api_v1_t *crypto;
    const solar_os_native_time_api_v1_t *time;
    const solar_os_native_clock_api_v1_t *clock;
    solar_os_native_handle_t net_context;
    uint32_t channel;
    uint32_t timeout_ms;
    tls_ca_slot ca[TLS_CA_MAX];
    br_x509_trust_anchor anchors[TLS_CA_MAX];
    size_t anchor_count;
    br_ssl_client_context client;
    br_x509_minimal_context x509;
    uint8_t *io;
    size_t io_size;
    bool cancelled_by_user;
    bool (*cancelled)(void *user);
    void *cancel_user;
};

typedef struct {
    tls_ca_slot *slot;
    size_t length;
    bool overflow;
} tls_dn_sink;

typedef struct {
    tls_client *client;
    uint8_t der[TLS_CERT_MAX];
    size_t length;
    bool overflow;
} tls_pem_sink;

static void tls_set_error(char *error, size_t capacity, const char *text)
{
    if (error && capacity) snprintf(error, capacity, "%s", text ? text : "TLS error");
}

static bool tls_cancel_requested(tls_client *client)
{
    if (client->cancelled_by_user) return true;
    if (client->cancelled && client->cancelled(client->cancel_user)) {
        client->cancelled_by_user = true;
        return true;
    }
    return false;
}

static uint32_t tls_remaining_ms(tls_client *client, int64_t deadline_us)
{
    const int64_t now = client->time->now_us();
    if (now >= deadline_us) return 0;
    const int64_t remaining = (deadline_us - now) / 1000;
    if (remaining <= 0) return 1;
    return remaining > UINT32_MAX ? UINT32_MAX : (uint32_t)remaining;
}

static void tls_dn_append(void *user, const void *data, size_t length)
{
    tls_dn_sink *sink = user;
    if (sink->length + length > TLS_CA_DN_MAX) {
        sink->overflow = true;
        return;
    }
    memcpy(sink->slot->dn + sink->length, data, length);
    sink->length += length;
}

static void tls_pem_append(void *user, const void *data, size_t length)
{
    tls_pem_sink *sink = user;
    if (sink->length + length > sizeof(sink->der)) {
        sink->overflow = true;
        return;
    }
    memcpy(sink->der + sink->length, data, length);
    sink->length += length;
}

static int tls_parse_ca_certificate(tls_client *client, const uint8_t *der, size_t length)
{
    if (client->anchor_count >= TLS_CA_MAX) return -1;
    tls_ca_slot *slot = &client->ca[client->anchor_count];
    memset(slot, 0, sizeof(*slot));
    tls_dn_sink dn = {.slot = slot, .length = 0, .overflow = false};
    br_x509_decoder_context decoder;
    br_x509_decoder_init(&decoder, tls_dn_append, &dn, NULL, NULL);
    br_x509_decoder_push(&decoder, der, length);
    const br_x509_pkey *pkey = br_x509_decoder_get_pkey(&decoder);
    if (br_x509_decoder_last_error(&decoder) != 0 || !pkey ||
        !br_x509_decoder_isCA(&decoder) || dn.overflow || dn.length == 0) {
        return -1;
    }
    slot->anchor.dn.data = slot->dn;
    slot->anchor.dn.len = dn.length;
    slot->anchor.flags = BR_X509_TA_CA;
    if (pkey->key_type == BR_KEYTYPE_RSA) {
        if (pkey->key.rsa.nlen > TLS_CA_KEY_MAX ||
            pkey->key.rsa.elen > TLS_CA_EXP_MAX) return -1;
        memcpy(slot->key, pkey->key.rsa.n, pkey->key.rsa.nlen);
        memcpy(slot->exponent, pkey->key.rsa.e, pkey->key.rsa.elen);
        slot->anchor.pkey.key_type = BR_KEYTYPE_RSA;
        slot->anchor.pkey.key.rsa.n = slot->key;
        slot->anchor.pkey.key.rsa.nlen = pkey->key.rsa.nlen;
        slot->anchor.pkey.key.rsa.e = slot->exponent;
        slot->anchor.pkey.key.rsa.elen = pkey->key.rsa.elen;
    } else if (pkey->key_type == BR_KEYTYPE_EC) {
        if (pkey->key.ec.qlen > TLS_CA_KEY_MAX) return -1;
        memcpy(slot->key, pkey->key.ec.q, pkey->key.ec.qlen);
        slot->anchor.pkey.key_type = BR_KEYTYPE_EC;
        slot->anchor.pkey.key.ec.curve = pkey->key.ec.curve;
        slot->anchor.pkey.key.ec.q = slot->key;
        slot->anchor.pkey.key.ec.qlen = pkey->key.ec.qlen;
    } else {
        return -1;
    }
    client->anchors[client->anchor_count] = slot->anchor;
    client->anchor_count++;
    return 0;
}

static int tls_parse_ca_pem(tls_client *client, const char *pem)
{
    if (!pem || !*pem) return -1;
    br_pem_decoder_context decoder;
    br_pem_decoder_init(&decoder);
    tls_pem_sink sink = {.client = client, .length = 0, .overflow = false};
    br_pem_decoder_setdest(&decoder, tls_pem_append, &sink);
    const size_t total = strlen(pem);
    size_t offset = 0;
    while (offset < total) {
        const size_t pushed = br_pem_decoder_push(&decoder, pem + offset, total - offset);
        offset += pushed;
        const int event = br_pem_decoder_event(&decoder);
        if (event == BR_PEM_BEGIN_OBJ) {
            sink.length = 0;
            sink.overflow = false;
        } else if (event == BR_PEM_END_OBJ) {
            if (sink.overflow || sink.length == 0 ||
                tls_parse_ca_certificate(client, sink.der, sink.length) != 0) {
                return -1;
            }
            sink.length = 0;
        } else if (event == BR_PEM_ERROR) {
            return -1;
        } else if (pushed == 0 && event == 0) {
            return -1;
        }
    }
    return client->anchor_count > 0 ? 0 : -1;
}

static int tls_flush(tls_client *client, int64_t deadline_us)
{
    for (;;) {
        size_t length = 0;
        unsigned char *buffer = br_ssl_engine_sendrec_buf(&client->client.eng, &length);
        if (!buffer || length == 0) return 0;
        const uint32_t timeout = tls_remaining_ms(client, deadline_us);
        if (timeout == 0 || tls_cancel_requested(client)) return -1;
        const int result = client->net->send(client->net_context, client->channel,
                                             SOLAR_OS_NATIVE_NET_TCP, NULL, 0,
                                             buffer, length, false, timeout);
        if (result != SOLAR_OS_NATIVE_OK) return -1;
        br_ssl_engine_sendrec_ack(&client->client.eng, length);
    }
}

static int tls_fill(tls_client *client, int64_t deadline_us)
{
    size_t capacity = 0;
    unsigned char *buffer = br_ssl_engine_recvrec_buf(&client->client.eng, &capacity);
    if (!buffer || capacity == 0) return 0;
    const uint32_t timeout = tls_remaining_ms(client, deadline_us);
    if (timeout == 0 || tls_cancel_requested(client)) return -1;
    solar_os_native_net_receive_v1_t received;
    memset(&received, 0, sizeof(received));
    const int result = client->net->receive(client->net_context, client->channel,
                                            SOLAR_OS_NATIVE_NET_TCP, buffer, capacity,
                                            timeout, &received);
    if (result == SOLAR_OS_NATIVE_ERROR_TIMEOUT ||
        (result == SOLAR_OS_NATIVE_OK && received.bytes == 0 &&
         (received.flags & SOLAR_OS_NATIVE_NET_TIMED_OUT))) {
        return 1;
    }
    if (result != SOLAR_OS_NATIVE_OK) return -1;
    if (received.bytes == 0) {
        return (received.flags & SOLAR_OS_NATIVE_NET_CLOSED) ? -1 : 1;
    }
    if (received.bytes > capacity) return -1;
    br_ssl_engine_recvrec_ack(&client->client.eng, received.bytes);
    return 0;
}

static int tls_pump(tls_client *client, int64_t deadline_us)
{
    for (;;) {
        if (tls_cancel_requested(client)) return -1;
        const unsigned state = br_ssl_engine_current_state(&client->client.eng);
        if (state & BR_SSL_CLOSED) return -1;
        if (state & BR_SSL_SENDREC) {
            if (tls_flush(client, deadline_us) != 0) return -1;
            continue;
        }
        if (state & BR_SSL_RECVREC) {
            const int filled = tls_fill(client, deadline_us);
            if (filled < 0) return -1;
            if (filled == 0) continue;
            return 0;
        }
        if (state & BR_SSL_RECVAPP) return 1;
        return 0;
    }
}

static int tls_handshake(tls_client *client, int64_t deadline_us)
{
    for (;;) {
        const int pumped = tls_pump(client, deadline_us);
        if (pumped < 0) return -1;
        const unsigned state = br_ssl_engine_current_state(&client->client.eng);
        if (state & BR_SSL_SENDAPP) {
            const char *selected = br_ssl_engine_get_selected_protocol(&client->client.eng);
            if (selected && strcmp(selected, "h2") == 0) return 0;
            last_stage = selected ? 9 : 10;
            return -1;
        }
        if (pumped == 0 && br_ssl_engine_current_state(&client->client.eng) == 0) return -1;
        if (tls_remaining_ms(client, deadline_us) == 0) return -1;
    }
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
    if (!out || !net || !memory || !crypto || !time || !clock ||
        !address || !*address || !server_name || !*server_name || !ca_pem || !*ca_pem ||
        !port || !clock->epoch_ms) {
        tls_set_error(error, error_capacity, "TLS service or argument unavailable");
        last_stage = 1;
        return -1;
    }
    *out = NULL;
    last_stage = 0;
    if (timeout_ms == 0) timeout_ms = TLS_DEFAULT_TIMEOUT_MS;
    if (timeout_ms > TLS_MAX_TIMEOUT_MS) timeout_ms = TLS_MAX_TIMEOUT_MS;
    tls_client *client = memory->alloc(sizeof(*client) + TLS_BUFFER_SIZE);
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
    client->io = (uint8_t *)(client + 1);
    client->io_size = TLS_BUFFER_SIZE;
    if (tls_parse_ca_pem(client, ca_pem) != 0) {
        tls_set_error(error, error_capacity, "TLS CA parse failed");
        last_stage = 2;
        memory->free(client);
        return -1;
    }
    uint64_t epoch_ms = 0;
    if (clock->epoch_ms(&epoch_ms) != SOLAR_OS_NATIVE_OK || epoch_ms < 1577836800000ULL) {
        tls_set_error(error, error_capacity, "TLS wall clock unavailable or invalid");
        last_stage = 3;
        memory->free(client);
        return -1;
    }
    const uint64_t epoch_seconds = epoch_ms / 1000ULL;
    const uint32_t days = (uint32_t)(epoch_seconds / 86400ULL + 719528ULL);
    const uint32_t seconds = (uint32_t)(epoch_seconds % 86400ULL);
    br_ssl_client_init_full(&client->client, &client->x509,
                            client->anchors, client->anchor_count);
    br_x509_minimal_set_time(&client->x509, days, seconds);
    br_ssl_engine_set_buffer(&client->client.eng, client->io, client->io_size, 1);
    static const char *protocols[] = {"h2"};
    br_ssl_engine_set_protocol_names(&client->client.eng, protocols, 1);
    uint8_t seed[32];
    if (crypto->random(seed, sizeof(seed)) != SOLAR_OS_NATIVE_OK) {
        tls_set_error(error, error_capacity, "TLS entropy unavailable");
        last_stage = 4;
        memory->free(client);
        return -1;
    }
    br_ssl_engine_inject_entropy(&client->client.eng, seed, sizeof(seed));
    memset(seed, 0, sizeof(seed));
    const int64_t deadline_us = time->now_us() + (int64_t)timeout_ms * 1000;
    if (net->tcp_connect(net_context, address, port, timeout_ms, &client->channel) !=
        SOLAR_OS_NATIVE_OK) {
        tls_set_error(error, error_capacity, "TLS TCP connect failed");
        last_stage = 5;
        memory->free(client);
        return -1;
    }
    if (br_ssl_client_reset(&client->client, server_name, 0) != 1) {
        tls_set_error(error, error_capacity, "TLS client reset failed");
        last_stage = 6;
        net->channel_close(net_context, client->channel);
        memory->free(client);
        return -1;
    }
    if (tls_handshake(client, deadline_us) != 0) {
        tls_set_error(error, error_capacity, "TLS handshake or certificate validation failed");
        const int tls_error = br_ssl_engine_last_error(&client->client.eng);
        if (tls_error >= BR_ERR_X509_BAD_TAG_VALUE && tls_error <= BR_ERR_X509_NOT_TRUSTED) {
            last_stage = 8;
        } else if (last_stage == 0) {
            last_stage = 10;
        }
        net->channel_close(net_context, client->channel);
        memory->free(client);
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
        size_t available = 0;
        unsigned char *data = br_ssl_engine_recvapp_buf(&client->client.eng, &available);
        if (data && available) {
            const size_t amount = available < capacity ? available : capacity;
            memcpy(buffer, data, amount);
            br_ssl_engine_recvapp_ack(&client->client.eng, amount);
            *length = amount;
            return 1;
        }
        const int pumped = tls_pump(client, deadline_us);
        if (pumped < 0) return -1;
        if (pumped == 0) return 0;
        if (tls_remaining_ms(client, deadline_us) == 0) return 0;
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
    const uint8_t *input = buffer;
    size_t offset = 0;
    while (offset < length) {
        size_t available = 0;
        unsigned char *data = br_ssl_engine_sendapp_buf(&client->client.eng, &available);
        if (!data || available == 0) {
            if (tls_pump(client, deadline_us) < 0) return -1;
            if (tls_remaining_ms(client, deadline_us) == 0) return -1;
            continue;
        }
        const size_t amount = (length - offset) < available ? (length - offset) : available;
        memcpy(data, input + offset, amount);
        br_ssl_engine_sendapp_ack(&client->client.eng, amount);
        offset += amount;
        if (tls_flush(client, deadline_us) != 0) return -1;
    }
    return 0;
}

void tls_client_close(tls_client *client)
{
    if (!client) return;
    if (client->channel && client->net) {
        br_ssl_engine_close(&client->client.eng);
        const int64_t deadline_us = client->time ? client->time->now_us() + 1000000 : 0;
        if (deadline_us) (void)tls_flush(client, deadline_us);
        client->net->channel_close(client->net_context, client->channel);
        client->channel = 0;
    }
    if (client->memory) client->memory->free(client);
}
