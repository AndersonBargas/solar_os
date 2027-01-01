/* Binary packet layer and the connection step loop (RFC 4253). */
#include "ssh_internal.h"

/* Wire bytes a packet adds around its payload: length, padding length, the
 * longest padding and the MAC. */
static size_t tx_overhead(const ssh_conn_t *conn)
{
    return 5U + conn->out.block + 3U + conn->out.mac_size;
}

size_t ssh_tx_room(ssh_conn_t *conn)
{
    if (conn->tx_head == conn->tx_tail) {
        conn->tx_head = conn->tx_tail = 0;
    } else if (conn->tx_head >= conn->tx_capacity / 2U) {
        /* Slide the unsent tail down once the front half is free. */
        memmove(conn->tx, conn->tx + conn->tx_head, conn->tx_tail - conn->tx_head);
        conn->tx_tail -= conn->tx_head;
        conn->tx_head = 0;
    }
    const size_t space = conn->tx_capacity - conn->tx_tail, overhead = tx_overhead(conn);
    return space > overhead ? space - overhead : 0;
}

void ssh_tx_begin(ssh_conn_t *conn, ssh_writer_t *writer, uint8_t type)
{
    const size_t room = conn->phase < SSH_PHASE_CLOSING ? ssh_tx_room(conn) : 0;
    *writer = ssh_writer(conn->tx + conn->tx_tail + 5U, room);
    ssh_put_u8(writer, type);
}

static void tx_seal(ssh_conn_t *conn, size_t payload)
{
    uint8_t *packet = conn->tx + conn->tx_tail;
    const size_t block = conn->out.block;
    /* The padded region excludes the length field when it is authenticated
     * separately (AEAD and encrypt-then-MAC). */
    const size_t aligned = (ssh_cipher_length_outside(&conn->out) ? 1U : 5U) + payload;
    size_t padding = block - aligned % block;
    if (padding < 4U) padding += block;
    const size_t size = 5U + payload + padding;
    ssh_store_u32(packet, (uint32_t)(size - 4U));
    packet[4] = (uint8_t)padding;
    /* Zero padding: every supported cipher is a stream construction. */
    memset(packet + 5U + payload, 0, padding);
    conn->tx_tail += (uint32_t)ssh_cipher_seal(&conn->out, conn->sequence_out++, packet, size);
}

void ssh_tx_end(ssh_conn_t *conn, ssh_writer_t *writer)
{
    if (conn->phase >= SSH_PHASE_CLOSING) return;
    if (writer->bad) {
        /* The reserve was too small for a reply: a bug, not a peer error. */
        conn->close_reason = "send buffer overflow";
        conn->phase = SSH_PHASE_CLOSED;
        return;
    }
    tx_seal(conn, ssh_writer_size(writer));
}

void ssh_fail(ssh_conn_t *conn, uint32_t code, const char *reason)
{
    if (conn->phase >= SSH_PHASE_CLOSING) return;
    if (conn->phase == SSH_PHASE_RUN) {
        ssh_writer_t w;
        ssh_tx_begin(conn, &w, SSH_MSG_DISCONNECT);
        ssh_put_u32(&w, code);
        ssh_put_cstring(&w, reason);
        ssh_put_cstring(&w, "");
        if (!w.bad) tx_seal(conn, ssh_writer_size(&w));
    }
    conn->close_reason = reason;
    conn->phase = SSH_PHASE_CLOSING;
}

static void lost(ssh_conn_t *conn, const char *reason)
{
    if (conn->phase == SSH_PHASE_CLOSED) return;
    if (!conn->close_reason) conn->close_reason = reason;
    conn->phase = SSH_PHASE_CLOSED;
}

/* Hand queued bytes to the transport. Returns true when any moved. */
static bool tx_flush(ssh_conn_t *conn)
{
    bool moved = false;
    while (conn->tx_head < conn->tx_tail) {
        const int n = conn->server->net_write(conn->net, conn->tx + conn->tx_head, conn->tx_tail - conn->tx_head);
        if (n < 0) {
            lost(conn, "connection lost");
            break;
        }
        if (n == 0) break;
        conn->tx_head += (uint32_t)n;
        moved = true;
    }
    return moved;
}

/* Pull bytes from the transport into the free tail of the receive buffer. */
static bool rx_fill(ssh_conn_t *conn)
{
    if (conn->rx_head == conn->rx_tail) {
        conn->rx_head = conn->rx_tail = SSH_RX_HEADROOM;
    } else if (conn->rx_tail == conn->rx_capacity ||
               (conn->rx_need && conn->rx_head + conn->rx_need > conn->rx_capacity)) {
        memmove(conn->rx + SSH_RX_HEADROOM, conn->rx + conn->rx_head, conn->rx_tail - conn->rx_head);
        conn->rx_tail -= conn->rx_head - SSH_RX_HEADROOM;
        conn->rx_head = SSH_RX_HEADROOM;
    }
    if (conn->rx_tail == conn->rx_capacity) return false;
    const int n = conn->server->net_read(conn->net, conn->rx + conn->rx_tail, conn->rx_capacity - conn->rx_tail);
    if (n < 0) {
        lost(conn, "connection closed by peer");
        return false;
    }
    conn->rx_tail += (uint32_t)n;
    return n > 0;
}

/* Consume the client's identification line (RFC 4253 section 4.2). */
static bool rx_version(ssh_conn_t *conn)
{
    const uint8_t *line = conn->rx + conn->rx_head;
    const size_t available = conn->rx_tail - conn->rx_head;
    const uint8_t *newline = ssh_find_byte(line, available, '\n');
    if (!newline) {
        if (available > 255U) ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "identification too long");
        return false;
    }
    size_t size = (size_t)(newline - line);
    conn->rx_head += (uint32_t)size + 1U;
    if (size && line[size - 1] == '\r') size--;
    if (size > 253U || size < 8U || (memcmp(line, "SSH-2.0-", 8) != 0 && memcmp(line, "SSH-1.99-", 9) != 0)) {
        ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "unsupported protocol version");
        return false;
    }
    /* The exchange hash starts with both identification strings. */
    uint8_t prefix[4];
    const size_t ours = strlen(conn->server->version);
    sshc_sha256_init(&conn->banner_hash);
    ssh_store_u32(prefix, (uint32_t)size);
    sshc_sha256_update(&conn->banner_hash, prefix, 4);
    sshc_sha256_update(&conn->banner_hash, line, size);
    ssh_store_u32(prefix, (uint32_t)ours);
    sshc_sha256_update(&conn->banner_hash, prefix, 4);
    sshc_sha256_update(&conn->banner_hash, conn->server->version, ours);
    conn->phase = SSH_PHASE_RUN;
    return true;
}

static void dispatch(ssh_conn_t *conn, uint8_t type, uint8_t *payload, size_t size, uint32_t now_ms)
{
    switch (type) {
    case SSH_MSG_DISCONNECT:
        lost(conn, "disconnected by client");
        return;
    case SSH_MSG_IGNORE:
    case SSH_MSG_UNIMPLEMENTED:
    case SSH_MSG_DEBUG:
        /* Strict key exchange forbids filler during the first exchange. */
        if (conn->strict && !conn->first_kex_done) {
            ssh_fail(conn, SSH_DISCONNECT_KEY_EXCHANGE_FAILED, "unexpected packet in strict key exchange");
        }
        return;
    case SSH_MSG_KEXINIT:
    case SSH_MSG_NEWKEYS:
    case SSH_MSG_KEX_ECDH_INIT:
        ssh_kex_input(conn, type, payload, size);
        return;
    default:
        break;
    }
    if (conn->kex != SSH_KEX_IDLE) {
        ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "unexpected packet during key exchange");
    } else if (type == SSH_MSG_SERVICE_REQUEST || (type >= 50 && type <= 79)) {
        ssh_auth_input(conn, type, payload, size, now_ms);
    } else if (type >= 80 && type <= 127 && conn->authenticated) {
        ssh_channel_input(conn, type, payload, size);
    } else if (type >= 80 && type <= 127) {
        ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "authentication required");
    } else {
        ssh_writer_t w;
        ssh_tx_begin(conn, &w, SSH_MSG_UNIMPLEMENTED);
        ssh_put_u32(&w, conn->sequence_in - 1U);
        ssh_tx_end(conn, &w);
    }
}

/* Process every complete packet in the receive buffer. */
static bool rx_packets(ssh_conn_t *conn, uint32_t now_ms)
{
    bool progressed = false;
    while (conn->phase == SSH_PHASE_RUN && !conn->auth_failure_pending) {
        uint8_t *packet = conn->rx + conn->rx_head;
        const size_t available = conn->rx_tail - conn->rx_head;
        if (!conn->rx_need) {
            if (available < conn->in.head) break;
            const uint32_t length = ssh_cipher_length(&conn->in, conn->sequence_in, packet);
            const uint32_t aligned = length + (ssh_cipher_length_outside(&conn->in) ? 0U : 4U);
            if (length < 5U || aligned % conn->in.block != 0U ||
                length > conn->rx_capacity - SSH_RX_HEADROOM - 4U - conn->in.mac_size) {
                ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "bad packet length");
                break;
            }
            conn->rx_length = length;
            conn->rx_need = 4U + length + conn->in.mac_size;
        }
        if (available < conn->rx_need) break;
        /* Never start a packet whose replies might not fit. */
        if (ssh_tx_room(conn) < SSH_TX_RESERVE) break;
        if (!ssh_cipher_open(&conn->in, conn->sequence_in, packet, conn->rx_length)) {
            ssh_fail(conn, SSH_DISCONNECT_MAC_ERROR, "packet integrity check failed");
            break;
        }
        const uint32_t padding = packet[4];
        if (padding < 4U || padding + 2U > conn->rx_length) {
            ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "bad packet padding");
            break;
        }
        conn->sequence_in++;
        conn->last_rx_ms = now_ms;
        conn->keepalives = 0;
        progressed = true;
        dispatch(conn, packet[5], packet + 6, conn->rx_length - padding - 2U, now_ms);
        conn->rx_head += conn->rx_need;
        conn->rx_need = 0;
    }
    return progressed;
}

static bool receive(ssh_conn_t *conn, uint32_t now_ms)
{
    bool progressed = false;
    /* One transport read per step keeps a busy peer from starving others. */
    for (unsigned pass = 0; pass < 2 && conn->phase < SSH_PHASE_CLOSING; pass++) {
        if (conn->phase == SSH_PHASE_VERSION) {
            if (rx_version(conn)) progressed = true;
        } else if (rx_packets(conn, now_ms)) {
            progressed = true;
        }
        if (pass || conn->phase >= SSH_PHASE_CLOSING || !rx_fill(conn)) break;
        progressed = true;
    }
    return progressed;
}

static void keepalive(ssh_conn_t *conn, uint32_t now_ms)
{
    const uint32_t interval = conn->server->keepalive_ms;
    if (!interval) return;
    const uint32_t silent = now_ms - conn->last_rx_ms;
    /* Drop a peer that has gone quiet for the whole probe budget. This runs
     * during a key exchange too: a probe cannot, but the silence must still be
     * bounded, or a peer that stalls mid-rekey holds the one client slot for
     * good. */
    if (silent >= interval * 4U) {
        ssh_fail(conn, SSH_DISCONNECT_BY_APPLICATION, "keepalive timeout");
        return;
    }
    /* High-level traffic is forbidden between KEXINIT and NEWKEYS (RFC 4253
     * section 7.1), so hold the probe until the exchange finishes. */
    if (conn->kex != SSH_KEX_IDLE) return;
    if (silent < interval * (conn->keepalives + 1U)) return;
    if (ssh_tx_room(conn) < 64U) return;
    ssh_writer_t w;
    ssh_tx_begin(conn, &w, SSH_MSG_GLOBAL_REQUEST);
    ssh_put_cstring(&w, "keepalive@openssh.com");
    ssh_put_u8(&w, 1);
    ssh_tx_end(conn, &w);
    conn->keepalives++;
}

void ssh_conn_open(ssh_conn_t *conn, const ssh_server_t *server, void *net, uint8_t *rx, size_t rx_capacity,
                   uint8_t *tx, size_t tx_capacity, size_t greeted, uint32_t now_ms)
{
    memset(conn, 0, sizeof(*conn));
    conn->server = server;
    conn->net = net;
    conn->rx = rx;
    conn->tx = tx;
    conn->rx_capacity = (uint32_t)rx_capacity;
    conn->tx_capacity = (uint32_t)tx_capacity;
    conn->rx_head = conn->rx_tail = SSH_RX_HEADROOM;
    conn->opened_ms = conn->last_rx_ms = now_ms;
    ssh_cipher_clear(&conn->in);
    ssh_cipher_clear(&conn->out);
    /* Identification line, then our KEXINIT without waiting for the client. */
    const size_t size = strlen(server->version);
    memcpy(conn->tx, server->version, size);
    memcpy(conn->tx + size, "\r\n", 2);
    conn->tx_tail = (uint32_t)size + 2U;
    conn->tx_head = (uint32_t)(greeted < size + 2U ? greeted : size + 2U);
    conn->peer_seen = greeted != 0U;
    conn->phase = SSH_PHASE_VERSION;
    ssh_kex_send_init(conn);
}

unsigned ssh_conn_step(ssh_conn_t *conn, uint32_t now_ms)
{
    if (conn->phase == SSH_PHASE_CLOSED) return SSH_STEP_CLOSED;
    bool active = tx_flush(conn);
    if (!conn->peer_seen) {
        /* Nobody has taken our identification line yet. */
        if (!active) return conn->phase == SSH_PHASE_CLOSED ? SSH_STEP_CLOSED : 0U;
        conn->peer_seen = true;
        conn->opened_ms = conn->last_rx_ms = now_ms;
    }
    if (conn->phase < SSH_PHASE_CLOSING) {
        if (!conn->authenticated && now_ms - conn->opened_ms > conn->server->login_grace_ms) {
            ssh_fail(conn, SSH_DISCONNECT_BY_APPLICATION, "login timeout");
        }
        if (conn->auth_failure_pending) (void)ssh_auth_step(conn, now_ms);
        if (receive(conn, now_ms)) active = true;
        if (conn->phase == SSH_PHASE_RUN && conn->authenticated) {
            /* Channel data is also forbidden mid-rekey, but liveness is not. */
            if (conn->kex == SSH_KEX_IDLE && ssh_channel_pump(conn)) active = true;
            keepalive(conn, now_ms);
        }
        if (tx_flush(conn)) active = true;
    }
    if (conn->phase == SSH_PHASE_CLOSING && conn->tx_head == conn->tx_tail) conn->phase = SSH_PHASE_CLOSED;
    if (conn->phase == SSH_PHASE_CLOSING && now_ms - conn->last_rx_ms > 5000U) lost(conn, "close timeout");
    return (active ? SSH_STEP_ACTIVE : 0U) | (conn->phase == SSH_PHASE_CLOSED ? SSH_STEP_CLOSED : 0U);
}

void ssh_conn_close(ssh_conn_t *conn)
{
    const ssh_server_t *server = conn->server;
    if (!server) return;
    ssh_channel_close_all(conn);
    if (server->event) server->event(server->user, conn, SSH_EVENT_CLOSED, conn->close_reason ? conn->close_reason : "closed");
    ssh_cipher_clear(&conn->in);
    ssh_cipher_clear(&conn->out);
    sshc_sha256_close(&conn->banner_hash);
    sshc_sha256_close(&conn->kex_hash);
    sshc_wipe(conn, sizeof(*conn));
    conn->phase = SSH_PHASE_CLOSED;
}

bool ssh_conn_output_pending(const ssh_conn_t *conn)
{
    return conn->tx_head < conn->tx_tail;
}

bool ssh_conn_connected(const ssh_conn_t *conn)
{
    return conn->peer_seen;
}

bool ssh_conn_authenticated(const ssh_conn_t *conn)
{
    return conn->authenticated;
}

const char *ssh_conn_user(const ssh_conn_t *conn)
{
    return conn->user;
}

unsigned ssh_conn_channel_count(const ssh_conn_t *conn)
{
    unsigned count = 0;
    for (unsigned i = 0; i < SSH_CHANNEL_MAX; i++) count += conn->channels[i].state != SSH_CHANNEL_FREE;
    return count;
}
