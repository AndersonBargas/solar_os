/* SSH-2 server protocol engine.
 *
 * The engine is a single-threaded, non-blocking state machine with no I/O of
 * its own and no allocation: the embedder supplies the byte transport, the
 * packet buffers, randomness, the authentication policy and the streams
 * behind session channels (shell, SFTP). One ssh_conn_t serves one TCP
 * connection; call ssh_conn_step() whenever the transport or a stream may
 * have made progress.
 *
 * Implemented: RFC 4253 transport with curve25519-sha256 and
 * ecdh-sha2-nistp256 key exchange, ssh-ed25519 and ecdsa-sha2-nistp256 host
 * keys, chacha20-poly1305@openssh.com and aes-ctr + hmac-sha2 packet
 * protection, strict key exchange, client-initiated rekeying and
 * server-sig-algs; RFC 4252 publickey and password authentication; RFC 4254
 * session channels. */
#pragma once

#include "ssh_cipher.h"
#include "ssh_wire.h"
#include "sshc.h"

#define SSH_CHANNEL_MAX 4U
#define SSH_USER_MAX 32U
#define SSH_TERM_MAX 24U

/* Bytes a packet buffer needs beyond the largest channel data it carries. */
#define SSH_PACKET_OVERHEAD 160U
/* Smallest usable packet buffer: it must hold a client KEXINIT and the
 * largest authentication request (a 4096-bit RSA key and signature). */
#define SSH_BUFFER_MIN 4096U

typedef struct ssh_conn ssh_conn_t;

/* A byte stream behind a session channel. Calls come only from
 * ssh_conn_step() and ssh_conn_close(), on the caller's thread. */
typedef struct {
    /* How many more bytes from the client the stream can take right now.
     * The engine advertises exactly this as the channel's receive window,
     * so the client never sends more and nothing is buffered in between.
     * It must not depend on the client reading the stream's output first:
     * a stream that stops accepting input until its output drains would
     * deadlock against a client that does the same. */
    size_t (*window)(void *stream);
    /* Bytes from the client, never more than window() last allowed. */
    void (*write)(void *stream, const uint8_t *data, size_t size);
    /* Produce bytes for the client directly into the outgoing packet.
     * Return the count, or 0 when nothing is ready. Set *done once the
     * stream has ended and has no more output; *exit_status is then sent. */
    size_t (*read)(void *stream, uint8_t *out, size_t capacity, bool *done, uint32_t *exit_status);
    /* The client will send no more data. Optional. */
    void (*eof)(void *stream);
    /* Terminal size changed. Optional. */
    void (*resize)(void *stream, uint16_t columns, uint16_t rows);
    /* Release the stream. No call follows. */
    void (*close)(void *stream);
} ssh_stream_ops_t;

typedef enum {
    SSH_STREAM_SHELL = 0,
    SSH_STREAM_EXEC,
    SSH_STREAM_SUBSYSTEM,
} ssh_stream_kind_t;

/* Borrowed for the duration of stream_open. */
typedef struct {
    ssh_stream_kind_t kind;
    const char *command;   /* Exec command line or subsystem name; "" for a shell. */
    const char *user;
    const char *term;      /* "" without a pty request. */
    bool has_pty;
    uint16_t columns, rows;
} ssh_stream_request_t;

typedef struct {
    uint8_t ed25519_seed[32], ed25519_public[32];
    uint8_t p256_secret[32], p256_public[65];
} ssh_host_keys_t;

typedef enum {
    SSH_EVENT_AUTHENTICATED = 0, /* detail: user name */
    SSH_EVENT_AUTH_FAILED,       /* detail: user name */
    SSH_EVENT_CLOSED,            /* detail: reason */
} ssh_event_t;

/* Shared, immutable server configuration. */
typedef struct {
    const char *version;         /* Identification string without CR LF, e.g. "SSH-2.0-Example_1.0". */
    const ssh_host_keys_t *keys;
    void *user;                  /* Passed to every callback below. */
    uint32_t login_grace_ms;     /* Close unauthenticated connections after this long. */
    uint32_t keepalive_ms;       /* Probe an idle peer this often; 0 disables. Three misses close. */
    uint8_t auth_tries;          /* Failed attempts allowed per connection. */

    /* Transport. Return the byte count, 0 when nothing can move now, or a
     * negative value once the peer is gone. */
    int (*net_read)(void *net, uint8_t *data, size_t capacity);
    int (*net_write)(void *net, const uint8_t *data, size_t size);
    /* Cryptographically secure random bytes. Returns false on failure. */
    bool (*random)(void *user, uint8_t *out, size_t size);
    /* Is this public key blob allowed to log in as username? */
    bool (*key_authorized)(void *user, const char *username, ssh_view_t blob);
    /* Password check; NULL disables password authentication. */
    bool (*password_valid)(void *user, const char *username, ssh_view_t password);
    /* Create the stream for a session channel. Returns false to refuse. */
    bool (*stream_open)(void *user, const ssh_stream_request_t *request,
                        const ssh_stream_ops_t **ops, void **stream);
    /* Optional notifications. detail is borrowed. */
    void (*event)(void *user, ssh_conn_t *conn, ssh_event_t event, const char *detail);
} ssh_server_t;

/* ssh_conn_step() result bits. */
#define SSH_STEP_ACTIVE 1U  /* Bytes moved; stepping again soon is worthwhile. */
#define SSH_STEP_CLOSED 2U  /* The connection ended; call ssh_conn_close(). */

/* Start serving a transport. It may be a listener that accepts lazily: the
 * login timer only starts once the transport has moved the first bytes, so
 * a connection can be opened ahead of its client. The buffers must outlive the
 * connection and hold at least SSH_BUFFER_MIN bytes each; larger buffers
 * allow larger channel data packets (up to capacity - SSH_PACKET_OVERHEAD).
 *
 * An embedder that would rather not hold buffers for a client that is not
 * there yet can offer the identification line itself (server->version
 * followed by CR LF) and open the connection once the transport takes some
 * of it: greeted is the number of its bytes already sent, otherwise 0. */
void ssh_conn_open(ssh_conn_t *conn, const ssh_server_t *server, void *net, uint8_t *rx, size_t rx_capacity,
                   uint8_t *tx, size_t tx_capacity, size_t greeted, uint32_t now_ms);
unsigned ssh_conn_step(ssh_conn_t *conn, uint32_t now_ms);
/* Close every stream and wipe key material. Safe on any opened connection. */
void ssh_conn_close(ssh_conn_t *conn);

/* Bytes are waiting for the transport to take them. */
bool ssh_conn_output_pending(const ssh_conn_t *conn);

/* Introspection for status output. */
bool ssh_conn_connected(const ssh_conn_t *conn);
bool ssh_conn_authenticated(const ssh_conn_t *conn);
const char *ssh_conn_user(const ssh_conn_t *conn);
unsigned ssh_conn_channel_count(const ssh_conn_t *conn);

/* ---- Private state; embedders only need its size. ---- */

typedef struct {
    uint8_t state;             /* ssh_channel_state_t */
    bool has_pty, eof_sent, close_sent, done;
    uint16_t columns, rows;
    uint32_t remote_id, remote_window, remote_packet;
    uint32_t local_window;     /* Bytes the client may still send. */
    uint32_t exit_status;
    const ssh_stream_ops_t *ops;
    void *stream;
    char term[SSH_TERM_MAX];
} ssh_channel_t;

struct ssh_conn {
    const ssh_server_t *server;
    void *net;
    uint8_t *rx, *tx;
    uint32_t rx_capacity, rx_head, rx_tail;  /* Received bytes are rx[rx_head..rx_tail). */
    uint32_t rx_length, rx_need;             /* Current packet: length field and wire size; 0 = unknown. */
    uint32_t tx_capacity, tx_head, tx_tail;  /* Bytes awaiting the transport are tx[tx_head..tx_tail). */
    uint32_t sequence_in, sequence_out;
    uint32_t opened_ms, last_rx_ms, auth_ready_ms;

    uint8_t phase;             /* ssh_phase_t */
    uint8_t kex;               /* ssh_kex_state_t */
    uint8_t kex_algorithm, hostkey_algorithm;
    uint8_t cipher_in, cipher_out, mac_in, mac_out; /* Negotiated suite indexes. */
    uint8_t auth_failures, auth_requests, keepalives;
    bool strict, ext_info, first_kex_done, ignore_next_kex;
    bool service_accepted, authenticated, auth_failure_pending;
    bool peer_seen;            /* Bytes have moved: a client is really there. */

    ssh_cipher_t in, out;
    sshc_sha256_t banner_hash; /* SHA-256 state after V_C and V_S. */
    sshc_sha256_t kex_hash;    /* ... and after I_C and I_S of the running exchange. */
    uint8_t kex_cookie[16];
    uint8_t kex_secret[37];    /* Shared secret K as an mpint, kept until NEWKEYS arrives. */
    uint8_t kex_secret_size;
    uint8_t kex_exchange[32];  /* Exchange hash H of the running exchange. */
    uint8_t session_id[32];

    char user[SSH_USER_MAX + 1U];
    const char *close_reason;
    ssh_channel_t channels[SSH_CHANNEL_MAX];
};
