/* Shared between the engine's translation units; not for embedders. */
#pragma once

#include "ssh.h"

enum {
    SSH_MSG_DISCONNECT = 1, SSH_MSG_IGNORE = 2, SSH_MSG_UNIMPLEMENTED = 3, SSH_MSG_DEBUG = 4,
    SSH_MSG_SERVICE_REQUEST = 5, SSH_MSG_SERVICE_ACCEPT = 6, SSH_MSG_EXT_INFO = 7,
    SSH_MSG_KEXINIT = 20, SSH_MSG_NEWKEYS = 21,
    SSH_MSG_KEX_ECDH_INIT = 30, SSH_MSG_KEX_ECDH_REPLY = 31,
    SSH_MSG_USERAUTH_REQUEST = 50, SSH_MSG_USERAUTH_FAILURE = 51, SSH_MSG_USERAUTH_SUCCESS = 52,
    SSH_MSG_USERAUTH_PK_OK = 60,
    SSH_MSG_GLOBAL_REQUEST = 80, SSH_MSG_REQUEST_SUCCESS = 81, SSH_MSG_REQUEST_FAILURE = 82,
    SSH_MSG_CHANNEL_OPEN = 90, SSH_MSG_CHANNEL_OPEN_CONFIRMATION = 91, SSH_MSG_CHANNEL_OPEN_FAILURE = 92,
    SSH_MSG_CHANNEL_WINDOW_ADJUST = 93, SSH_MSG_CHANNEL_DATA = 94, SSH_MSG_CHANNEL_EXTENDED_DATA = 95,
    SSH_MSG_CHANNEL_EOF = 96, SSH_MSG_CHANNEL_CLOSE = 97, SSH_MSG_CHANNEL_REQUEST = 98,
    SSH_MSG_CHANNEL_SUCCESS = 99, SSH_MSG_CHANNEL_FAILURE = 100,
};

enum {
    SSH_DISCONNECT_PROTOCOL_ERROR = 2, SSH_DISCONNECT_KEY_EXCHANGE_FAILED = 3,
    SSH_DISCONNECT_MAC_ERROR = 5, SSH_DISCONNECT_SERVICE_NOT_AVAILABLE = 7,
    SSH_DISCONNECT_BY_APPLICATION = 11, SSH_DISCONNECT_NO_MORE_AUTH_METHODS = 14,
};

typedef enum {
    SSH_PHASE_VERSION = 0, /* Waiting for the client's identification line. */
    SSH_PHASE_RUN,
    SSH_PHASE_CLOSING,     /* Flushing a final DISCONNECT. */
    SSH_PHASE_CLOSED,
} ssh_phase_t;

typedef enum {
    SSH_KEX_IDLE = 0,      /* No exchange running. */
    SSH_KEX_INIT_SENT,     /* Our KEXINIT is out; waiting for the client's. */
    SSH_KEX_ECDH,          /* Waiting for KEX_ECDH_INIT. */
    SSH_KEX_NEWKEYS,       /* Our NEWKEYS is out; waiting for the client's. */
} ssh_kex_state_t;

typedef enum {
    SSH_CHANNEL_FREE = 0,
    SSH_CHANNEL_OPEN,
} ssh_channel_state_t;

/* Free space every incoming packet is guaranteed for its replies. */
#define SSH_TX_RESERVE 1280U
/* Unused space kept ahead of received packets (see ssh_auth.c). */
#define SSH_RX_HEADROOM 36U

/* ---- transport ---- */

/* Largest payload a packet started now could carry. */
size_t ssh_tx_room(ssh_conn_t *conn);
/* Start a packet of the given type. The writer covers the payload space. */
void ssh_tx_begin(ssh_conn_t *conn, ssh_writer_t *writer, uint8_t type);
/* Pad, protect and queue the packet. An overflowed writer closes the
 * connection instead. */
void ssh_tx_end(ssh_conn_t *conn, ssh_writer_t *writer);
/* Send DISCONNECT and close once it is flushed. */
void ssh_fail(ssh_conn_t *conn, uint32_t code, const char *reason);

/* ---- key exchange ---- */

void ssh_kex_send_init(ssh_conn_t *conn);
void ssh_kex_input(ssh_conn_t *conn, uint8_t type, const uint8_t *payload, size_t size);

/* ---- authentication ---- */

void ssh_auth_input(ssh_conn_t *conn, uint8_t type, uint8_t *payload, size_t size, uint32_t now_ms);
/* Send a failure whose delay has elapsed. Returns true while one is pending. */
bool ssh_auth_step(ssh_conn_t *conn, uint32_t now_ms);

/* ---- channels ---- */

void ssh_channel_input(ssh_conn_t *conn, uint8_t type, const uint8_t *payload, size_t size);
/* Move stream output into packets and reopen receive windows. Returns true
 * when anything was sent. */
bool ssh_channel_pump(ssh_conn_t *conn);
void ssh_channel_close_all(ssh_conn_t *conn);
