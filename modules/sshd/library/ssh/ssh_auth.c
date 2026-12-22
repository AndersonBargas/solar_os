/* User authentication (RFC 4252): publickey and password. */
#include "ssh_internal.h"

#include "ssh_keys.h"

/* A rejected password or signature is answered only after this long, which
 * also stalls the connection: guessing costs the client real time. */
#define AUTH_FAILURE_DELAY_MS 1500U
/* Requests allowed before success, counting the free ones (key queries and
 * "none"), so a client cannot probe keys without limit. */
#define AUTH_REQUEST_MAX 40U

static void send_failure(ssh_conn_t *conn)
{
    ssh_writer_t w;
    ssh_tx_begin(conn, &w, SSH_MSG_USERAUTH_FAILURE);
    ssh_put_cstring(&w, conn->server->password_valid ? "publickey,password" : "publickey");
    ssh_put_u8(&w, 0); /* partial success */
    ssh_tx_end(conn, &w);
}

/* Count a real failed attempt and answer it late. */
static void reject(ssh_conn_t *conn, const char *user, uint32_t now_ms)
{
    const ssh_server_t *server = conn->server;
    if (server->event) server->event(server->user, conn, SSH_EVENT_AUTH_FAILED, user);
    if (++conn->auth_failures >= server->auth_tries) {
        ssh_fail(conn, SSH_DISCONNECT_NO_MORE_AUTH_METHODS, "too many authentication failures");
        return;
    }
    conn->auth_failure_pending = true;
    conn->auth_ready_ms = now_ms + AUTH_FAILURE_DELAY_MS;
}

bool ssh_auth_step(ssh_conn_t *conn, uint32_t now_ms)
{
    if (conn->auth_failure_pending && (int32_t)(now_ms - conn->auth_ready_ms) >= 0) {
        conn->auth_failure_pending = false;
        send_failure(conn);
    }
    return conn->auth_failure_pending;
}

static void accept(ssh_conn_t *conn, const char *user)
{
    const ssh_server_t *server = conn->server;
    ssh_writer_t w;
    ssh_tx_begin(conn, &w, SSH_MSG_USERAUTH_SUCCESS);
    ssh_tx_end(conn, &w);
    memcpy(conn->user, user, strlen(user) + 1U);
    conn->authenticated = true;
    if (server->event) server->event(server->user, conn, SSH_EVENT_AUTHENTICATED, user);
}

/* The signature covers string session_id followed by the request up to the
 * signature itself (RFC 4252 section 7). The request sits in the receive
 * buffer with SSH_RX_HEADROOM spare bytes before it, so the session id is
 * written in front of the message type and the whole range verified in
 * place, without copying a request that can carry a 4096-bit RSA key. */
static bool signature_valid(ssh_conn_t *conn, uint8_t *payload, const uint8_t *signed_end,
                            ssh_view_t algorithm, ssh_view_t blob, ssh_view_t signature)
{
    uint8_t *start = payload - 1U - 36U;
    ssh_store_u32(start, 32);
    memcpy(start + 4, conn->session_id, 32);
    /* payload[-1] still holds SSH_MSG_USERAUTH_REQUEST. */
    return ssh_key_verify(algorithm, blob, signature, start, (size_t)(signed_end - start));
}

static void request(ssh_conn_t *conn, uint8_t *payload, size_t size, uint32_t now_ms)
{
    const ssh_server_t *server = conn->server;
    ssh_reader_t r = ssh_reader(payload, size);
    const ssh_view_t user_view = ssh_get_string(&r);
    const ssh_view_t service = ssh_get_string(&r);
    const ssh_view_t method = ssh_get_string(&r);
    char user[SSH_USER_MAX + 1U];
    if (r.bad || !conn->service_accepted) {
        ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "malformed authentication request");
        return;
    }
    if (conn->authenticated) return; /* RFC 4252 section 5.1: silently ignored. */
    if (++conn->auth_requests > AUTH_REQUEST_MAX) {
        ssh_fail(conn, SSH_DISCONNECT_NO_MORE_AUTH_METHODS, "too many authentication requests");
        return;
    }
    const bool user_ok = ssh_view_copy(user_view, user, sizeof(user)) && user[0] != '\0' &&
                         ssh_view_is(service, "ssh-connection");
    if (!user_ok) user[0] = '\0';

    if (ssh_view_is(method, "publickey")) {
        const bool has_signature = ssh_get_bool(&r);
        const ssh_view_t algorithm = ssh_get_string(&r);
        const ssh_view_t blob = ssh_get_string(&r);
        const uint8_t *signed_end = r.at;
        const ssh_view_t signature = has_signature ? ssh_get_string(&r) : (ssh_view_t){NULL, 0};
        if (r.bad) {
            ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "malformed authentication request");
            return;
        }
        const bool allowed = user_ok && ssh_key_usable(algorithm, blob) &&
                             server->key_authorized(server->user, user, blob);
        if (!has_signature) {
            /* A query: would this key be accepted? Costs no signature. */
            if (!allowed) {
                send_failure(conn);
                return;
            }
            ssh_writer_t w;
            ssh_tx_begin(conn, &w, SSH_MSG_USERAUTH_PK_OK);
            ssh_put_string(&w, algorithm.data, algorithm.size);
            ssh_put_string(&w, blob.data, blob.size);
            ssh_tx_end(conn, &w);
        } else if (allowed && signature_valid(conn, payload, signed_end, algorithm, blob, signature)) {
            accept(conn, user);
        } else {
            reject(conn, user, now_ms);
        }
    } else if (ssh_view_is(method, "password") && server->password_valid) {
        const bool change = ssh_get_bool(&r);
        const ssh_view_t password = ssh_get_string(&r);
        if (r.bad) {
            ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "malformed authentication request");
        } else if (user_ok && !change && server->password_valid(server->user, user, password)) {
            accept(conn, user);
        } else {
            reject(conn, user, now_ms);
        }
        sshc_wipe(payload, size);
    } else {
        send_failure(conn); /* "none" and unknown methods list what is offered. */
    }
}

void ssh_auth_input(ssh_conn_t *conn, uint8_t type, uint8_t *payload, size_t size, uint32_t now_ms)
{
    if (type == SSH_MSG_SERVICE_REQUEST) {
        ssh_reader_t r = ssh_reader(payload, size);
        const ssh_view_t name = ssh_get_string(&r);
        if (r.bad || !ssh_view_is(name, "ssh-userauth")) {
            ssh_fail(conn, SSH_DISCONNECT_SERVICE_NOT_AVAILABLE, "service not available");
            return;
        }
        ssh_writer_t w;
        ssh_tx_begin(conn, &w, SSH_MSG_SERVICE_ACCEPT);
        ssh_put_string(&w, name.data, name.size);
        ssh_tx_end(conn, &w);
        conn->service_accepted = true;
    } else if (type == SSH_MSG_USERAUTH_REQUEST) {
        request(conn, payload, size, now_ms);
    } else {
        ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "unexpected authentication packet");
    }
}
