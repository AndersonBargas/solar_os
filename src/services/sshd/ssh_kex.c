/* Algorithm negotiation and ECDH key exchange (RFC 4253 section 7, RFC 5656,
 * RFC 8731, RFC 8308, and OpenSSH's strict key exchange extension). */
#include "ssh_internal.h"

#include "ssh_keys.h"
#include "sshc.h"

static const char *const kex_names[] = {
    "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
};
#define KEX_COUNT (sizeof(kex_names) / sizeof(kex_names[0]))
#define KEX_IS_X25519(index) ((index) < 2U)

static const char STRICT_SERVER[] = "kex-strict-s-v00@openssh.com";
static const char STRICT_CLIENT[] = "kex-strict-c-v00@openssh.com";

/* Name tables are arrays of records whose first member is the name. */
static const char *name_at(const void *names, size_t stride, size_t index)
{
    return *(const char *const *)(const void *)((const char *)names + index * stride);
}

static void put_names(ssh_writer_t *w, const void *names, size_t stride, size_t count, const char *extra)
{
    uint8_t *mark = ssh_put_string_begin(w);
    for (size_t i = 0; i < count; i++) {
        if (i) ssh_put_u8(w, ',');
        const char *name = name_at(names, stride, i);
        ssh_put_raw(w, name, strlen(name));
    }
    if (extra) {
        ssh_put_u8(w, ',');
        ssh_put_raw(w, extra, strlen(extra));
    }
    ssh_put_string_end(w, mark);
}

static bool list_has(ssh_view_t list, const char *name)
{
    const size_t size = strlen(name);
    for (size_t at = 0; at < list.size;) {
        size_t end = at;
        while (end < list.size && list.data[end] != ',') end++;
        if (end - at == size && memcmp(list.data + at, name, size) == 0) return true;
        at = end + 1U;
    }
    return false;
}

static bool first_is(ssh_view_t list, const char *name)
{
    const size_t size = strlen(name);
    return list.size >= size && memcmp(list.data, name, size) == 0 && (list.size == size || list.data[size] == ',');
}

/* The first name in the client's list that the server supports. */
static int negotiate(ssh_view_t list, const void *names, size_t stride, size_t count)
{
    for (size_t at = 0; at < list.size;) {
        size_t end = at;
        while (end < list.size && list.data[end] != ',') end++;
        for (size_t i = 0; i < count; i++) {
            const char *name = name_at(names, stride, i);
            if (strlen(name) == end - at && memcmp(list.data + at, name, end - at) == 0) return (int)i;
        }
        at = end + 1U;
    }
    return -1;
}

/* Our KEXINIT payload. It is rebuilt from the cookie when it is hashed. */
static void put_kexinit(const ssh_conn_t *conn, ssh_writer_t *w)
{
    ssh_put_raw(w, conn->kex_cookie, sizeof(conn->kex_cookie));
    put_names(w, kex_names, sizeof(kex_names[0]), KEX_COUNT, STRICT_SERVER);
    put_names(w, ssh_hostkey_names, sizeof(ssh_hostkey_names[0]), SSH_HOSTKEY_COUNT, NULL);
    for (unsigned direction = 0; direction < 2; direction++) {
        put_names(w, ssh_cipher_suites, sizeof(ssh_cipher_suites[0]), ssh_cipher_suite_count, NULL);
    }
    for (unsigned direction = 0; direction < 2; direction++) {
        put_names(w, ssh_mac_suites, sizeof(ssh_mac_suites[0]), ssh_mac_suite_count, NULL);
    }
    ssh_put_cstring(w, "none");
    ssh_put_cstring(w, "none");
    ssh_put_cstring(w, "");
    ssh_put_cstring(w, "");
    ssh_put_u8(w, 0);  /* first_kex_packet_follows */
    ssh_put_u32(w, 0);
}

void ssh_kex_send_init(ssh_conn_t *conn)
{
    ssh_writer_t w;
    if (!conn->server->random(conn->server->user, conn->kex_cookie, sizeof(conn->kex_cookie))) {
        ssh_fail(conn, SSH_DISCONNECT_KEY_EXCHANGE_FAILED, "random source failed");
        return;
    }
    ssh_tx_begin(conn, &w, SSH_MSG_KEXINIT);
    put_kexinit(conn, &w);
    ssh_tx_end(conn, &w);
    conn->kex = SSH_KEX_INIT_SENT;
}

static void hash_string(sshc_sha256_t *hash, const uint8_t *data, size_t size)
{
    uint8_t prefix[4];
    ssh_store_u32(prefix, (uint32_t)size);
    sshc_sha256_update(hash, prefix, 4);
    sshc_sha256_update(hash, data, size);
}

static void input_kexinit(ssh_conn_t *conn, const uint8_t *payload, size_t size)
{
    if (conn->kex == SSH_KEX_IDLE) {
        ssh_kex_send_init(conn); /* The client is rekeying. */
    } else if (conn->kex != SSH_KEX_INIT_SENT) {
        ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "unexpected KEXINIT");
    }
    if (conn->phase != SSH_PHASE_RUN) return;

    ssh_reader_t r = ssh_reader(payload, size);
    ssh_view_t lists[10];
    (void)ssh_get_raw(&r, 16);
    for (unsigned i = 0; i < 10; i++) lists[i] = ssh_get_string(&r);
    const bool guessed = ssh_get_bool(&r);
    (void)ssh_get_u32(&r);
    if (r.bad) {
        ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "malformed KEXINIT");
        return;
    }
    if (!conn->first_kex_done) {
        conn->strict = list_has(lists[0], STRICT_CLIENT);
        conn->ext_info = list_has(lists[0], "ext-info-c");
        /* Strict mode: KEXINIT must be the very first packet. */
        if (conn->strict && conn->sequence_in != 1U) {
            ssh_fail(conn, SSH_DISCONNECT_KEY_EXCHANGE_FAILED, "strict key exchange violated");
            return;
        }
    }
    const int kex = negotiate(lists[0], kex_names, sizeof(kex_names[0]), KEX_COUNT);
    const int hostkey = negotiate(lists[1], ssh_hostkey_names, sizeof(ssh_hostkey_names[0]), SSH_HOSTKEY_COUNT);
    const int cipher_in = negotiate(lists[2], ssh_cipher_suites, sizeof(ssh_cipher_suites[0]), ssh_cipher_suite_count);
    const int cipher_out = negotiate(lists[3], ssh_cipher_suites, sizeof(ssh_cipher_suites[0]), ssh_cipher_suite_count);
    int mac_in = negotiate(lists[4], ssh_mac_suites, sizeof(ssh_mac_suites[0]), ssh_mac_suite_count);
    int mac_out = negotiate(lists[5], ssh_mac_suites, sizeof(ssh_mac_suites[0]), ssh_mac_suite_count);
    /* An AEAD cipher brings its own integrity; the MAC list is then moot. */
    if (cipher_in >= 0 && ssh_cipher_suites[cipher_in].kind == SSH_CIPHER_CHACHA20_POLY1305) mac_in = 0;
    if (cipher_out >= 0 && ssh_cipher_suites[cipher_out].kind == SSH_CIPHER_CHACHA20_POLY1305) mac_out = 0;
    if (kex < 0 || hostkey < 0 || cipher_in < 0 || cipher_out < 0 || mac_in < 0 || mac_out < 0 ||
        !list_has(lists[6], "none") || !list_has(lists[7], "none")) {
        ssh_fail(conn, SSH_DISCONNECT_KEY_EXCHANGE_FAILED, "no common algorithms");
        return;
    }
    conn->kex_algorithm = (uint8_t)kex;
    conn->hostkey_algorithm = (uint8_t)hostkey;
    conn->cipher_in = (uint8_t)cipher_in;
    conn->cipher_out = (uint8_t)cipher_out;
    conn->mac_in = (uint8_t)mac_in;
    conn->mac_out = (uint8_t)mac_out;
    /* A wrong guess means the client's next exchange packet is discarded
     * (RFC 4253 section 7: a guess is right when both first choices agree). */
    conn->ignore_next_kex = guessed && !(first_is(lists[0], kex_names[0]) &&
                                         first_is(lists[1], ssh_hostkey_names[0]));

    /* H continues with I_C and I_S, each as a string including its type. */
    uint8_t ours[512], prefix[5];
    ssh_writer_t w = ssh_writer(ours, sizeof(ours));
    put_kexinit(conn, &w);
    sshc_sha256_copy(&conn->kex_hash, &conn->banner_hash);
    ssh_store_u32(prefix, (uint32_t)size + 1U);
    prefix[4] = SSH_MSG_KEXINIT;
    sshc_sha256_update(&conn->kex_hash, prefix, 5);
    sshc_sha256_update(&conn->kex_hash, payload, size);
    ssh_store_u32(prefix, (uint32_t)ssh_writer_size(&w) + 1U);
    sshc_sha256_update(&conn->kex_hash, prefix, 5);
    sshc_sha256_update(&conn->kex_hash, ours, ssh_writer_size(&w));
    conn->kex = SSH_KEX_ECDH;
}

/* RFC 4253 section 7.2: HASH(K || H || letter || session_id), extended once
 * with HASH(K || H || K1) for keys longer than one digest. */
static void derive(const ssh_conn_t *conn, char letter, uint8_t *out, size_t size)
{
    sshc_sha256_t hash = {0};
    uint8_t first[32];
    sshc_sha256_init(&hash);
    sshc_sha256_update(&hash, conn->kex_secret, conn->kex_secret_size);
    sshc_sha256_update(&hash, conn->kex_exchange, 32);
    sshc_sha256_update(&hash, &letter, 1);
    sshc_sha256_update(&hash, conn->session_id, 32);
    sshc_sha256_final(&hash, first);
    memcpy(out, first, size < 32U ? size : 32U);
    if (size > 32U) {
        uint8_t second[32];
        sshc_sha256_init(&hash);
        sshc_sha256_update(&hash, conn->kex_secret, conn->kex_secret_size);
        sshc_sha256_update(&hash, conn->kex_exchange, 32);
        sshc_sha256_update(&hash, first, 32);
        sshc_sha256_final(&hash, second);
        memcpy(out + 32, second, size - 32U);
        sshc_wipe(second, sizeof(second));
    }
    sshc_wipe(first, sizeof(first));
}

/* Derive and install one direction. Letters are IV, key, MAC key. */
static void install(ssh_conn_t *conn, ssh_cipher_t *cipher, unsigned suite_index, unsigned mac_index,
                    const char letters[3])
{
    const ssh_cipher_suite_t *suite = &ssh_cipher_suites[suite_index];
    const ssh_mac_suite_t *mac = suite->kind == SSH_CIPHER_AES_CTR ? &ssh_mac_suites[mac_index] : NULL;
    uint8_t iv[SSH_CIPHER_IV_MAX], key[SSH_CIPHER_KEY_MAX], mac_key[SSH_CIPHER_MAC_MAX];
    derive(conn, letters[0], iv, suite->iv_size);
    derive(conn, letters[1], key, suite->key_size);
    if (mac) derive(conn, letters[2], mac_key, mac->size);
    ssh_cipher_setup(cipher, suite, mac, key, iv, mac_key);
    sshc_wipe(key, sizeof(key));
    sshc_wipe(mac_key, sizeof(mac_key));
}

static void input_ecdh(ssh_conn_t *conn, const uint8_t *payload, size_t size)
{
    const ssh_server_t *server = conn->server;
    if (conn->kex != SSH_KEX_ECDH) {
        ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "unexpected key exchange packet");
        return;
    }
    ssh_reader_t r = ssh_reader(payload, size);
    const ssh_view_t client_public = ssh_get_string(&r);
    uint8_t secret[32], server_public[SSHC_P256_POINT_SIZE], shared[32];
    size_t public_size = 0;
    bool ok = !r.bad && server->random(server->user, secret, sizeof(secret));
    if (ok && KEX_IS_X25519(conn->kex_algorithm)) {
        public_size = 32;
        ok = client_public.size == 32;
        if (ok) {
            ok = sshc_key_public(SSHC_KEY_X25519, secret, server_public, 32) &&
                 sshc_key_agree(SSHC_KEY_X25519, secret, client_public.data, 32, shared);
        }
    } else if (ok) {
        public_size = SSHC_P256_POINT_SIZE;
        ok = client_public.size == SSHC_P256_POINT_SIZE;
        /* A random 256-bit string is a valid scalar except with negligible
         * probability; retry rather than bias it. */
        for (unsigned tries = 0;
             ok && !sshc_key_public(SSHC_KEY_P256, secret, server_public, SSHC_P256_POINT_SIZE); tries++) {
            ok = tries < 8U && server->random(server->user, secret, sizeof(secret));
        }
        ok = ok && sshc_key_agree(SSHC_KEY_P256, secret, client_public.data, SSHC_P256_POINT_SIZE, shared);
    }
    sshc_wipe(secret, sizeof(secret));
    if (!ok) {
        ssh_fail(conn, SSH_DISCONNECT_KEY_EXCHANGE_FAILED, "key exchange failed");
        return;
    }

    /* K travels as an mpint in every hash that uses it. */
    ssh_writer_t k = ssh_writer(conn->kex_secret, sizeof(conn->kex_secret));
    ssh_put_mpint(&k, shared, sizeof(shared));
    conn->kex_secret_size = (uint8_t)ssh_writer_size(&k);
    sshc_wipe(shared, sizeof(shared));

    uint8_t host_blob[128];
    ssh_writer_t blob = ssh_writer(host_blob, sizeof(host_blob));
    ssh_hostkey_put_blob(server->keys, conn->hostkey_algorithm, &blob);
    hash_string(&conn->kex_hash, host_blob, ssh_writer_size(&blob));
    hash_string(&conn->kex_hash, client_public.data, client_public.size);
    hash_string(&conn->kex_hash, server_public, public_size);
    sshc_sha256_update(&conn->kex_hash, conn->kex_secret, conn->kex_secret_size);
    sshc_sha256_final(&conn->kex_hash, conn->kex_exchange);
    if (!conn->first_kex_done) memcpy(conn->session_id, conn->kex_exchange, 32);

    ssh_writer_t w;
    ssh_tx_begin(conn, &w, SSH_MSG_KEX_ECDH_REPLY);
    ssh_put_string(&w, host_blob, ssh_writer_size(&blob));
    ssh_put_string(&w, server_public, public_size);
    uint8_t *mark = ssh_put_string_begin(&w);
    if (!ssh_hostkey_put_signature(server->keys, conn->hostkey_algorithm, conn->kex_exchange, &w)) {
        ssh_fail(conn, SSH_DISCONNECT_KEY_EXCHANGE_FAILED, "host key signature failed");
        return;
    }
    ssh_put_string_end(&w, mark);
    ssh_tx_end(conn, &w);

    ssh_tx_begin(conn, &w, SSH_MSG_NEWKEYS);
    ssh_tx_end(conn, &w);
    /* Everything after our NEWKEYS uses the new server-to-client keys. */
    install(conn, &conn->out, conn->cipher_out, conn->mac_out, "BDF");
    if (conn->strict) conn->sequence_out = 0;
    if (!conn->first_kex_done && conn->ext_info) {
        ssh_tx_begin(conn, &w, SSH_MSG_EXT_INFO);
        ssh_put_u32(&w, 1);
        ssh_put_cstring(&w, "server-sig-algs");
        ssh_put_cstring(&w, SSH_CLIENT_SIGNATURE_ALGORITHMS);
        ssh_tx_end(conn, &w);
    }
    conn->kex = SSH_KEX_NEWKEYS;
}

static void input_newkeys(ssh_conn_t *conn)
{
    if (conn->kex != SSH_KEX_NEWKEYS) {
        ssh_fail(conn, SSH_DISCONNECT_PROTOCOL_ERROR, "unexpected NEWKEYS");
        return;
    }
    install(conn, &conn->in, conn->cipher_in, conn->mac_in, "ACE");
    if (conn->strict) conn->sequence_in = 0;
    sshc_wipe(conn->kex_secret, sizeof(conn->kex_secret));
    sshc_wipe(conn->kex_exchange, sizeof(conn->kex_exchange));
    sshc_sha256_close(&conn->kex_hash);
    conn->kex = SSH_KEX_IDLE;
    conn->first_kex_done = true;
}

void ssh_kex_input(ssh_conn_t *conn, uint8_t type, const uint8_t *payload, size_t size)
{
    if (type == SSH_MSG_KEXINIT) {
        input_kexinit(conn, payload, size);
    } else if (type == SSH_MSG_NEWKEYS) {
        input_newkeys(conn);
    } else if (conn->ignore_next_kex) {
        conn->ignore_next_kex = false;
    } else {
        input_ecdh(conn, payload, size);
    }
}
