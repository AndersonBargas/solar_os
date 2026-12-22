/* The sshd-core library: lifecycle, the worker loop, connections,
 * authentication policy and host keys. */
#include <stdarg.h>

#include "sshd_internal.h"

#include "ssh_keys.h"
#include "sshc_25519.h"
#include "sshc_p256.h"
#include "sshc_util.h"

#define SERVICE(table, name, abi, last) \
    ((const table *)host->get_service(name, abi, (uint32_t)(offsetof(table, last) + sizeof(void *))))

static const char HOST_KEY_MAGIC[8] = {'S', 'O', 'L', 'S', 'S', 'H', 'K', '1'};

static const solar_os_native_library_host_api_v1_t *host;
static sshd_t *server;

/* Milliseconds from the microsecond clock, modulo 2^32, using 32-bit
 * division only: 2^32 = 4294967 * 1000 + 296. */
uint32_t sshd_now_ms(const sshd_t *sshd)
{
    const uint64_t now_us = (uint64_t)sshd->services.time->now_us();
    const uint32_t high = (uint32_t)(now_us >> 32), low = (uint32_t)now_us;
    const uint32_t carry = high * 296U;
    return high * 4294967U + carry / 1000U + low / 1000U + (carry % 1000U + low % 1000U) / 1000U;
}

void sshd_wake(sshd_t *sshd)
{
    const uint8_t token = 1;
    (void)sshd->services.queue->overwrite(sshd->wake, &token, sizeof(token));
}

/* ---- engine callbacks ---- */

static int net_read(void *net, uint8_t *data, size_t capacity)
{
    const sshd_slot_t *slot = net;
    size_t count = 0;
    const int result = server->services.ports->read(slot->port, data, capacity, 0, &count);
    if (result == SOLAR_OS_NATIVE_OK || result == SOLAR_OS_NATIVE_ERROR_TIMEOUT) return (int)count;
    return -1;
}

static int net_write(void *net, const uint8_t *data, size_t size)
{
    const sshd_slot_t *slot = net;
    size_t count = 0;
    const int result = server->services.ports->write(slot->port, data, size, &count);
    if (result == SOLAR_OS_NATIVE_OK || result == SOLAR_OS_NATIVE_ERROR_TIMEOUT) return (int)count;
    return -1;
}

static bool random_bytes(void *user, uint8_t *out, size_t size)
{
    const sshd_t *sshd = user;
    return sshd->services.crypto->secure_random(out, size) == SOLAR_OS_NATIVE_OK;
}

/* Any user name may log in with a key listed in authorized_keys: SolarOS is
 * a single-user system. The file is read on demand and never cached. */
static bool key_authorized(void *user, const char *username, ssh_view_t blob)
{
    const sshd_t *sshd = user;
    (void)username;
    char *text = sshd->services.memory->alloc(SSHD_AUTHORIZED_KEYS_MAX);
    if (!text) return false;
    size_t size = 0;
    const bool found =
        sshd->services.fs->read(sshd->authorized_keys, text, SSHD_AUTHORIZED_KEYS_MAX, &size) == SOLAR_OS_NATIVE_OK &&
        ssh_authorized_keys_match(text, size, blob);
    sshd->services.memory->free(text);
    return found;
}

/* Compared as digests, so neither the length nor the content leaks. */
static bool password_valid(void *user, const char *username, ssh_view_t password)
{
    const sshd_t *sshd = user;
    uint8_t digest[32];
    (void)username;
    sshc_sha256(password.data, password.size, digest);
    return sshc_ct_equal(digest, sshd->password_hash, sizeof(digest));
}

static void sftp_release(void *owner, void *sftp)
{
    sshd_t *sshd = owner;
    /* A session that ends without closing its file still stores it. */
    sshd_files_release(sshd);
    sshd->services.memory->free(sftp);
}

static bool stream_open(void *user, const ssh_stream_request_t *request,
                        const ssh_stream_ops_t **ops, void **stream)
{
    sshd_t *sshd = user;
    if (request->kind == SSH_STREAM_SHELL) return sshd_shell_open(sshd, request, ops, stream);
    if (request->kind != SSH_STREAM_SUBSYSTEM || !ssh_text_equal(request->command, "sftp")) return false;
    sftp_t *sftp = sshd->services.memory->alloc(sizeof(*sftp));
    if (!sftp) return false;
    sftp_init(sftp, &sshd->sftp);
    *ops = &sftp_stream_ops;
    *stream = sftp;
    return true;
}

static void event(void *user, ssh_conn_t *conn, ssh_event_t what, const char *detail)
{
    sshd_t *sshd = user;
    (void)conn;
    if (what == SSH_EVENT_CLOSED) return;
    if (what == SSH_EVENT_AUTHENTICATED) sshd->logins++;
    else sshd->failures++;
    size_t size = strlen(detail);
    if (size > SSH_USER_MAX) size = SSH_USER_MAX;
    memcpy(sshd->last_user, detail, size);
    sshd->last_user[size] = '\0';
}

/* ---- connections ---- */

static void slot_release(sshd_t *sshd, sshd_slot_t *slot, uint32_t retry_ms)
{
    if (slot->link) {
        ssh_conn_close(&slot->link->conn);
        sshc_wipe(slot->link, sizeof(*slot->link));
        sshd->services.memory->free(slot->link);
        slot->link = NULL;
    }
    slot->connected = false;
    slot->claimed = false; /* The claim itself is closed before the next one. */
    slot->retry_ms = retry_ms;
}

/* A slot without a client holds no buffers. The TCP port only shows that a
 * client arrived by moving bytes, so the slot offers the identification
 * line, which every connection starts with, and allocates when some of it
 * is taken. */
static bool slot_greet(sshd_t *sshd, sshd_slot_t *slot, uint32_t now_ms)
{
    static const char greeting[] = SSHD_VERSION "\r\n";
    size_t sent = 0;
    const int result = sshd->services.ports->write(slot->port, (const uint8_t *)greeting, sizeof(greeting) - 1U, &sent);
    if (result != SOLAR_OS_NATIVE_OK && result != SOLAR_OS_NATIVE_ERROR_TIMEOUT) {
        slot_release(sshd, slot, now_ms + 250U);
        return false;
    }
    if (sent == 0U) return false;
    slot->link = sshd->services.memory->alloc(sizeof(*slot->link));
    if (!slot->link) {
        slot_release(sshd, slot, now_ms + 1000U); /* Closing the claim drops the client. */
        return false;
    }
    ssh_conn_open(&slot->link->conn, &sshd->server, slot, slot->link->rx, sizeof(slot->link->rx),
                  slot->link->tx, sizeof(slot->link->tx), sent, now_ms);
    slot->connected = true;
    return true;
}

/* Serve one slot. Returns true when bytes moved. */
static bool slot_step(sshd_t *sshd, sshd_slot_t *slot, uint32_t now_ms)
{
    const solar_os_native_ports_api_v1_t *ports = sshd->services.ports;
    if (!slot->claimed) {
        if ((int32_t)(now_ms - slot->retry_ms) < 0) return false;
        /* A previous claim may still be closing. */
        if (slot->port && ports->close(slot->port) != SOLAR_OS_NATIVE_OK) {
            slot->retry_ms = now_ms + 250U;
            return false;
        }
        slot->port = 0;
        /* Each claim of a listener's port serves one new TCP connection. */
        if (ports->claim(slot->name, "sshd", &slot->port) != SOLAR_OS_NATIVE_OK) {
            slot->retry_ms = now_ms + 1000U;
            return false;
        }
        slot->claimed = true;
    }
    if (!slot->link && !slot_greet(sshd, slot, now_ms)) return false;
    const unsigned result = ssh_conn_step(&slot->link->conn, now_ms);
    if (result & SSH_STEP_CLOSED) {
        slot_release(sshd, slot, now_ms);
        return true;
    }
    return (result & SSH_STEP_ACTIVE) != 0U;
}

static void worker_main(void *argument)
{
    sshd_t *sshd = argument;
    const sshd_services_t *s = &sshd->services;
    uint32_t last_active_ms = sshd_now_ms(sshd);
    unsigned streak = 0;
    while (!sshd->stopping) {
        const uint32_t now_ms = sshd_now_ms(sshd);
        bool active = false, connected = false;
        for (unsigned i = 0; i < sshd->slot_count; i++) {
            if (slot_step(sshd, &sshd->slots[i], now_ms)) active = true;
            if (sshd->slots[i].connected) connected = true;
        }
        sshd_shells_service(sshd, now_ms);
        if (active) {
            last_active_ms = now_ms;
            /* Keep going while data flows, but let other tasks in. */
            if (++streak >= 32U) {
                streak = 0;
                s->time->sleep_ms(1);
            }
            continue;
        }
        streak = 0;
        /* The TCP port can only be polled, so the wait is short while a
         * client is talking and grows as the link stays quiet. Shell output
         * does not wait for it: the shell's task wakes this queue. */
        const uint32_t quiet_ms = now_ms - last_active_ms;
        const uint32_t timeout_ms = !connected ? 200U : quiet_ms < 2000U ? 10U : quiet_ms < 30000U ? 30U : 100U;
        uint8_t token;
        (void)s->queue->receive(sshd->wake, &token, sizeof(token), timeout_ms);
    }
    for (unsigned i = 0; i < sshd->slot_count; i++) slot_release(sshd, &sshd->slots[i], 0);
}

/* ---- host keys ---- */

static bool keys_derive(ssh_host_keys_t *keys)
{
    sshc_ed25519_public(keys->ed25519_public, keys->ed25519_seed);
    return sshc_p256_public(keys->p256_public, keys->p256_secret);
}

/* The host keys live in one small file: a magic, the Ed25519 seed and the
 * P-256 secret. It is created on first start. */
static int keys_load(sshd_t *sshd)
{
    const sshd_services_t *s = &sshd->services;
    char path[SFTP_PATH_MAX], directory[SFTP_PATH_MAX];
    uint8_t file[sizeof(HOST_KEY_MAGIC) + 64U];
    size_t size = 0;
    if (s->fs->default_path(".ssh/sshd_host_key", path, sizeof(path)) != SOLAR_OS_NATIVE_OK ||
        s->fs->default_path(".ssh", directory, sizeof(directory)) != SOLAR_OS_NATIVE_OK) {
        return SOLAR_OS_NATIVE_ERROR_NOT_FOUND;
    }
    int result = SOLAR_OS_NATIVE_OK;
    if (s->fs->read(path, file, sizeof(file), &size) == SOLAR_OS_NATIVE_OK && size == sizeof(file) &&
        memcmp(file, HOST_KEY_MAGIC, sizeof(HOST_KEY_MAGIC)) == 0) {
        memcpy(sshd->keys.ed25519_seed, file + 8, 32);
        memcpy(sshd->keys.p256_secret, file + 40, 32);
        if (!keys_derive(&sshd->keys)) result = SOLAR_OS_NATIVE_ERROR_FAILED;
    } else {
        do {
            if (!random_bytes(sshd, file + 8, 64)) {
                result = SOLAR_OS_NATIVE_ERROR_FAILED;
                break;
            }
            memcpy(sshd->keys.ed25519_seed, file + 8, 32);
            memcpy(sshd->keys.p256_secret, file + 40, 32);
        } while (!keys_derive(&sshd->keys));
        memcpy(file, HOST_KEY_MAGIC, sizeof(HOST_KEY_MAGIC));
        if (result == SOLAR_OS_NATIVE_OK) {
            (void)s->fs->mkdir(directory, true, true);
            result = s->fs->write(path, file, sizeof(file), false);
        }
    }
    sshc_wipe(file, sizeof(file));
    return result;
}

/* ---- lifecycle ---- */

static bool services_resolve(sshd_services_t *s)
{
    s->tcp = SERVICE(solar_os_native_tcp_stream_api_v1_t, "stream.tcp", 1, remove);
    s->ports = SERVICE(solar_os_native_ports_api_v1_t, "io.ports", 1, write);
    s->provider = SERVICE(solar_os_native_port_provider_api_v1_t, "io.ports.provider", 1, close);
    s->sessions = SERVICE(solar_os_native_sessions_api_v1_t, "sessions", 1, stop_port_shell);
    s->thread = SERVICE(solar_os_native_thread_api_v1_t, "thread", 1, worker_join);
    s->queue = SERVICE(solar_os_native_queue_api_v1_t, "queue", 1, overwrite);
    s->time = SERVICE(solar_os_native_time_api_v1_t, "time", 1, sleep_ms);
    s->memory = SERVICE(solar_os_native_memory_api_v1_t, "memory", 1, free);
    s->fs = SERVICE(solar_os_native_fs_api_v1_t, "fs", 1, truncate);
    s->crypto = SERVICE(solar_os_native_crypto_api_v1_t, "crypto", 1, secure_random);
    s->library = SERVICE(solar_os_native_library_service_api_v1_t, "library", 1, release);
    s->libc = SERVICE(solar_os_native_libc_api_v1_t, "libc", 1, format);
    return s->tcp && s->ports && s->provider && s->sessions && s->thread && s->queue && s->time &&
           s->memory && s->fs && s->crypto && s->library && s->libc;
}

/* Undo start as far as it got. Returns false while something is still in
 * use; calling again later resumes where it stopped. */
static bool teardown(sshd_t *sshd)
{
    const sshd_services_t *s = &sshd->services;
    if (sshd->worker) {
        sshd->stopping = 1;
        sshd_wake(sshd);
        if (s->thread->worker_join(sshd->worker) != 0) return false;
        sshd->worker = NULL;
    }
    while (sshd->slot_count) {
        sshd_slot_t *slot = &sshd->slots[sshd->slot_count - 1U];
        if (slot->port && s->ports->close(slot->port) != SOLAR_OS_NATIVE_OK) return false;
        slot->port = 0;
        const int removed = s->tcp->remove(slot->name);
        if (removed != SOLAR_OS_NATIVE_OK && removed != SOLAR_OS_NATIVE_ERROR_NOT_FOUND) return false;
        sshd->slot_count--;
    }
    sshd_files_release(sshd);
    /* Shell tasks stop on their own schedule; give them a moment. */
    for (unsigned tries = 0; !sshd_shells_stop(sshd); tries++) {
        if (tries >= 60U) return false;
        s->time->sleep_ms(50);
    }
    if (sshd->wake && s->queue->close(sshd->wake) != SOLAR_OS_NATIVE_OK) return false;
    sshd->wake = 0;
    return true;
}

static int stop(void)
{
    sshd_t *sshd = server;
    if (!sshd) return SOLAR_OS_NATIVE_OK;
    if (!teardown(sshd)) return SOLAR_OS_NATIVE_ERROR_BUSY;
    const solar_os_native_memory_api_v1_t *memory = sshd->services.memory;
    const solar_os_native_library_service_api_v1_t *library = sshd->services.library;
    const uint32_t lease = sshd->started ? sshd->lease : 0;
    server = NULL;
    sshc_wipe(sshd, sizeof(*sshd));
    memory->free(sshd);
    if (lease) (void)library->release(lease);
    return SOLAR_OS_NATIVE_OK;
}

static int start(uint32_t lease, const sshd_options_t *options)
{
    if (server) return SOLAR_OS_NATIVE_ERROR_INVALID_STATE;
    if (!options || !lease || options->port_count > SSHD_CONN_MAX) return SOLAR_OS_NATIVE_ERROR_INVALID_ARGUMENT;
    sshd_services_t services;
    if (!services_resolve(&services)) return SOLAR_OS_NATIVE_ERROR_NOT_SUPPORTED;
    sshd_t *sshd = services.memory->alloc(sizeof(*sshd));
    if (!sshd) return SOLAR_OS_NATIVE_ERROR_NO_MEMORY;
    memset(sshd, 0, sizeof(*sshd));
    sshd->services = services;
    sshd->lease = lease;
    server = sshd;
    if (options->password && options->password[0]) {
        sshc_sha256(options->password, strlen(options->password), sshd->password_hash);
        sshd->has_password = true;
    }

    const sshd_services_t *s = &sshd->services;
    int result = s->fs->default_path(".ssh/authorized_keys", sshd->authorized_keys, sizeof(sshd->authorized_keys));
    if (result == SOLAR_OS_NATIVE_OK) result = s->fs->default_path("", sshd->home, sizeof(sshd->home));
    if (result == SOLAR_OS_NATIVE_OK) result = keys_load(sshd);
    if (result == SOLAR_OS_NATIVE_OK) result = s->queue->open(1, 1, false, &sshd->wake);
    if (result == SOLAR_OS_NATIVE_OK) result = sshd_shells_start(sshd);

    sshd->sftp = (sftp_config_t){
        .fs = &sshd_files,
        .fs_user = sshd,
        .home = sshd->home,
        .max_read = SSHD_BUFFER_SIZE - SSH_PACKET_OVERHEAD - SFTP_DATA_OVERHEAD - 16U,
        .release = sftp_release,
        .owner = sshd,
    };
    sshd->server = (ssh_server_t){
        .version = SSHD_VERSION,
        .keys = &sshd->keys,
        .user = sshd,
        .login_grace_ms = 60000,
        .keepalive_ms = 60000,
        .auth_tries = 6,
        .net_read = net_read,
        .net_write = net_write,
        .random = random_bytes,
        .key_authorized = key_authorized,
        .password_valid = sshd->has_password ? password_valid : NULL,
        .stream_open = stream_open,
        .event = event,
    };

    /* One place per requested port, which must all work. The places left
     * over share the first port; that only works on firmware that lets
     * several listener names use one TCP port. */
    const unsigned requested = options->port_count ? options->port_count : 1U;
    for (unsigned i = 0; i < SSHD_CONN_MAX && result == SOLAR_OS_NATIVE_OK; i++) {
        sshd_slot_t *slot = &sshd->slots[i];
        memcpy(slot->name, "sshd0", 6);
        slot->name[4] = (char)('0' + i);
        slot->tcp_port = i < options->port_count ? options->ports[i] : i ? sshd->slots[0].tcp_port : 22;
        const int listening = s->tcp->listen(slot->name, slot->tcp_port);
        if (listening != SOLAR_OS_NATIVE_OK) {
            if (i < requested) result = listening;
            break;
        }
        sshd->slot_count = i + 1U;
    }
    if (result == SOLAR_OS_NATIVE_OK &&
        s->thread->worker_start(&sshd->worker, worker_main, sshd, SSHD_WORKER_STACK, 1) != 0) {
        sshd->worker = NULL;
        result = SOLAR_OS_NATIVE_ERROR_NO_MEMORY;
    }
    if (result != SOLAR_OS_NATIVE_OK) {
        (void)stop(); /* The caller keeps its lease: started is still false. */
        return result;
    }
    sshd->started = true;
    return SOLAR_OS_NATIVE_OK;
}

/* ---- status ---- */

typedef struct {
    sshd_write_fn write;
    void *user;
} printer_t;

static void print(const printer_t *printer, const char *format, ...)
{
    char line[160];
    va_list arguments;
    va_start(arguments, format);
    const int size = server->services.libc->format(line, sizeof(line), format, arguments);
    va_end(arguments);
    if (size > 0) (void)printer->write(line, (size_t)size < sizeof(line) ? (size_t)size : sizeof(line) - 1U, printer->user);
}

static void print_fingerprint(const printer_t *printer, const sshd_t *sshd, unsigned algorithm)
{
    uint8_t blob[128];
    char text[64];
    ssh_writer_t w = ssh_writer(blob, sizeof(blob));
    ssh_hostkey_put_blob(&sshd->keys, algorithm, &w);
    ssh_key_fingerprint(blob, ssh_writer_size(&w), text, sizeof(text));
    print(printer, "host key %s %s\n", ssh_hostkey_names[algorithm], text);
}

static void status(sshd_write_fn write, void *user)
{
    const sshd_t *sshd = server;
    const printer_t printer = {write, user};
    if (!sshd || !sshd->started) return;
    unsigned clients = 0;
    for (unsigned i = 0; i < sshd->slot_count; i++) clients += sshd->slots[i].connected ? 1U : 0U;
    print(&printer, "port");
    for (unsigned i = 0; i < sshd->slot_count; i++) {
        /* Places that share a port follow it in the list. */
        if (i == 0U || sshd->slots[i].tcp_port != sshd->slots[0].tcp_port) {
            print(&printer, " %u", (unsigned)sshd->slots[i].tcp_port);
        }
    }
    print(&printer, ", clients %u/%u, shells %u/%u\n", clients, sshd->slot_count,
          sshd_shell_count(sshd), SSHD_SHELL_MAX);
    print(&printer, "login: public key (%s)%s\n", sshd->authorized_keys, sshd->has_password ? ", password" : "");
    print(&printer, "logins %u, failed attempts %u%s%s\n", (unsigned)sshd->logins, (unsigned)sshd->failures,
          sshd->last_user[0] ? ", last user " : "", sshd->last_user);
    for (unsigned algorithm = 0; algorithm < SSH_HOSTKEY_COUNT; algorithm++) {
        print_fingerprint(&printer, sshd, algorithm);
    }
}

static const sshd_api_v1_t api = {
    .abi_version = SSHD_LIBRARY_ABI,
    .struct_size = sizeof(api),
    .start = start,
    .stop = stop,
    .status = status,
};

static int shutdown(void)
{
    return server ? SOLAR_OS_NATIVE_ERROR_BUSY : SOLAR_OS_NATIVE_OK;
}

static const solar_os_native_library_descriptor_v1_t descriptor = {
    .abi_version = SOLAR_OS_NATIVE_LIBRARY_LIFECYCLE_ABI,
    .struct_size = sizeof(descriptor),
    .id = SSHD_LIBRARY_ID,
    .summary = "SSH server engine: transport, shell sessions and SFTP",
    .api = (const solar_os_native_library_api_header_v1_t *)&api,
    .shutdown = shutdown,
};

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    host = solar_os_native_library_host_v1();
    if (!host || host->abi_version != SOLAR_OS_NATIVE_LIBRARY_LIFECYCLE_ABI ||
        host->struct_size < sizeof(*host) || !host->register_library || !host->get_service) {
        return 1;
    }
    return host->register_library(&descriptor);
}
