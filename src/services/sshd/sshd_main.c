/* The SSH server on SolarOS: lifecycle, the worker loop, connections,
 * authentication policy and host keys. */
#include "sshd_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/select.h>
#include <unistd.h>

#include "esp_timer.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"
#include "lwip/tcp.h"

#include "solar_os_log.h"
#include "solar_os_shell_io.h"
#include "solar_os_task.h"
#include "solar_os_wifi.h"
#include "ssh_keys.h"
#include "sshc.h"

#define SSHD_WORKER_PRIORITY (tskIDLE_PRIORITY + 2)
#define SSHD_LATENCY_OWNER "job:sshd"

static const char *TAG = "solar_os_sshd";
static const char HOST_KEY_MAGIC[8] = {'S', 'O', 'L', 'S', 'S', 'H', 'K', '1'};

/* The running server. The lock keeps it alive for a status reader. */
static sshd_t *server;
static SemaphoreHandle_t server_lock;
static StaticSemaphore_t server_lock_storage;

uint32_t sshd_now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

/* One datagram to the worker's own socket ends its wait. */
void sshd_wake(sshd_t *sshd)
{
    if (sshd->wake_pending) return;
    sshd->wake_pending = true;
    const uint8_t token = 1;
    if (sshd->wake_fd < 0 || send(sshd->wake_fd, &token, sizeof(token), MSG_DONTWAIT) < 0) {
        /* The worker falls back to looking on its own. */
        sshd->wake_pending = false;
        sshd->wake_failed = true;
    }
}

/* ---- engine callbacks ---- */

/* The stack reports a full buffer or a moment without memory this way;
 * neither ends the connection. */
static bool would_block(int error)
{
    return error == EAGAIN || error == EWOULDBLOCK || error == EINTR || error == ENOMEM || error == ENOBUFS;
}

static int net_read(void *net, uint8_t *data, size_t capacity)
{
    const sshd_client_t *client = net;
    const ssize_t count = recv(client->fd, data, capacity, MSG_DONTWAIT);
    if (count > 0) return (int)count;
    if (count == 0) return -1;
    if (would_block(errno)) return 0;
    SOLAR_OS_LOGW(TAG, "%s: receive failed, errno %d", client->peer, errno);
    return -1;
}

static int net_write(void *net, const uint8_t *data, size_t size)
{
    const sshd_client_t *client = net;
    const ssize_t count = send(client->fd, data, size, MSG_DONTWAIT);
    if (count >= 0) return (int)count;
    if (would_block(errno)) return 0;
    SOLAR_OS_LOGW(TAG, "%s: send failed, errno %d", client->peer, errno);
    return -1;
}

static bool random_bytes(void *user, uint8_t *out, size_t size)
{
    (void)user;
    return sshc_random(out, size);
}

/* Any user name may log in with a key listed in authorized_keys: SolarOS is
 * a single-user system. The file is read on demand and never cached. */
static bool key_authorized(void *user, const char *username, ssh_view_t blob)
{
    const sshd_t *sshd = user;
    (void)username;
    char *text = solar_os_memory_alloc(SSHD_AUTHORIZED_KEYS_MAX, SOLAR_OS_MEMORY_EXTERNAL_PREFERRED, "sshd.keys");
    if (!text) return false;
    size_t size = 0;
    const bool found =
        solar_os_storage_read_file(sshd->authorized_keys, text, SSHD_AUTHORIZED_KEYS_MAX, &size) == ESP_OK &&
        ssh_authorized_keys_match(text, size, blob);
    solar_os_memory_free(text);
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
    solar_os_memory_free(sftp);
}

/* Every kind of session a client can ask for starts here. */
static bool stream_open(void *user, const ssh_stream_request_t *request,
                        const ssh_stream_ops_t **ops, void **stream)
{
    sshd_t *sshd = user;
    if (request->kind == SSH_STREAM_SHELL) return sshd_shell_open(sshd, request, ops, stream);
    if (request->kind != SSH_STREAM_SUBSYSTEM || !ssh_text_equal(request->command, "sftp")) return false;
    sftp_t *sftp = solar_os_memory_alloc(sizeof(*sftp), SOLAR_OS_MEMORY_EXTERNAL_PREFERRED, "sshd.sftp");
    if (!sftp) return false;
    sftp_init(sftp, &sshd->sftp);
    *ops = &sftp_stream_ops;
    *stream = sftp;
    return true;
}

static void event(void *user, ssh_conn_t *conn, ssh_event_t what, const char *detail)
{
    sshd_t *sshd = user;
    const sshd_client_t *client = conn->net;
    if (what == SSH_EVENT_CLOSED) {
        SOLAR_OS_LOGI(TAG, "%s: %s", client->peer, detail);
        return;
    }
    if (what == SSH_EVENT_AUTHENTICATED) {
        sshd->logins++;
        SOLAR_OS_LOGI(TAG, "%s: login as %s", client->peer, detail);
    } else {
        sshd->failures++;
        SOLAR_OS_LOGW(TAG, "%s: failed login as %s", client->peer, detail);
    }
    size_t size = strlen(detail);
    if (size > SSH_USER_MAX) size = SSH_USER_MAX;
    memcpy(sshd->last_user, detail, size);
    sshd->last_user[size] = '\0';
}

/* ---- connections ---- */

static unsigned client_count(const sshd_t *sshd)
{
    unsigned count = 0;
    for (unsigned i = 0; i < SSHD_CLIENT_MAX; i++) count += sshd->clients[i].fd >= 0;
    return count;
}

/* Wi-Fi power saving adds a visible delay to every keystroke; it is held
 * off while someone is connected. */
static void latency_update(sshd_t *sshd)
{
    const bool wanted = client_count(sshd) != 0U;
    if (wanted == sshd->latency_lease) return;
    if (wanted) {
        sshd->latency_lease = solar_os_wifi_latency_acquire(SSHD_LATENCY_OWNER) == ESP_OK;
    } else {
        (void)solar_os_wifi_latency_release(SSHD_LATENCY_OWNER);
        sshd->latency_lease = false;
    }
}

static void client_release(sshd_t *sshd, sshd_client_t *client)
{
    if (client->link) {
        ssh_conn_close(&client->link->conn);
        sshc_wipe(client->link, sizeof(*client->link));
        solar_os_memory_free(client->link);
        client->link = NULL;
    }
    if (client->fd >= 0) close(client->fd);
    client->fd = -1;
    latency_update(sshd);
}

/* Take one waiting connection. Returns true when there was one. */
static bool client_accept(sshd_t *sshd, uint32_t now_ms)
{
    struct sockaddr_in address;
    socklen_t address_size = sizeof(address);
    const int fd = accept(sshd->listen_fd, (struct sockaddr *)&address, &address_size);
    if (fd < 0) return false;
    sshd_client_t *client = NULL;
    for (unsigned i = 0; i < SSHD_CLIENT_MAX && !client; i++) {
        if (sshd->clients[i].fd < 0) client = &sshd->clients[i];
    }
    sshd_link_t *link = client ? solar_os_memory_calloc(1, sizeof(*link), SOLAR_OS_MEMORY_EXTERNAL_PREFERRED,
                                                        "sshd.client") : NULL;
    if (!link) {
        /* Every place is taken, or there is no memory for another. */
        sshd->refused++;
        close(fd);
        return true;
    }
    const int enable = 1;
    (void)fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enable, sizeof(enable));
    client->fd = fd;
    client->link = link;
    snprintf(client->peer, sizeof(client->peer), "%s:%u", inet_ntoa(address.sin_addr),
             (unsigned)ntohs(address.sin_port));
    ssh_conn_open(&link->conn, &sshd->server, client, link->rx, sizeof(link->rx), link->tx, sizeof(link->tx),
                  0, now_ms);
    latency_update(sshd);
    return true;
}

/* Sleep until a socket is ready, a shell has something to say, or a timer
 * of the engine is due. Returns true when something is ready. */
static bool worker_wait(sshd_t *sshd, bool poll)
{
    fd_set readable, writable;
    FD_ZERO(&readable);
    FD_ZERO(&writable);
    int top = sshd->listen_fd;
    FD_SET(sshd->listen_fd, &readable);
    if (sshd->wake_fd >= 0) {
        FD_SET(sshd->wake_fd, &readable);
        if (sshd->wake_fd > top) top = sshd->wake_fd;
    }
    /* Keepalive and rekey timers tick in seconds; the login delay and a
     * shell that is ending want a closer look. */
    uint32_t timeout_ms = 10000;
    for (unsigned i = 0; i < SSHD_CLIENT_MAX; i++) {
        const sshd_client_t *client = &sshd->clients[i];
        if (client->fd < 0) continue;
        FD_SET(client->fd, &readable);
        if (ssh_conn_output_pending(&client->link->conn)) FD_SET(client->fd, &writable);
        if (client->fd > top) top = client->fd;
        const uint32_t wanted = ssh_conn_authenticated(&client->link->conn) ? 1000U : 100U;
        if (wanted < timeout_ms) timeout_ms = wanted;
    }
    if (sshd_shell_closing_count(sshd) && timeout_ms > 50U) timeout_ms = 50U;
    /* Without the wake socket, shell output and a stop request are found
     * by looking. */
    if (sshd->wake_failed) {
        const uint32_t look_ms = sshd_shell_count(sshd) ? 20U : 250U;
        if (timeout_ms > look_ms) timeout_ms = look_ms;
    }
    if (poll) timeout_ms = 0;
    struct timeval timeout = {.tv_sec = (time_t)(timeout_ms / 1000U), .tv_usec = (suseconds_t)(timeout_ms % 1000U) * 1000};
    const int ready = select(top + 1, &readable, &writable, NULL, &timeout);
    if (ready <= 0) return false;
    if (sshd->wake_fd >= 0 && FD_ISSET(sshd->wake_fd, &readable)) {
        uint8_t tokens[8];
        /* Clear the flag first: a wake after this sends a new datagram. */
        sshd->wake_pending = false;
        while (recv(sshd->wake_fd, tokens, sizeof(tokens), MSG_DONTWAIT) > 0) {}
    }
    if (FD_ISSET(sshd->listen_fd, &readable)) {
        while (client_accept(sshd, sshd_now_ms())) {}
    }
    return true;
}

static void server_release(sshd_t *sshd);

static void worker_main(void *argument)
{
    sshd_t *sshd = argument;
    unsigned streak = 0, idle_wakes = 0;
    SOLAR_OS_LOGI(TAG, "listening on port %u", (unsigned)sshd->port);
    while (!sshd->stopping) {
        const uint32_t now_ms = sshd_now_ms();
        bool active = false;
        for (unsigned i = 0; i < SSHD_CLIENT_MAX; i++) {
            sshd_client_t *client = &sshd->clients[i];
            if (client->fd < 0) continue;
            const unsigned result = ssh_conn_step(&client->link->conn, now_ms);
            if (result & SSH_STEP_CLOSED) client_release(sshd, client);
            active = active || (result & (SSH_STEP_ACTIVE | SSH_STEP_CLOSED)) != 0U;
        }
        sshd_shells_service(sshd, now_ms);
        if (active) {
            idle_wakes = 0;
            /* Keep going while data flows, but look for new clients and let
             * other tasks in now and then. */
            if (++streak >= 16U) {
                streak = 0;
                (void)worker_wait(sshd, true);
                vTaskDelay(1);
            }
            continue;
        }
        streak = 0;
        /* A socket that stays ready while nothing can move must not turn
         * the wait into a spin. */
        if (worker_wait(sshd, false) && ++idle_wakes > 4U) vTaskDelay(pdMS_TO_TICKS(10));
    }
    server_release(sshd);
    solar_os_task_delete(NULL);
}

/* ---- host keys ---- */

static bool keys_derive(ssh_host_keys_t *keys)
{
    return sshc_key_public(SSHC_KEY_ED25519, keys->ed25519_seed, keys->ed25519_public, sizeof(keys->ed25519_public)) &&
           sshc_key_public(SSHC_KEY_P256, keys->p256_secret, keys->p256_public, sizeof(keys->p256_public));
}

/* The host keys live in one small file: a magic, the Ed25519 seed and the
 * P-256 secret. It is created on first start. */
static esp_err_t keys_load(sshd_t *sshd)
{
    char path[SFTP_PATH_MAX], directory[SFTP_PATH_MAX];
    uint8_t file[sizeof(HOST_KEY_MAGIC) + 64U];
    size_t size = 0;
    if (solar_os_storage_default_path(".ssh/sshd_host_key", path, sizeof(path)) != ESP_OK ||
        solar_os_storage_default_path(".ssh", directory, sizeof(directory)) != ESP_OK) {
        return ESP_ERR_NOT_FOUND;
    }
    esp_err_t result = ESP_OK;
    if (solar_os_storage_read_file(path, file, sizeof(file), &size) == ESP_OK && size == sizeof(file) &&
        memcmp(file, HOST_KEY_MAGIC, sizeof(HOST_KEY_MAGIC)) == 0) {
        memcpy(sshd->keys.ed25519_seed, file + 8, 32);
        memcpy(sshd->keys.p256_secret, file + 40, 32);
        if (!keys_derive(&sshd->keys)) result = ESP_FAIL;
    } else {
        do {
            if (!sshc_random(file + 8, 64)) {
                result = ESP_FAIL;
                break;
            }
            memcpy(sshd->keys.ed25519_seed, file + 8, 32);
            memcpy(sshd->keys.p256_secret, file + 40, 32);
        } while (!keys_derive(&sshd->keys));
        memcpy(file, HOST_KEY_MAGIC, sizeof(HOST_KEY_MAGIC));
        if (result == ESP_OK) {
            (void)solar_os_storage_makedirs(directory, true);
            result = solar_os_storage_write_file(path, file, sizeof(file), false);
        }
    }
    sshc_wipe(file, sizeof(file));
    return result;
}

/* ---- lifecycle ---- */

static esp_err_t listener_open(sshd_t *sshd)
{
    const int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (fd < 0) return ESP_FAIL;
    const int enable = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(enable));
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_ANY),
        .sin_port = htons(sshd->port),
    };
    if (bind(fd, (const struct sockaddr *)&address, sizeof(address)) != 0 || listen(fd, SSHD_CLIENT_MAX) != 0 ||
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK) != 0) {
        close(fd);
        return ESP_FAIL;
    }
    sshd->listen_fd = fd;
    return ESP_OK;
}

/* A datagram socket connected to itself on the loopback interface. */
static void wake_open(sshd_t *sshd)
{
    const int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    sshd->wake_failed = true;
    if (fd < 0) return;
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t address_size = sizeof(address);
    if (bind(fd, (const struct sockaddr *)&address, sizeof(address)) != 0 ||
        getsockname(fd, (struct sockaddr *)&address, &address_size) != 0 ||
        connect(fd, (const struct sockaddr *)&address, sizeof(address)) != 0) {
        close(fd);
        return;
    }
    sshd->wake_fd = fd;
    sshd->wake_failed = false;
}

/* Release everything a server holds. On the worker this waits for shells
 * that are still inside a command. */
static void server_release(sshd_t *sshd)
{
    if (sshd->listen_fd >= 0) close(sshd->listen_fd);
    sshd->listen_fd = -1;
    for (unsigned i = 0; i < SSHD_CLIENT_MAX; i++) client_release(sshd, &sshd->clients[i]);
    sshd_files_release(sshd);
    while (!sshd_shells_stop(sshd)) vTaskDelay(pdMS_TO_TICKS(50));
    if (sshd->wake_fd >= 0) close(sshd->wake_fd);
    sshd->wake_fd = -1;

    (void)xSemaphoreTake(server_lock, portMAX_DELAY);
    if (server == sshd) server = NULL;
    (void)xSemaphoreGive(server_lock);
    const sshd_stopped_fn stopped = sshd->stopped;
    void *user = sshd->stopped_user;
    const bool worker = sshd->worker != NULL;
    sshc_wipe(sshd, sizeof(*sshd));
    solar_os_memory_free(sshd);
    if (worker) {
        SOLAR_OS_LOGI(TAG, "stopped");
        if (stopped) stopped(user);
    }
}

esp_err_t sshd_start(solar_os_context_t *ctx, const sshd_options_t *options,
                     sshd_stopped_fn stopped, void *user)
{
    if (!ctx || !options) return ESP_ERR_INVALID_ARG;
    if (!server_lock) server_lock = xSemaphoreCreateMutexStatic(&server_lock_storage);
    if (server) return ESP_ERR_INVALID_STATE;
    sshd_t *sshd = solar_os_memory_calloc(1, sizeof(*sshd), SOLAR_OS_MEMORY_EXTERNAL_PREFERRED, "sshd.state");
    if (!sshd) return ESP_ERR_NO_MEM;
    sshd->port = options->port ? options->port : SSHD_DEFAULT_PORT;
    sshd->listen_fd = sshd->wake_fd = -1;
    for (unsigned i = 0; i < SSHD_CLIENT_MAX; i++) sshd->clients[i].fd = -1;
    sshd->stopped = stopped;
    sshd->stopped_user = user;
    if (options->password && options->password[0]) {
        sshc_sha256(options->password, strlen(options->password), sshd->password_hash);
        sshd->has_password = true;
    }
    solar_os_context_init(&sshd->shell_context, solar_os_context_terminal(ctx), solar_os_context_gfx(ctx));
    solar_os_context_copy_session_handlers(&sshd->shell_context, ctx);

    sshd->sftp = (sftp_config_t){
        .fs = &sshd_files,
        .fs_user = sshd,
        .home = "/",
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

    esp_err_t result = solar_os_storage_default_path(".ssh/authorized_keys", sshd->authorized_keys,
                                                     sizeof(sshd->authorized_keys));
    if (result == ESP_OK) result = keys_load(sshd);
    if (result == ESP_OK) result = sshd_shells_start(sshd);
    if (result == ESP_OK) result = listener_open(sshd);
    if (result == ESP_OK) {
        wake_open(sshd);
        server = sshd;
        /* The worker stores files, so its stack is internal memory. */
        if (solar_os_task_create_pinned(worker_main, "sshd", SSHD_WORKER_STACK, sshd, SSHD_WORKER_PRIORITY,
                                        &sshd->worker, tskNO_AFFINITY, SOLAR_OS_TASK_ROLE_BACKGROUND) != pdPASS) {
            sshd->worker = NULL;
            result = ESP_ERR_NO_MEM;
        }
    }
    if (result != ESP_OK) server_release(sshd);
    return result;
}

void sshd_request_stop(void)
{
    if (!server_lock) return;
    (void)xSemaphoreTake(server_lock, portMAX_DELAY);
    if (server) {
        server->stopping = true;
        server->wake_pending = false;
        sshd_wake(server);
    }
    (void)xSemaphoreGive(server_lock);
}

bool sshd_active(void)
{
    return server != NULL;
}

/* ---- status ---- */

static void print_fingerprint(solar_os_shell_io_t *io, const sshd_t *sshd, unsigned algorithm)
{
    uint8_t blob[128];
    char text[64];
    ssh_writer_t w = ssh_writer(blob, sizeof(blob));
    ssh_hostkey_put_blob(&sshd->keys, algorithm, &w);
    ssh_key_fingerprint(blob, ssh_writer_size(&w), text, sizeof(text));
    solar_os_shell_io_printf(io, "  host key %s %s\n", ssh_hostkey_names[algorithm], text);
}

void sshd_print_status(solar_os_shell_io_t *io)
{
    if (!io || !server_lock) return;
    (void)xSemaphoreTake(server_lock, portMAX_DELAY);
    const sshd_t *sshd = server;
    if (sshd) {
        solar_os_shell_io_printf(io, "  port %u, clients %u/%u, shells %u/%u%s\n", (unsigned)sshd->port,
                                 client_count(sshd), SSHD_CLIENT_MAX, sshd_shell_count(sshd), SSHD_SHELL_MAX,
                                 sshd->stopping ? ", stopping" : "");
        for (unsigned i = 0; i < SSHD_CLIENT_MAX; i++) {
            if (sshd->clients[i].fd >= 0) solar_os_shell_io_printf(io, "  client %s\n", sshd->clients[i].peer);
        }
        solar_os_shell_io_printf(io, "  login: public key (%s)%s\n", sshd->authorized_keys,
                                 sshd->has_password ? ", password" : "");
        solar_os_shell_io_printf(io, "  logins %u, failed attempts %u, refused connections %u%s%s\n",
                                 (unsigned)sshd->logins, (unsigned)sshd->failures, (unsigned)sshd->refused,
                                 sshd->last_user[0] ? ", last user " : "", sshd->last_user);
        for (unsigned algorithm = 0; algorithm < SSH_HOSTKEY_COUNT; algorithm++) {
            print_fingerprint(io, sshd, algorithm);
        }
    }
    (void)xSemaphoreGive(server_lock);
}
