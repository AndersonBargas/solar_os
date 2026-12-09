#include "solar_os_sshd_job.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <unistd.h>

#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"
#include "mbedtls/ecp.h"
#include "solar_os_crypto.h"
#include "solar_os_identity.h"
#include "solar_os_jobs.h"
#include "solar_os_log.h"
#include "solar_os_memory.h"
#include "solar_os_port.h"
#include "solar_os_port_shell.h"
#include "solar_os_shutdown.h"
#include "solar_os_sshd.h"
#include "solar_os_storage.h"
#include "solar_os_task.h"
#include "solar_os_wifi.h"

#ifndef SOLAR_OS_VERSION
#define SOLAR_OS_VERSION "dev"
#endif

#define SSHD_DEFAULT_PORT SOLAR_OS_SSHD_DEFAULT_PORT
#define SSHD_PORT_NAME "sshd0"
#define SSHD_LATENCY_OWNER "job:sshd"
#define SSHD_HOSTKEY_FILE "ssh_host_ecdsa_key"
#define SSHD_HOSTKEY_DIR ".ssh"
#define SSHD_HOSTKEY_MAGIC "SOSSHK01"
#define SSHD_HOSTKEY_MAGIC_LEN 8U
#define SSHD_HOSTKEY_SECRET_LEN 32U
#define SSHD_HOSTKEY_FILE_LEN (SSHD_HOSTKEY_MAGIC_LEN + SSHD_HOSTKEY_SECRET_LEN)
#define SSHD_HOSTKEY_PATH_MAX 192U
#define SSHD_PEER_MAX 40U
#define SSHD_TASK_STACK 16384U
#define SSHD_TASK_PRIORITY (tskIDLE_PRIORITY + 2)
#define SSHD_SELECT_TIMEOUT_MS 100U
#define SSHD_HANDSHAKE_TIMEOUT_MS 30000U
#define SSHD_SHELL_TIMEOUT_MS 30000U
#define SSHD_STOP_WAIT_MS 3000U
#define SSHD_CHANNEL_WRITE_TIMEOUT_MS 30000U

static const char *TAG = "solar_os_sshd";

typedef struct {
    solar_os_context_t shell_context;
    char password[SOLAR_OS_SSHD_PASSWORD_MAX + 1U];
    char peer[SSHD_PEER_MAX];
    char host_name[64];
    char software_version[48];
    uint8_t host_secret[SSHD_HOSTKEY_SECRET_LEN];
    bool host_key_persistent;
    solar_os_crypto_rng_t rng;
    void *engine_storage;
    size_t engine_storage_size;
    solar_os_sshd_t *server;
} sshd_payload_t;

typedef struct {
    bool running;
    bool stop_requested;
    bool port_registered;
    bool client_disconnected;
    bool latency_lease;
    TaskHandle_t task;
    int listen_fd;
    int client_fd;
    uint16_t port;
    uint8_t session_id;
    uint32_t job_generation;
    uint16_t cols;
    uint16_t rows;
    uint32_t connection_count;
    uint32_t rejected_count;
    esp_err_t last_error;
    sshd_payload_t *payload;
} sshd_job_state_t;

static sshd_job_state_t sshd_job = {
    .listen_fd = -1,
    .client_fd = -1,
    .last_error = ESP_OK,
};
static portMUX_TYPE sshd_lock = portMUX_INITIALIZER_UNLOCKED;

static void sshd_mark_disconnected(int fd)
{
    portENTER_CRITICAL(&sshd_lock);
    if (sshd_job.client_fd == fd) {
        sshd_job.client_disconnected = true;
    }
    portEXIT_CRITICAL(&sshd_lock);
}

static int sshd_client_fd(void)
{
    portENTER_CRITICAL(&sshd_lock);
    const int fd = sshd_job.client_fd;
    portEXIT_CRITICAL(&sshd_lock);
    return fd;
}

static bool sshd_should_stop(void)
{
    portENTER_CRITICAL(&sshd_lock);
    const bool stop = sshd_job.stop_requested;
    portEXIT_CRITICAL(&sshd_lock);
    return stop;
}

static uint32_t sshd_now_ms(void *user)
{
    (void)user;
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static esp_err_t sshd_transport_read(void *user,
                                     uint8_t *data,
                                     size_t len,
                                     uint32_t timeout_ms,
                                     size_t *read_len)
{
    (void)user;
    if (read_len != NULL) {
        *read_len = 0;
    }
    if (data == NULL || len == 0 || read_len == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    const int fd = sshd_client_fd();
    if (fd < 0) {
        return ESP_ERR_INVALID_STATE;
    }

    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(fd, &readfds);
    struct timeval timeout = {
        .tv_sec = (time_t)(timeout_ms / 1000U),
        .tv_usec = (suseconds_t)((timeout_ms % 1000U) * 1000U),
    };
    const int ready = select(fd + 1, &readfds, NULL, NULL, &timeout);
    if (ready == 0) {
        return ESP_ERR_TIMEOUT;
    }
    if (ready < 0) {
        if (errno == EINTR) {
            return ESP_ERR_TIMEOUT;
        }
        sshd_mark_disconnected(fd);
        return ESP_FAIL;
    }

    const ssize_t got = recv(fd, data, len, 0);
    if (got == 0) {
        sshd_mark_disconnected(fd);
        return ESP_FAIL;
    }
    if (got < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            return ESP_ERR_TIMEOUT;
        }
        sshd_mark_disconnected(fd);
        return ESP_FAIL;
    }
    *read_len = (size_t)got;
    return ESP_OK;
}

static esp_err_t sshd_transport_write(void *user,
                                      const uint8_t *data,
                                      size_t len,
                                      size_t *written)
{
    (void)user;
    if (written != NULL) {
        *written = 0;
    }
    if ((data == NULL && len > 0) || written == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    const int fd = sshd_client_fd();
    if (fd < 0) {
        return ESP_ERR_INVALID_STATE;
    }
    const ssize_t sent = send(fd, data, len, 0);
    if (sent > 0) {
        *written = (size_t)sent;
        return ESP_OK;
    }
    if (sent < 0 &&
        (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        return ESP_ERR_TIMEOUT;
    }
    sshd_mark_disconnected(fd);
    return ESP_FAIL;
}

static solar_os_sshd_t *sshd_engine(void)
{
    return sshd_job.payload != NULL ? sshd_job.payload->server : NULL;
}

static esp_err_t sshd_port_read(void *user,
                                uint8_t *data,
                                size_t len,
                                uint32_t timeout_ms,
                                size_t *read_len)
{
    (void)user;
    solar_os_sshd_t *server = sshd_engine();
    if (server == NULL) {
        return ESP_ERR_INVALID_STATE;
    }
    return solar_os_sshd_read_channel(server, data, len, timeout_ms, read_len);
}

static esp_err_t sshd_port_write(void *user,
                                 const uint8_t *data,
                                 size_t len,
                                 size_t *written)
{
    (void)user;
    if (written != NULL) {
        *written = 0;
    }
    solar_os_sshd_t *server = sshd_engine();
    if (server == NULL) {
        return ESP_ERR_INVALID_STATE;
    }
    const esp_err_t err =
        solar_os_sshd_write_channel(server,
                                    data,
                                    len,
                                    SSHD_CHANNEL_WRITE_TIMEOUT_MS);
    if (err != ESP_OK) {
        return err;
    }
    if (written != NULL) {
        *written = len;
    }
    return ESP_OK;
}

static esp_err_t sshd_port_flush(void *user, uint32_t timeout_ms)
{
    (void)user;
    solar_os_sshd_t *server = sshd_engine();
    if (server == NULL) {
        return ESP_ERR_INVALID_STATE;
    }
    return solar_os_sshd_flush(server, timeout_ms);
}

static esp_err_t sshd_port_open(void *user)
{
    (void)user;
    return sshd_engine() != NULL ? ESP_OK : ESP_ERR_INVALID_STATE;
}

static esp_err_t sshd_port_close(void *user)
{
    (void)user;
    solar_os_sshd_t *server = sshd_engine();
    if (server != NULL) {
        solar_os_sshd_shutdown(server);
    }
    return ESP_OK;
}

static bool sshd_register_port(void)
{
    const solar_os_port_driver_t driver = {
        .name = SSHD_PORT_NAME,
        .label = "SSH client connection",
        .capabilities = SOLAR_OS_PORT_CAP_READ | SOLAR_OS_PORT_CAP_WRITE,
        .read = sshd_port_read,
        .write = sshd_port_write,
        .flush = sshd_port_flush,
        .open = sshd_port_open,
        .close = sshd_port_close,
        .user = &sshd_job,
    };
    const esp_err_t err = solar_os_port_register(&driver);
    if (err != ESP_OK) {
        sshd_job.last_error = err;
        SOLAR_OS_LOGW(TAG, "register %s failed: %s", SSHD_PORT_NAME,
                      esp_err_to_name(err));
        return false;
    }
    portENTER_CRITICAL(&sshd_lock);
    sshd_job.port_registered = true;
    portEXIT_CRITICAL(&sshd_lock);
    return true;
}

static void sshd_window_changed(void *user, uint16_t cols, uint16_t rows)
{
    (void)user;
    uint8_t session_id = 0;
    portENTER_CRITICAL(&sshd_lock);
    sshd_job.cols = cols;
    sshd_job.rows = rows;
    session_id = sshd_job.session_id;
    portEXIT_CRITICAL(&sshd_lock);
    if (session_id != 0 && solar_os_port_shell_is_session_id(session_id)) {
        (void)solar_os_port_shell_set_dimensions(session_id, cols, rows);
    }
}

static solar_os_shell_terminal_profile_t sshd_terminal_profile(const char *term,
                                                              bool has_pty)
{
    if (!has_pty || strcmp(term, "dumb") == 0) {
        return SOLAR_OS_SHELL_TERMINAL_PROFILE_DUMB;
    }
    if (strcmp(term, "ansi") == 0) {
        return SOLAR_OS_SHELL_TERMINAL_PROFILE_ANSI;
    }
    return SOLAR_OS_SHELL_TERMINAL_PROFILE_VT100;
}

static bool sshd_host_key_valid(const uint8_t secret[SSHD_HOSTKEY_SECRET_LEN])
{
    mbedtls_ecp_group group;
    mbedtls_mpi d;
    mbedtls_ecp_group_init(&group);
    mbedtls_mpi_init(&d);
    bool valid = false;
    if (mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
        mbedtls_mpi_read_binary(&d, secret, SSHD_HOSTKEY_SECRET_LEN) == 0 &&
        mbedtls_ecp_check_privkey(&group, &d) == 0) {
        valid = true;
    }
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&group);
    return valid;
}

static esp_err_t sshd_host_key_generate(sshd_payload_t *payload)
{
    if (payload == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    mbedtls_ecp_group group;
    mbedtls_mpi d;
    mbedtls_mpi_init(&d);
    mbedtls_ecp_group_init(&group);
    int ret = mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1);
    if (ret == 0) {
        ret = mbedtls_ecp_gen_privkey(&group,
                                      &d,
                                      solar_os_crypto_rng_mbedtls,
                                      &payload->rng);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_write_binary(&d,
                                       payload->host_secret,
                                       SSHD_HOSTKEY_SECRET_LEN);
    }
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&group);
    return ret == 0 ? ESP_OK : ESP_FAIL;
}

static esp_err_t sshd_host_key_path(char *path, size_t path_len)
{
    if (path == NULL || path_len == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!solar_os_storage_is_mounted()) {
        return ESP_ERR_INVALID_STATE;
    }

    char dir[SSHD_HOSTKEY_PATH_MAX];
    esp_err_t err = solar_os_storage_default_path(SSHD_HOSTKEY_DIR,
                                                  dir,
                                                  sizeof(dir));
    if (err != ESP_OK) {
        return err;
    }
    struct stat st;
    if (stat(dir, &st) != 0) {
        if (mkdir(dir, 0777) != 0 && errno != EEXIST) {
            return ESP_FAIL;
        }
    } else if (!S_ISDIR(st.st_mode)) {
        return ESP_ERR_INVALID_STATE;
    }
    return solar_os_storage_default_path(SSHD_HOSTKEY_DIR "/" SSHD_HOSTKEY_FILE,
                                        path,
                                        path_len);
}

static esp_err_t sshd_host_key_prepare(sshd_payload_t *payload)
{
    payload->host_key_persistent = false;

    char path[SSHD_HOSTKEY_PATH_MAX];
    if (solar_os_storage_is_mounted() &&
        sshd_host_key_path(path, sizeof(path)) == ESP_OK) {
        uint8_t file[SSHD_HOSTKEY_FILE_LEN];
        size_t read_len = 0;
        const esp_err_t err = solar_os_storage_read_file(path,
                                                         file,
                                                         sizeof(file),
                                                         &read_len);
        if (err == ESP_OK && read_len == sizeof(file) &&
            memcmp(file, SSHD_HOSTKEY_MAGIC, SSHD_HOSTKEY_MAGIC_LEN) == 0 &&
            sshd_host_key_valid(file + SSHD_HOSTKEY_MAGIC_LEN)) {
            memcpy(payload->host_secret,
                   file + SSHD_HOSTKEY_MAGIC_LEN,
                   SSHD_HOSTKEY_SECRET_LEN);
            payload->host_key_persistent = true;
            memset(file, 0, sizeof(file));
            return ESP_OK;
        }
        memset(file, 0, sizeof(file));
    }

    const esp_err_t gen_err = sshd_host_key_generate(payload);
    if (gen_err != ESP_OK) {
        return gen_err;
    }
    if (solar_os_storage_is_mounted() &&
        sshd_host_key_path(path, sizeof(path)) == ESP_OK) {
        uint8_t file[SSHD_HOSTKEY_FILE_LEN];
        memcpy(file, SSHD_HOSTKEY_MAGIC, SSHD_HOSTKEY_MAGIC_LEN);
        memcpy(file + SSHD_HOSTKEY_MAGIC_LEN,
               payload->host_secret,
               SSHD_HOSTKEY_SECRET_LEN);
        if (solar_os_storage_write_file(path, file, sizeof(file), false) == ESP_OK) {
            payload->host_key_persistent = true;
        }
        memset(file, 0, sizeof(file));
    }
    return ESP_OK;
}

static esp_err_t sshd_engine_start(sshd_payload_t *payload)
{
    if (payload == NULL || payload->engine_storage == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    memset(payload->engine_storage, 0, payload->engine_storage_size);

    solar_os_sshd_config_t config;
    memset(&config, 0, sizeof(config));
    config.read = sshd_transport_read;
    config.write = sshd_transport_write;
    config.io_user = &sshd_job;
    config.rng = solar_os_crypto_rng_mbedtls;
    config.rng_user = &payload->rng;
    config.now_ms = sshd_now_ms;
    config.time_user = NULL;
    config.window_change = sshd_window_changed;
    config.window_user = &sshd_job;
    config.host_key_secret = payload->host_secret;
    config.host_key_secret_len = SSHD_HOSTKEY_SECRET_LEN;
    config.host_name = payload->host_name;
    config.password = payload->password;
    config.software_version = payload->software_version;
    config.handshake_timeout_ms = SSHD_HANDSHAKE_TIMEOUT_MS;
    config.auth_timeout_ms = SSHD_SHELL_TIMEOUT_MS;
    config.max_packet = SOLAR_OS_SSHD_MAX_PACKET_LIMIT;

    return solar_os_sshd_create(payload->engine_storage,
                                payload->engine_storage_size,
                                &config,
                                &payload->server);
}

static bool sshd_start_shell(void)
{
    sshd_payload_t *payload = sshd_job.payload;
    if (payload == NULL || payload->server == NULL) {
        return false;
    }
    if (!sshd_register_port()) {
        return false;
    }

    char terminal[SOLAR_OS_SSHD_TERMINAL_MAX];
    solar_os_sshd_terminal_type(payload->server, terminal, sizeof(terminal));
    const bool has_pty = solar_os_sshd_has_pty(payload->server);
    const uint16_t cols = solar_os_sshd_cols(payload->server);
    const uint16_t rows = solar_os_sshd_rows(payload->server);

    portENTER_CRITICAL(&sshd_lock);
    sshd_job.cols = cols;
    sshd_job.rows = rows;
    portEXIT_CRITICAL(&sshd_lock);

    const solar_os_port_shell_options_t options = {
        .terminal_profile = sshd_terminal_profile(terminal, has_pty),
        .cols = cols,
        .rows = rows,
    };
    uint8_t session_id = 0;
    const esp_err_t err =
        solar_os_port_shell_start_with_options(&payload->shell_context,
                                               SSHD_PORT_NAME,
                                               &options,
                                               false,
                                               &session_id);
    if (err != ESP_OK) {
        sshd_job.last_error = err;
        SOLAR_OS_LOGW(TAG, "shell start failed: %s", esp_err_to_name(err));
        (void)solar_os_port_unregister(SSHD_PORT_NAME);
        portENTER_CRITICAL(&sshd_lock);
        sshd_job.port_registered = false;
        portEXIT_CRITICAL(&sshd_lock);
        return false;
    }

    portENTER_CRITICAL(&sshd_lock);
    sshd_job.session_id = session_id;
    portEXIT_CRITICAL(&sshd_lock);
    SOLAR_OS_LOGI(TAG,
                  "client %s attached as session %u (%s %ux%u%s)",
                  payload->peer,
                  (unsigned)session_id,
                  terminal[0] != '\0' ? terminal : "vt100",
                  (unsigned)cols,
                  (unsigned)rows,
                  has_pty ? "" : ", no pty");
    return true;
}

static bool sshd_cleanup_client(void)
{
    uint8_t session_id = 0;
    int fd = -1;
    bool port_registered = false;
    bool latency_lease = false;
    bool session_active = false;

    portENTER_CRITICAL(&sshd_lock);
    session_id = sshd_job.session_id;
    fd = sshd_job.client_fd;
    port_registered = sshd_job.port_registered;
    latency_lease = sshd_job.latency_lease;
    portEXIT_CRITICAL(&sshd_lock);

    session_active =
        session_id != 0 && solar_os_port_shell_is_session_id(session_id);
    if (fd >= 0 && session_active) {
        (void)shutdown(fd, SHUT_RDWR);
    }
    if (session_active) {
        (void)solar_os_port_shell_stop(session_id);
        for (uint32_t i = 0;
             i < SSHD_STOP_WAIT_MS / 25U &&
             solar_os_port_shell_is_session_id(session_id);
             i++) {
            vTaskDelay(pdMS_TO_TICKS(25));
        }
        if (solar_os_port_shell_is_session_id(session_id)) {
            return false;
        }
    }

    sshd_payload_t *payload = sshd_job.payload;
    if (!session_active && fd >= 0 && payload != NULL &&
        payload->server != NULL) {
        /* The shell worker is gone, so the engine is no longer in use.
         * Tell the client the session finished before closing the socket. */
        solar_os_sshd_shutdown(payload->server);
    }
    if (port_registered) {
        const esp_err_t err = solar_os_port_unregister(SSHD_PORT_NAME);
        if (err != ESP_OK && err != ESP_ERR_NOT_FOUND) {
            sshd_job.last_error = err;
            SOLAR_OS_LOGW(TAG, "unregister %s failed: %s", SSHD_PORT_NAME,
                          esp_err_to_name(err));
            return false;
        }
    }
    if (fd >= 0) {
        close(fd);
    }

    portENTER_CRITICAL(&sshd_lock);
    sshd_job.client_fd = -1;
    sshd_job.client_disconnected = false;
    sshd_job.port_registered = false;
    sshd_job.latency_lease = false;
    sshd_job.session_id = 0;
    if (payload != NULL) {
        payload->peer[0] = '\0';
    }
    portEXIT_CRITICAL(&sshd_lock);

    if (payload != NULL && payload->server != NULL) {
        solar_os_sshd_destroy(payload->server);
        payload->server = NULL;
    }
    if (latency_lease) {
        const esp_err_t err = solar_os_wifi_latency_release(SSHD_LATENCY_OWNER);
        if (err != ESP_OK) {
            sshd_job.last_error = err;
            SOLAR_OS_LOGW(TAG, "Wi-Fi latency release failed: %s",
                          esp_err_to_name(err));
        }
    }
    return true;
}

static void sshd_reject_busy(int fd)
{
    (void)shutdown(fd, SHUT_RDWR);
    close(fd);
    sshd_job.rejected_count++;
}

static bool sshd_accept_one(bool busy)
{
    int listen_fd = -1;
    portENTER_CRITICAL(&sshd_lock);
    listen_fd = sshd_job.listen_fd;
    portEXIT_CRITICAL(&sshd_lock);
    if (listen_fd < 0) {
        return false;
    }

    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(listen_fd, &readfds);
    struct timeval timeout = {
        .tv_sec = 0,
        .tv_usec = SSHD_SELECT_TIMEOUT_MS * 1000U,
    };
    const int ready = select(listen_fd + 1, &readfds, NULL, NULL, &timeout);
    if (ready == 0) {
        return false;
    }
    if (ready < 0) {
        if (errno != EINTR && !sshd_should_stop()) {
            sshd_job.last_error = ESP_FAIL;
            SOLAR_OS_LOGW(TAG, "listener select failed errno=%d", errno);
            vTaskDelay(pdMS_TO_TICKS(25));
        }
        return false;
    }

    struct sockaddr_in addr;
    socklen_t addr_len = sizeof(addr);
    const int fd = accept(listen_fd, (struct sockaddr *)&addr, &addr_len);
    if (fd < 0) {
        return false;
    }
    if (busy) {
        sshd_reject_busy(fd);
        return true;
    }
    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    const int no_delay = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY,
                     &no_delay, sizeof(no_delay));

    portENTER_CRITICAL(&sshd_lock);
    sshd_job.client_fd = fd;
    sshd_job.client_disconnected = false;
    sshd_job.session_id = 0;
    if (sshd_job.payload != NULL) {
        snprintf(sshd_job.payload->peer,
                 sizeof(sshd_job.payload->peer),
                 "%s:%u",
                 inet_ntoa(addr.sin_addr),
                 (unsigned)ntohs(addr.sin_port));
    }
    portEXIT_CRITICAL(&sshd_lock);

    const esp_err_t latency_err =
        solar_os_wifi_latency_acquire(SSHD_LATENCY_OWNER);
    if (latency_err == ESP_OK) {
        portENTER_CRITICAL(&sshd_lock);
        sshd_job.latency_lease = true;
        portEXIT_CRITICAL(&sshd_lock);
    } else {
        SOLAR_OS_LOGW(TAG, "Wi-Fi latency acquire failed: %s",
                      esp_err_to_name(latency_err));
    }
    sshd_job.connection_count++;

    sshd_payload_t *payload = sshd_job.payload;
    bool session_ready = payload != NULL;
    if (session_ready) {
        const esp_err_t err = sshd_engine_start(payload);
        if (err != ESP_OK) {
            sshd_job.last_error = err;
            SOLAR_OS_LOGW(TAG, "engine start failed: %s", esp_err_to_name(err));
            session_ready = false;
        }
    }
    if (session_ready) {
        char fingerprint[128];
        if (solar_os_sshd_fingerprint(payload->server,
                                      fingerprint,
                                      sizeof(fingerprint)) == ESP_OK) {
            SOLAR_OS_LOGI(TAG, "host key %s", fingerprint);
        }
        const esp_err_t err =
            solar_os_sshd_handshake(payload->server, SSHD_HANDSHAKE_TIMEOUT_MS);
        if (err != ESP_OK) {
            SOLAR_OS_LOGW(TAG, "handshake from %s failed: %s",
                          payload->peer, esp_err_to_name(err));
            session_ready = false;
        }
    }
    if (session_ready) {
        const esp_err_t err =
            solar_os_sshd_wait_shell(payload->server, SSHD_SHELL_TIMEOUT_MS);
        if (err != ESP_OK) {
            SOLAR_OS_LOGW(TAG, "session setup for %s failed: %s",
                          payload->peer, esp_err_to_name(err));
            session_ready = false;
        }
    }
    if (session_ready && !sshd_start_shell()) {
        session_ready = false;
    }
    if (!session_ready) {
        while (!sshd_cleanup_client() && !sshd_should_stop()) {
            vTaskDelay(pdMS_TO_TICKS(25));
        }
    }
    return true;
}

static void sshd_job_task(void *arg)
{
    sshd_job_state_t *state = (sshd_job_state_t *)arg;

    SOLAR_OS_LOGI(TAG, "started on port %u password=%s host-key=%s",
                  (unsigned)state->port,
                  state->payload->password[0] != '\0' ? "yes" : "no",
                  state->payload->host_key_persistent ? "persistent" : "ephemeral");
    if (state->payload->password[0] == '\0') {
        SOLAR_OS_LOGW(TAG, "no password configured; SSH accepts any login");
    }

    while (!sshd_should_stop()) {
        uint8_t session_id = 0;
        bool disconnected = false;
        int client_fd = -1;
        portENTER_CRITICAL(&sshd_lock);
        session_id = state->session_id;
        disconnected = state->client_disconnected;
        client_fd = state->client_fd;
        portEXIT_CRITICAL(&sshd_lock);

        if (client_fd < 0) {
            (void)sshd_accept_one(false);
            continue;
        }
        if (disconnected ||
            (session_id != 0 && !solar_os_port_shell_is_session_id(session_id))) {
            if (!sshd_cleanup_client()) {
                vTaskDelay(pdMS_TO_TICKS(25));
            }
            continue;
        }
        (void)sshd_accept_one(true);
    }

    while (!sshd_cleanup_client()) {
        vTaskDelay(pdMS_TO_TICKS(25));
    }

    int listen_fd = -1;
    portENTER_CRITICAL(&sshd_lock);
    listen_fd = state->listen_fd;
    state->listen_fd = -1;
    portEXIT_CRITICAL(&sshd_lock);
    if (listen_fd >= 0) {
        (void)shutdown(listen_fd, SHUT_RDWR);
        close(listen_fd);
    }

    SOLAR_OS_LOGI(TAG, "stopped: connections=%" PRIu32 " rejected=%" PRIu32,
                  state->connection_count, state->rejected_count);

    const uint32_t generation = state->job_generation;
    const esp_err_t last_error = state->last_error;
    sshd_payload_t *payload = state->payload;
    if (payload != NULL) {
        if (payload->server != NULL) {
            solar_os_sshd_destroy(payload->server);
            payload->server = NULL;
        }
        solar_os_crypto_rng_free(&payload->rng);
        memset(payload->host_secret, 0, sizeof(payload->host_secret));
        memset(payload->password, 0, sizeof(payload->password));
        if (payload->engine_storage != NULL) {
            solar_os_memory_free(payload->engine_storage);
            payload->engine_storage = NULL;
        }
        solar_os_memory_free(payload);
        state->payload = NULL;
    }
    portENTER_CRITICAL(&sshd_lock);
    state->running = false;
    state->stop_requested = false;
    state->task = NULL;
    portEXIT_CRITICAL(&sshd_lock);
    (void)solar_os_jobs_mark_stopped(solar_os_sshd_job.name,
                                     generation,
                                     last_error);
    solar_os_task_delete_external(NULL);
}

static bool sshd_parse_port(const char *text, uint16_t *port)
{
    if (text == NULL || text[0] == '\0' || port == NULL) {
        return false;
    }
    uint32_t value = 0;
    for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; p++) {
        if (!isdigit(*p)) {
            return false;
        }
        value = (value * 10U) + (uint32_t)(*p - '0');
        if (value > UINT16_MAX) {
            return false;
        }
    }
    if (value == 0) {
        return false;
    }
    *port = (uint16_t)value;
    return true;
}

static bool sshd_password_valid(const char *password)
{
    if (password == NULL || password[0] == '\0' ||
        strlen(password) >= sizeof(((sshd_payload_t *)0)->password)) {
        return false;
    }
    for (const unsigned char *p = (const unsigned char *)password; *p != '\0'; p++) {
        if (!isprint(*p)) {
            return false;
        }
    }
    return true;
}

static esp_err_t sshd_parse_args(int argc,
                                 char **argv,
                                 uint16_t *port,
                                 const char **password)
{
    if (argc < 0 || argc > 4 || port == NULL || password == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    *port = SSHD_DEFAULT_PORT;
    *password = NULL;
    bool port_set = false;
    int first_arg = 0;
    if (argc > 0 && argv != NULL && argv[0] != NULL &&
        strcmp(argv[0], solar_os_sshd_job.name) == 0) {
        first_arg = 1;
    }

    for (int i = first_arg; i < argc; i++) {
        if (argv == NULL || argv[i] == NULL) {
            return ESP_ERR_INVALID_ARG;
        }
        if (strcmp(argv[i], "--password") == 0) {
            if (++i >= argc || *password != NULL ||
                !sshd_password_valid(argv[i])) {
                return ESP_ERR_INVALID_ARG;
            }
            *password = argv[i];
            continue;
        }
        uint16_t parsed_port = 0;
        if (!port_set && sshd_parse_port(argv[i], &parsed_port)) {
            *port = parsed_port;
            port_set = true;
            continue;
        }
        return ESP_ERR_INVALID_ARG;
    }
    return ESP_OK;
}

static esp_err_t sshd_open_listener(uint16_t port, int *listen_fd)
{
    if (listen_fd == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    *listen_fd = -1;

    const int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (fd < 0) {
        return ESP_FAIL;
    }
    const int reuse = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);
    if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 1) != 0) {
        close(fd);
        return ESP_FAIL;
    }
    *listen_fd = fd;
    return ESP_OK;
}

static esp_err_t sshd_job_start(solar_os_context_t *ctx, int argc, char **argv)
{
    uint16_t port = SSHD_DEFAULT_PORT;
    const char *password = NULL;
    esp_err_t err = sshd_parse_args(argc, argv, &port, &password);
    if (err != ESP_OK || ctx == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    portENTER_CRITICAL(&sshd_lock);
    const bool busy = sshd_job.running || sshd_job.task != NULL;
    portEXIT_CRITICAL(&sshd_lock);
    if (busy) {
        return ESP_ERR_INVALID_STATE;
    }

    int listen_fd = -1;
    err = sshd_open_listener(port, &listen_fd);
    if (err != ESP_OK) {
        return err;
    }

    uint32_t generation = 0;
    err = solar_os_jobs_get_generation(solar_os_sshd_job.name, &generation);
    if (err != ESP_OK) {
        close(listen_fd);
        return err;
    }

    sshd_payload_t *payload = solar_os_memory_calloc(
        1U, sizeof(*payload), SOLAR_OS_MEMORY_EXTERNAL_PREFERRED,
        "sshd.payload");
    if (payload == NULL) {
        close(listen_fd);
        return ESP_ERR_NO_MEM;
    }
    payload->engine_storage_size = solar_os_sshd_size();
    payload->engine_storage =
        solar_os_memory_calloc(1U,
                               payload->engine_storage_size,
                               SOLAR_OS_MEMORY_EXTERNAL_PREFERRED,
                               "sshd.engine");
    if (payload->engine_storage == NULL) {
        solar_os_memory_free(payload);
        close(listen_fd);
        return ESP_ERR_NO_MEM;
    }

    solar_os_context_init(&payload->shell_context,
                          solar_os_context_terminal(ctx),
                          solar_os_context_gfx(ctx));
    solar_os_context_copy_session_handlers(&payload->shell_context, ctx);
    solar_os_identity_get_hostname(payload->host_name, sizeof(payload->host_name));
    if (password != NULL) {
        strlcpy(payload->password, password, sizeof(payload->password));
    }
    snprintf(payload->software_version,
             sizeof(payload->software_version),
             "SolarOS_%s",
             SOLAR_OS_VERSION);

    err = solar_os_crypto_rng_init(&payload->rng, "sshd");
    if (err != ESP_OK) {
        SOLAR_OS_LOGW(TAG, "random source init failed: %s", esp_err_to_name(err));
        solar_os_memory_free(payload->engine_storage);
        solar_os_memory_free(payload);
        close(listen_fd);
        return err;
    }
    err = sshd_host_key_prepare(payload);
    if (err != ESP_OK) {
        SOLAR_OS_LOGW(TAG, "host key preparation failed: %s", esp_err_to_name(err));
        solar_os_crypto_rng_free(&payload->rng);
        solar_os_memory_free(payload->engine_storage);
        solar_os_memory_free(payload);
        close(listen_fd);
        return err;
    }

    portENTER_CRITICAL(&sshd_lock);
    sshd_job.running = true;
    sshd_job.stop_requested = false;
    sshd_job.port_registered = false;
    sshd_job.client_disconnected = false;
    sshd_job.latency_lease = false;
    sshd_job.listen_fd = listen_fd;
    sshd_job.client_fd = -1;
    sshd_job.port = port;
    sshd_job.session_id = 0;
    sshd_job.job_generation = generation;
    sshd_job.cols = SOLAR_OS_SSHD_DEFAULT_COLS;
    sshd_job.rows = SOLAR_OS_SSHD_DEFAULT_ROWS;
    sshd_job.connection_count = 0;
    sshd_job.rejected_count = 0;
    sshd_job.last_error = ESP_OK;
    sshd_job.payload = payload;
    portEXIT_CRITICAL(&sshd_lock);

    TaskHandle_t task = NULL;
    /* Key exchange and ECDSA signing only touch RAM and the mbedTLS AES
     * interrupt; no flash programming, NVS, DMA or cache-disabled work, so a
     * PSRAM worker stack is safe. The shell itself runs in the internal
     * port-shell worker. */
    if (solar_os_task_create_pinned_external(sshd_job_task,
                                             "sshd_job",
                                             SSHD_TASK_STACK,
                                             &sshd_job,
                                             SSHD_TASK_PRIORITY,
                                             &task,
                                             tskNO_AFFINITY,
                                             SOLAR_OS_TASK_ROLE_BACKGROUND) != pdPASS) {
        close(listen_fd);
        portENTER_CRITICAL(&sshd_lock);
        sshd_job.running = false;
        sshd_job.listen_fd = -1;
        sshd_job.payload = NULL;
        portEXIT_CRITICAL(&sshd_lock);
        solar_os_crypto_rng_free(&payload->rng);
        memset(payload->host_secret, 0, sizeof(payload->host_secret));
        solar_os_memory_free(payload->engine_storage);
        solar_os_memory_free(payload);
        return ESP_ERR_NO_MEM;
    }
    portENTER_CRITICAL(&sshd_lock);
    sshd_job.task = task;
    portEXIT_CRITICAL(&sshd_lock);

    char resource[16];
    snprintf(resource, sizeof(resource), "tcp:%u", (unsigned)port);
    (void)solar_os_jobs_note_resource(solar_os_sshd_job.name,
                                      SOLAR_OS_JOB_RESOURCE_NET,
                                      resource,
                                      "listen");
    return ESP_OK;
}

static void sshd_job_stop(solar_os_context_t *ctx)
{
    (void)ctx;

    int listen_fd = -1;
    int client_fd = -1;
    TaskHandle_t task = NULL;
    portENTER_CRITICAL(&sshd_lock);
    if (!sshd_job.running && sshd_job.task == NULL) {
        portEXIT_CRITICAL(&sshd_lock);
        return;
    }
    sshd_job.stop_requested = true;
    listen_fd = sshd_job.listen_fd;
    client_fd = sshd_job.client_fd;
    task = sshd_job.task;
    portEXIT_CRITICAL(&sshd_lock);

    if (listen_fd >= 0) {
        (void)shutdown(listen_fd, SHUT_RDWR);
    }
    if (client_fd >= 0) {
        (void)shutdown(client_fd, SHUT_RDWR);
    }

    for (uint32_t i = 0; i < SSHD_STOP_WAIT_MS / 25U; i++) {
        portENTER_CRITICAL(&sshd_lock);
        task = sshd_job.task;
        portEXIT_CRITICAL(&sshd_lock);
        if (task == NULL) {
            break;
        }
        vTaskDelay(pdMS_TO_TICKS(25));
    }
    portENTER_CRITICAL(&sshd_lock);
    const bool stopped = sshd_job.task == NULL;
    portEXIT_CRITICAL(&sshd_lock);
    if (!stopped) {
        solar_os_shutdown_note_failure(ESP_ERR_TIMEOUT);
    }
}

const solar_os_job_t solar_os_sshd_job = {
    .name = "sshd",
    .summary = "remote SSH shell server",
    .start = sshd_job_start,
    .stop = sshd_job_stop,
    .event = NULL,
    .worker_stack_bytes = SSHD_TASK_STACK,
    .worker_stack_external = true,
};
