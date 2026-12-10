/*
 * Host-side SSH server harness for tests/test_sshd_e2e.py.
 *
 * Runs the portable SolarOS sshd transport over a loopback TCP socket and
 * attaches a tiny line-oriented shell.  A real OpenSSH client drives the
 * session, so key exchange, authentication, channel windows, rekeying and
 * interactive I/O are exercised together.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "mbedtls/ecp.h"
#include "solar_os_sshd.h"

/* macOS provides the BSD helpers directly (and fortifies them through
 * macros, so a local definition conflicts).  Provide them elsewhere. */
#if !defined(__APPLE__)
size_t strlcpy(char *destination, const char *source, size_t size)
{
    const size_t source_len = strlen(source);
    if (size > 0) {
        const size_t copy = source_len < size - 1U ? source_len : size - 1U;
        memcpy(destination, source, copy);
        destination[copy] = '\0';
    }
    return source_len;
}

size_t strlcat(char *destination, const char *source, size_t size)
{
    const size_t destination_len = strlen(destination);
    if (destination_len >= size) {
        return destination_len + strlen(source);
    }
    return destination_len + strlcpy(destination + destination_len,
                                     source,
                                     size - destination_len);
}
#endif

typedef struct {
    int fd;
} sshd_test_io_t;

static uint8_t test_rng_state = 0x5a;
static int test_rng(void *user, unsigned char *out, size_t len)
{
    (void)user;
    for (size_t i = 0; i < len; i++) {
        test_rng_state = (uint8_t)(test_rng_state * 37U + 11U);
        out[i] = test_rng_state;
    }
    return 0;
}

static uint32_t test_now_ms(void *user)
{
    (void)user;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)((uint64_t)ts.tv_sec * 1000U +
                      (uint64_t)ts.tv_nsec / 1000000U);
}

static bool block_writes;
static bool slow_reads;

static esp_err_t test_read(void *user,
                           uint8_t *data,
                           size_t len,
                           uint32_t timeout_ms,
                           size_t *read_len)
{
    sshd_test_io_t *io = (sshd_test_io_t *)user;
    *read_len = 0;
    if (slow_reads) {
        usleep((useconds_t)timeout_ms * 1000U);
        return ESP_ERR_TIMEOUT;
    }
    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(io->fd, &readfds);
    struct timeval timeout = {
        .tv_sec = (time_t)(timeout_ms / 1000U),
        .tv_usec = (suseconds_t)((timeout_ms % 1000U) * 1000U),
    };
    const int ready = select(io->fd + 1, &readfds, NULL, NULL, &timeout);
    if (ready == 0) {
        return ESP_ERR_TIMEOUT;
    }
    if (ready < 0) {
        return errno == EINTR ? ESP_ERR_TIMEOUT : ESP_FAIL;
    }
    const ssize_t got = recv(io->fd, data, len, 0);
    if (got == 0) {
        return ESP_FAIL;
    }
    if (got < 0) {
        return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ?
            ESP_ERR_TIMEOUT : ESP_FAIL;
    }
    *read_len = (size_t)got;
    return ESP_OK;
}

static esp_err_t test_write(void *user,
                            const uint8_t *data,
                            size_t len,
                            size_t *written)
{
    const sshd_test_io_t *io = (const sshd_test_io_t *)user;
    *written = 0;
    if (block_writes) {
        return ESP_ERR_TIMEOUT;
    }
    const ssize_t sent = send(io->fd, data, len, 0);
    if (sent > 0) {
        *written = (size_t)sent;
        return ESP_OK;
    }
    if (sent < 0 &&
        (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        return ESP_ERR_TIMEOUT;
    }
    return ESP_FAIL;
}

static bool test_make_host_key(uint8_t secret[32])
{
    mbedtls_ecp_group group;
    mbedtls_mpi d;
    mbedtls_ecp_group_init(&group);
    mbedtls_mpi_init(&d);
    bool ok = false;
    if (mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
        mbedtls_ecp_gen_privkey(&group, &d, test_rng, NULL) == 0 &&
        mbedtls_mpi_write_binary(&d, secret, 32) == 0) {
        ok = true;
    }
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&group);
    return ok;
}

static void shell_prompt(solar_os_sshd_t *server)
{
    static const char prompt[] = "sol> ";
    (void)solar_os_sshd_write_channel(server,
                                      (const uint8_t *)prompt,
                                      sizeof(prompt) - 1U,
                                      10000);
}

static void shell_write(solar_os_sshd_t *server, const char *text, int len)
{
    if (len > 0) {
        (void)solar_os_sshd_write_channel(server,
                                          (const uint8_t *)text,
                                          (size_t)len,
                                          30000);
    }
}

static void shell_sink(solar_os_sshd_t *server)
{
    long counted = 0;
    char line[16];
    size_t line_len = 0;
    for (;;) {
        uint8_t ch = 0;
        size_t got = 0;
        const esp_err_t err =
            solar_os_sshd_read_channel(server, &ch, 1, 100, &got);
        if (err == ESP_ERR_TIMEOUT) {
            continue;
        }
        if (err != ESP_OK || got == 0) {
            break;
        }
        counted++;
        if (ch == '\r' || ch == '\n') {
            line[line_len] = '\0';
            line_len = 0;
            if (strcmp(line, "end") == 0) {
                break;
            }
        } else if (ch >= 0x20U && ch < 0x7fU &&
                   line_len + 1U < sizeof(line)) {
            line[line_len++] = (char)ch;
        }
    }
    char out[64];
    const int written = snprintf(out, sizeof(out), "\r\nsink:%ld\r\n", counted);
    shell_write(server, out, written);
}

static void shell_loop(solar_os_sshd_t *server)
{
    static const char banner[] = "SolarOS SSH test shell\r\n";
    shell_write(server, banner, (int)(sizeof(banner) - 1U));
    shell_prompt(server);

    char line[256];
    size_t line_len = 0;
    for (;;) {
        uint8_t ch = 0;
        size_t got = 0;
        const esp_err_t err =
            solar_os_sshd_read_channel(server, &ch, 1, 100, &got);
        if (err == ESP_ERR_TIMEOUT) {
            continue;
        }
        if (err != ESP_OK || got == 0) {
            break;
        }
        if (ch == '\r' || ch == '\n') {
            shell_write(server, "\r\n", 2);
            line[line_len] = '\0';
            if (strcmp(line, "exit") == 0 || strcmp(line, "quit") == 0) {
                break;
            }
            if (line_len == 0) {
                shell_prompt(server);
                continue;
            }
            char out[512];
            int written = 0;
            if (strcmp(line, "whoami") == 0) {
                written = snprintf(out, sizeof(out), "solaros-test\r\n");
            } else if (strcmp(line, "cols") == 0) {
                written = snprintf(out,
                                   sizeof(out),
                                   "%ux%u %s\r\n",
                                   solar_os_sshd_cols(server),
                                   solar_os_sshd_rows(server),
                                   solar_os_sshd_has_pty(server) ?
                                       "pty" : "nopty");
            } else if (strncmp(line, "lots ", 5) == 0) {
                const long total = atol(line + 5);
                char block[512];
                memset(block, 'x', sizeof(block));
                long sent = 0;
                while (sent < total) {
                    size_t chunk = (size_t)(total - sent);
                    if (chunk > sizeof(block)) {
                        chunk = sizeof(block);
                    }
                    if (solar_os_sshd_write_channel(server,
                                                    (const uint8_t *)block,
                                                    chunk,
                                                    30000) != ESP_OK) {
                        break;
                    }
                    sent += (long)chunk;
                }
                written = snprintf(out,
                                   sizeof(out),
                                   "\r\nlots-done:%ld\r\n",
                                   sent);
            } else if (strcmp(line, "window-test") == 0) {
                const uint8_t one = 'A';
                const uint8_t two[2] = {'B', 'C'};
                solar_os_sshd_test_set_local_window(server, 2);
                const esp_err_t ok_err =
                    solar_os_sshd_test_inject_channel_data(server, &one, 1);
                const uint32_t remaining_after_ok =
                    solar_os_sshd_test_local_window(server);
                solar_os_sshd_test_set_local_window(server, 1);
                const esp_err_t overrun_err =
                    solar_os_sshd_test_inject_channel_data(server, two, 2);
                const uint32_t remaining_after_overrun =
                    solar_os_sshd_test_local_window(server);
                printf("WINDOW ok_err=%d remaining_after_ok=%u "
                       "overrun_err=%d remaining_after_overrun=%u\n",
                       (int)ok_err,
                       remaining_after_ok,
                       (int)overrun_err,
                       remaining_after_overrun);
                fflush(stdout);
                return;
            } else if (strcmp(line, "timeout-test") == 0) {
                block_writes = true;
                slow_reads = true;
                solar_os_sshd_test_saturate_tx(server);
                solar_os_sshd_test_clear_rx(server);
                const uint32_t started = test_now_ms(NULL);
                const esp_err_t err = solar_os_sshd_flush(server, 30);
                const uint32_t elapsed = test_now_ms(NULL) - started;
                printf("TIMEOUT err=%d elapsed=%u\n", (int)err, elapsed);
                fflush(stdout);
                return;
            } else if (strcmp(line, "saturate") == 0) {
                block_writes = true;
                solar_os_sshd_test_saturate_tx(server);
                solar_os_sshd_test_tx_state_t before;
                solar_os_sshd_test_tx_state_t after;
                solar_os_sshd_test_tx_state(server, &before);
                solar_os_sshd_shutdown(server);
                solar_os_sshd_test_tx_state(server, &after);
                printf("SATURATE seq_before=%u seq_after=%u nonce_changed=%d "
                       "tx_before=%zu tx_after=%zu\n",
                       before.tx_seq,
                       after.tx_seq,
                       memcmp(before.tx_nonce, after.tx_nonce, 16) != 0,
                       before.tx_len,
                       after.tx_len);
                fflush(stdout);
                return;
            } else if (strcmp(line, "sink") == 0) {
                shell_sink(server);
                line_len = 0;
                shell_prompt(server);
                continue;
            } else if (strncmp(line, "burst ", 6) == 0) {
                const long total = atol(line + 6);
                long sent = 0;
                while (sent < total) {
                    if (solar_os_sshd_write_channel(server,
                                                    (const uint8_t *)"z",
                                                    1,
                                                    30000) != ESP_OK) {
                        break;
                    }
                    sent++;
                }
                written = snprintf(out,
                                   sizeof(out),
                                   "\r\nburst-done:%ld\r\n",
                                   sent);
            } else {
                written = snprintf(out, sizeof(out), "echo:%s\r\n", line);
            }
            shell_write(server, out, written);
            line_len = 0;
            shell_prompt(server);
        } else if (ch == 0x7fU || ch == '\b') {
            if (line_len > 0) {
                line_len--;
                shell_write(server, "\b \b", 3);
            }
        } else if (ch >= 0x20U && ch < 0x7fU &&
                   line_len + 1U < sizeof(line)) {
            line[line_len++] = (char)ch;
            (void)solar_os_sshd_write_channel(server, &ch, 1, 10000);
        }
    }
}

#ifdef SSHD_TEST
static int packet_limit_self_test(void)
{
    uint32_t limit = 0;
    if (!solar_os_sshd_test_channel_packet_limit(1, &limit) || limit != 1) {
        return 1;
    }
    if (!solar_os_sshd_test_channel_packet_limit(1023, &limit) ||
        limit != 1023) {
        return 2;
    }
    if (!solar_os_sshd_test_channel_packet_limit(1024, &limit) ||
        limit != 1024) {
        return 3;
    }
    if (!solar_os_sshd_test_channel_packet_limit(
            SOLAR_OS_SSHD_MAX_PACKET_LIMIT + 1U, &limit) ||
        limit != SOLAR_OS_SSHD_MAX_PACKET_LIMIT) {
        return 4;
    }
    if (solar_os_sshd_test_channel_packet_limit(0, &limit)) {
        return 5;
    }
    return 0;
}
#endif

int main(int argc, char **argv)
{
#if defined(SSHD_TEST)
    if (argc > 1 && strcmp(argv[1], "--packet-limit-test") == 0) {
        return packet_limit_self_test();
    }
#endif
    const char *password = "";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--password") == 0 && i + 1 < argc) {
            password = argv[++i];
        }
    }

    uint8_t host_secret[32];
    if (!test_make_host_key(host_secret)) {
        fprintf(stderr, "host key generation failed\n");
        return 1;
    }

    const int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("socket");
        return 1;
    }
    const int reuse = 1;
    (void)setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = 0,
    };
    if (bind(listen_fd,
             (const struct sockaddr *)&address,
             sizeof(address)) != 0 ||
        listen(listen_fd, 4) != 0) {
        perror("bind/listen");
        close(listen_fd);
        return 1;
    }
    socklen_t address_len = sizeof(address);
    if (getsockname(listen_fd,
                    (struct sockaddr *)&address,
                    &address_len) != 0) {
        perror("getsockname");
        close(listen_fd);
        return 1;
    }
    sshd_test_io_t io = {.fd = -1};
    void *storage = calloc(1, solar_os_sshd_size());
    if (storage == NULL) {
        close(listen_fd);
        return 1;
    }

    solar_os_sshd_config_t config;
    memset(&config, 0, sizeof(config));
    config.read = test_read;
    config.write = test_write;
    config.io_user = &io;
    config.rng = test_rng;
    config.now_ms = test_now_ms;
    config.host_key_secret = host_secret;
    config.host_key_secret_len = sizeof(host_secret);
    config.host_name = "sol";
    config.password = password;
    config.software_version = "SolarOS_test";
    config.max_packet = SOLAR_OS_SSHD_MAX_PACKET_LIMIT;

    solar_os_sshd_t *server = NULL;
    esp_err_t err = solar_os_sshd_create(storage,
                                         solar_os_sshd_size(),
                                         &config,
                                         &server);
    if (err == ESP_OK) {
        char fingerprint[128];
        if (solar_os_sshd_fingerprint(server,
                                      fingerprint,
                                      sizeof(fingerprint)) == ESP_OK) {
            printf("FINGERPRINT %s\n", fingerprint);
            fflush(stdout);
        }
    }
    printf("PORT %u\n", (unsigned)ntohs(address.sin_port));
    fflush(stdout);

    const int client_fd = accept(listen_fd, NULL, NULL);
    close(listen_fd);
    if (client_fd < 0) {
        perror("accept");
        free(storage);
        return 1;
    }
    const int flags = fcntl(client_fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(client_fd, F_SETFL, flags | O_NONBLOCK);
    }
    const int no_delay = 1;
    (void)setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY,
                     &no_delay, sizeof(no_delay));
    io.fd = client_fd;
    if (err == ESP_OK) {
        err = solar_os_sshd_handshake(server, 15000);
    }
    if (err == ESP_OK) {
        err = solar_os_sshd_wait_shell(server, 15000);
    }
    if (err == ESP_OK) {
        printf("SHELL %ux%u %s\n",
               solar_os_sshd_cols(server),
               solar_os_sshd_rows(server),
               solar_os_sshd_has_pty(server) ? "pty" : "nopty");
        fflush(stdout);
        shell_loop(server);
    } else {
        fprintf(stderr, "session setup failed: %d\n", (int)err);
    }

    solar_os_sshd_shutdown(server);
    solar_os_sshd_destroy(server);
    free(storage);
    memset(host_secret, 0, sizeof(host_secret));
    close(client_fd);
    printf("DONE\n");
    fflush(stdout);
    return err == ESP_OK ? 0 : 1;
}
