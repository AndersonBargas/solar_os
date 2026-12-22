/* Host harness: the SSH engine as a POSIX TCP server, for interoperability
 * tests against real clients. Sessions run /bin/sh through pipes.
 *
 *   host_sshd PORT AUTHORIZED_KEYS [PASSWORD]
 *
 * Serves one connection at a time and exits after the first one closes when
 * HOST_SSHD_ONCE is set. Not a secure server; test use only. */
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "ssh.h"
#include "ssh_keys.h"
#include "sshc_25519.h"
#include "sshc_p256.h"

#define BUFFER_SIZE 8192U

/* Input waits here while the child's stdin pipe is full, so the stream can
 * always take what its window promised. */
#define PENDING_SIZE 16384U

typedef struct {
    int in, out;
    pid_t pid;
    bool eof;
    size_t pending_size;
    uint8_t pending[PENDING_SIZE];
} process_t;

static char authorized_keys[16384];
static size_t authorized_keys_size;
static const char *password;

static uint32_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)((uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U);
}

static int net_read(void *net, uint8_t *data, size_t capacity)
{
    const ssize_t n = read(*(int *)net, data, capacity);
    if (n > 0) return (int)n;
    return n < 0 && (errno == EAGAIN || errno == EINTR) ? 0 : -1;
}

static int net_write(void *net, const uint8_t *data, size_t size)
{
    const ssize_t n = write(*(int *)net, data, size);
    if (n >= 0) return (int)n;
    return errno == EAGAIN || errno == EINTR ? 0 : -1;
}

static bool random_bytes(void *user, uint8_t *out, size_t size)
{
    (void)user;
    arc4random_buf(out, size);
    return true;
}

static bool key_authorized(void *user, const char *username, ssh_view_t blob)
{
    (void)user;
    (void)username;
    return ssh_authorized_keys_match(authorized_keys, authorized_keys_size, blob);
}

static bool password_valid(void *user, const char *username, ssh_view_t given)
{
    (void)user;
    (void)username;
    return given.size == strlen(password) && memcmp(given.data, password, given.size) == 0;
}

static void process_close_input(process_t *process)
{
    if (process->in >= 0) close(process->in);
    process->in = -1;
    process->pending_size = 0;
}

static void process_flush(process_t *process)
{
    while (process->in >= 0 && process->pending_size) {
        const ssize_t n = write(process->in, process->pending, process->pending_size);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
        if (n < 0) {
            process_close_input(process);
            return;
        }
        process->pending_size -= (size_t)n;
        memmove(process->pending, process->pending + n, process->pending_size);
    }
    if (process->eof) process_close_input(process);
}

static size_t process_window(void *stream)
{
    const process_t *process = stream;
    return PENDING_SIZE - process->pending_size;
}

static void process_write(void *stream, const uint8_t *data, size_t size)
{
    process_t *process = stream;
    if (process->in < 0 || size > PENDING_SIZE - process->pending_size) return;
    memcpy(process->pending + process->pending_size, data, size);
    process->pending_size += size;
    process_flush(process);
}

static size_t process_read(void *stream, uint8_t *out, size_t capacity, bool *done, uint32_t *exit_status)
{
    process_t *process = stream;
    process_flush(process);
    const ssize_t n = read(process->out, out, capacity);
    if (n > 0) return (size_t)n;
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return 0;
    int status = 0;
    if (waitpid(process->pid, &status, WNOHANG) != process->pid) return 0;
    process->pid = -1;
    *exit_status = WIFEXITED(status) ? (uint32_t)WEXITSTATUS(status) : 255U;
    *done = true;
    return 0;
}

static void process_eof(void *stream)
{
    process_t *process = stream;
    process->eof = true;
    process_flush(process);
}

static void process_close(void *stream)
{
    process_t *process = stream;
    process_close_input(process);
    close(process->out);
    if (process->pid > 0) {
        kill(process->pid, SIGKILL);
        waitpid(process->pid, NULL, 0);
    }
    free(process);
}

static const ssh_stream_ops_t process_ops = {
    .window = process_window, .write = process_write, .read = process_read, .eof = process_eof, .close = process_close,
};

static bool stream_open(void *user, const ssh_stream_request_t *request, const ssh_stream_ops_t **ops, void **stream)
{
    (void)user;
    if (request->kind == SSH_STREAM_SUBSYSTEM) return false;
    int to_child[2], from_child[2];
    if (pipe(to_child) != 0 || pipe(from_child) != 0) return false;
    const pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        dup2(to_child[0], 0);
        dup2(from_child[1], 1);
        dup2(from_child[1], 2);
        close(to_child[1]);
        close(from_child[0]);
        if (request->kind == SSH_STREAM_EXEC) execl("/bin/sh", "sh", "-c", request->command, (char *)NULL);
        else execl("/bin/sh", "sh", (char *)NULL);
        _exit(127);
    }
    close(to_child[0]);
    close(from_child[1]);
    fcntl(to_child[1], F_SETFL, O_NONBLOCK);
    fcntl(from_child[0], F_SETFL, O_NONBLOCK);
    process_t *process = calloc(1, sizeof(*process));
    process->in = to_child[1];
    process->out = from_child[0];
    process->pid = pid;
    *ops = &process_ops;
    *stream = process;
    return true;
}

static void event(void *user, ssh_conn_t *conn, ssh_event_t what, const char *detail)
{
    static const char *const names[] = {"authenticated", "auth-failed", "closed"};
    (void)user;
    (void)conn;
    fprintf(stderr, "host_sshd: %s: %s\n", names[what], detail);
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: host_sshd PORT AUTHORIZED_KEYS [PASSWORD]\n");
        return 2;
    }
    FILE *file = fopen(argv[2], "rb");
    if (file) {
        authorized_keys_size = fread(authorized_keys, 1, sizeof(authorized_keys), file);
        fclose(file);
    }
    password = argc > 3 ? argv[3] : NULL;
    signal(SIGPIPE, SIG_IGN);

    static ssh_host_keys_t keys;
    arc4random_buf(keys.ed25519_seed, 32);
    sshc_ed25519_public(keys.ed25519_public, keys.ed25519_seed);
    do arc4random_buf(keys.p256_secret, 32);
    while (!sshc_p256_public(keys.p256_public, keys.p256_secret));

    const ssh_server_t server = {
        .version = "SSH-2.0-SolarOS_host",
        .keys = &keys,
        .login_grace_ms = 30000,
        .keepalive_ms = 0,
        .auth_tries = 6,
        .net_read = net_read,
        .net_write = net_write,
        .random = random_bytes,
        .key_authorized = key_authorized,
        .password_valid = password ? password_valid : NULL,
        .stream_open = stream_open,
        .event = event,
    };

    const int listener = socket(AF_INET, SOCK_STREAM, 0);
    const int one = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons((uint16_t)atoi(argv[1]))};
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 || listen(listener, 4) != 0) {
        perror("host_sshd: listen");
        return 1;
    }
    fprintf(stderr, "host_sshd: listening on %s, connection state %zu bytes\n", argv[1], sizeof(ssh_conn_t));

    static ssh_conn_t conn;
    static uint8_t rx[BUFFER_SIZE], tx[BUFFER_SIZE];
    do {
        int client = accept(listener, NULL, NULL);
        if (client < 0) continue;
        fcntl(client, F_SETFL, O_NONBLOCK);
        setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        ssh_conn_open(&conn, &server, &client, rx, sizeof(rx), tx, sizeof(tx), now_ms());
        unsigned long steps = 0, idle = 0;
        for (;;) {
            const unsigned result = ssh_conn_step(&conn, now_ms());
            steps++;
            if (result & SSH_STEP_CLOSED) break;
            if (!(result & SSH_STEP_ACTIVE)) {
                struct pollfd fd = {.fd = client, .events = POLLIN};
                poll(&fd, 1, 2);
                idle++;
            }
        }
        ssh_conn_close(&conn);
        close(client);
        fprintf(stderr, "host_sshd: %lu steps, %lu idle waits\n", steps, idle);
    } while (!getenv("HOST_SSHD_ONCE"));
    return 0;
}
