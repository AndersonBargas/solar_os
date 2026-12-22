/* Interactive shells: each is a SolarOS byte port served by a port shell.
 *
 * The shell runs on its own task and reads and writes the port; the SSH
 * worker moves the same bytes to and from a channel. The two meet in a pair
 * of small rings. A one-slot queue per direction lets either side sleep
 * until the other has made progress, so nothing polls while a shell idles. */
#include "sshd_internal.h"

static sshd_t *owner;

static size_t ring_put(sshd_ring_t *ring, const uint8_t *data, size_t size)
{
    const size_t space = ring->capacity - ring->size;
    if (size > space) size = space;
    const size_t tail = (ring->head + ring->size) % ring->capacity;
    const size_t first = size < ring->capacity - tail ? size : ring->capacity - tail;
    memcpy(ring->data + tail, data, first);
    memcpy(ring->data, data + first, size - first);
    ring->size += (uint32_t)size;
    return size;
}

static size_t ring_take(sshd_ring_t *ring, uint8_t *out, size_t capacity)
{
    const size_t size = capacity < ring->size ? capacity : ring->size;
    const size_t first = size < ring->capacity - ring->head ? size : ring->capacity - ring->head;
    memcpy(out, ring->data + ring->head, first);
    memcpy(out + first, ring->data, size - first);
    ring->head = (uint32_t)((ring->head + size) % ring->capacity);
    ring->size -= (uint32_t)size;
    return size;
}

static void lock(void)
{
    (void)owner->services.thread->mutex_lock(owner->shell_lock);
}

static void unlock(void)
{
    (void)owner->services.thread->mutex_unlock(owner->shell_lock);
}

static void signal(solar_os_native_handle_t queue)
{
    const uint8_t token = 1;
    (void)owner->services.queue->overwrite(queue, &token, sizeof(token));
}

static void ring_wait(solar_os_native_handle_t queue, uint32_t timeout_ms)
{
    uint8_t token;
    (void)owner->services.queue->receive(queue, &token, sizeof(token), timeout_ms);
}

/* ---- port side: runs on the shell's task ---- */

static int port_read(void *user, uint8_t *bytes, size_t capacity, uint32_t timeout_ms, size_t *count)
{
    sshd_shell_t *shell = user;
    *count = 0;
    for (unsigned pass = 0; pass < 2U; pass++) {
        lock();
        const bool attached = shell->attached;
        const size_t taken = attached ? ring_take(&shell->input, bytes, capacity) : 0;
        unlock();
        if (taken) {
            *count = taken;
            sshd_wake(owner); /* The channel's receive window has reopened. */
            return SOLAR_OS_NATIVE_OK;
        }
        if (pass || !timeout_ms) break;
        /* A detached shell is being stopped; just keep it from spinning. */
        ring_wait(shell->input_ready, attached ? timeout_ms : (timeout_ms < 50U ? timeout_ms : 50U));
    }
    return SOLAR_OS_NATIVE_ERROR_TIMEOUT;
}

/* The shell treats a short write as an error, so this waits for the client
 * to take the output, exactly as a terminal with flow control would. */
static int port_write(void *user, const uint8_t *bytes, size_t size, size_t *count)
{
    sshd_shell_t *shell = user;
    size_t done = 0;
    while (done < size) {
        lock();
        const bool attached = shell->attached;
        const bool was_empty = shell->output.size == 0U;
        const size_t put = attached ? ring_put(&shell->output, bytes + done, size - done) : size - done;
        unlock();
        done += put;
        if (attached && (was_empty || done < size)) sshd_wake(owner);
        if (done < size) ring_wait(shell->output_space, 200U);
    }
    *count = size;
    return SOLAR_OS_NATIVE_OK;
}

/* ---- channel side: runs on the SSH worker ---- */

static size_t stream_window(void *stream)
{
    sshd_shell_t *shell = stream;
    lock();
    const size_t space = shell->input.capacity - shell->input.size;
    unlock();
    return space;
}

static void stream_write(void *stream, const uint8_t *data, size_t size)
{
    sshd_shell_t *shell = stream;
    lock();
    (void)ring_put(&shell->input, data, size);
    unlock();
    signal(shell->input_ready);
}

static bool session_alive(const sshd_shell_t *shell)
{
    solar_os_native_session_info_v1_t info;
    return owner->services.sessions->find(shell->session, &info) == SOLAR_OS_NATIVE_OK &&
           info.kind == SOLAR_OS_NATIVE_SESSION_PORT_SHELL && ssh_text_equal(info.target, shell->name);
}

static size_t stream_read(void *stream, uint8_t *out, size_t capacity, bool *done, uint32_t *exit_status)
{
    sshd_shell_t *shell = stream;
    lock();
    const size_t taken = ring_take(&shell->output, out, capacity);
    unlock();
    if (taken) {
        signal(shell->output_space);
        return taken;
    }
    /* Idle: notice a shell that ended by itself ("exit"). */
    const uint32_t now_ms = sshd_now_ms(owner);
    if (!shell->ended && now_ms - shell->checked_ms >= 250U) {
        shell->checked_ms = now_ms;
        shell->ended = !session_alive(shell);
    }
    if (shell->ended) {
        *done = true;
        *exit_status = 0;
    }
    return 0;
}

static void stream_resize(void *stream, uint16_t columns, uint16_t rows)
{
    const sshd_shell_t *shell = stream;
    (void)owner->services.sessions->resize_port(shell->session, columns, rows);
}

static void stream_close(void *stream)
{
    sshd_shell_t *shell = stream;
    lock();
    shell->attached = false;
    unlock();
    signal(shell->input_ready);
    signal(shell->output_space);
    if (!shell->ended) (void)owner->services.sessions->stop_port_shell(shell->session);
    shell->state = SSHD_SHELL_CLOSING;
    shell->checked_ms = sshd_now_ms(owner);
}

static const ssh_stream_ops_t shell_ops = {
    .window = stream_window,
    .write = stream_write,
    .read = stream_read,
    .resize = stream_resize,
    .close = stream_close,
};

/* SolarOS terminal profile for a client's TERM. */
static const char *profile_for(const ssh_stream_request_t *request)
{
    static const char *const plain[] = {"dumb", "unknown", "network"};
    if (!request->has_pty || !request->term[0]) return "dumb";
    for (unsigned i = 0; i < sizeof(plain) / sizeof(plain[0]); i++) {
        if (ssh_text_equal(request->term, plain[i])) return "dumb";
    }
    return "vt100";
}

bool sshd_shell_open(sshd_t *sshd, const ssh_stream_request_t *request,
                     const ssh_stream_ops_t **ops, void **stream)
{
    for (unsigned i = 0; i < SSHD_SHELL_MAX; i++) {
        sshd_shell_t *shell = &sshd->shells[i];
        if (shell->state != SSHD_SHELL_FREE) continue;
        lock();
        shell->input.head = shell->input.size = 0;
        shell->output.head = shell->output.size = 0;
        shell->attached = true;
        unlock();
        const solar_os_native_shell_session_request_v1_t open = {
            .kind = SOLAR_OS_NATIVE_SESSION_PORT_SHELL,
            .target = shell->name,
            .terminal_profile = profile_for(request),
            .columns = request->has_pty && request->columns ? request->columns : 80,
            .rows = request->has_pty && request->rows ? request->rows : 24,
            .run_startup = false,
        };
        solar_os_native_shell_session_result_v1_t result;
        if (sshd->services.sessions->open_shell(&open, &result) != SOLAR_OS_NATIVE_OK) {
            lock();
            shell->attached = false;
            unlock();
            return false;
        }
        shell->session = result.id;
        shell->ended = false;
        shell->checked_ms = sshd_now_ms(sshd);
        shell->state = SSHD_SHELL_ACTIVE;
        *ops = &shell_ops;
        *stream = shell;
        return true;
    }
    return false;
}

void sshd_shells_service(sshd_t *sshd, uint32_t now_ms)
{
    for (unsigned i = 0; i < SSHD_SHELL_MAX; i++) {
        sshd_shell_t *shell = &sshd->shells[i];
        if (shell->state != SSHD_SHELL_CLOSING || now_ms - shell->checked_ms < 100U) continue;
        shell->checked_ms = now_ms;
        if (!session_alive(shell)) shell->state = SSHD_SHELL_FREE;
    }
}

unsigned sshd_shell_count(const sshd_t *sshd)
{
    unsigned count = 0;
    for (unsigned i = 0; i < SSHD_SHELL_MAX; i++) count += sshd->shells[i].state != SSHD_SHELL_FREE;
    return count;
}

int sshd_shells_start(sshd_t *sshd)
{
    const sshd_services_t *s = &sshd->services;
    solar_os_native_port_provider_endpoint_v1_t endpoints[SSHD_SHELL_MAX];
    owner = sshd;
    int result = s->thread->mutex_create(&sshd->shell_lock, 0) == 0 ? SOLAR_OS_NATIVE_OK
                                                                     : SOLAR_OS_NATIVE_ERROR_NO_MEMORY;
    for (unsigned i = 0; i < SSHD_SHELL_MAX && result == SOLAR_OS_NATIVE_OK; i++) {
        sshd_shell_t *shell = &sshd->shells[i];
        memcpy(shell->name, "ssh0", 5);
        shell->name[3] = (char)('0' + i);
        shell->input = (sshd_ring_t){.capacity = SSHD_SHELL_INPUT, .data = shell->input_bytes};
        shell->output = (sshd_ring_t){.capacity = SSHD_SHELL_OUTPUT, .data = shell->output_bytes};
        result = s->queue->open(1, 1, false, &shell->input_ready);
        if (result == SOLAR_OS_NATIVE_OK) result = s->queue->open(1, 1, false, &shell->output_space);
        endpoints[i] = (solar_os_native_port_provider_endpoint_v1_t){
            .name = shell->name,
            .label = "SSH shell session",
            .capabilities = SOLAR_OS_NATIVE_PORT_READ | SOLAR_OS_NATIVE_PORT_WRITE,
            .callbacks = {.user = shell, .read = port_read, .write = port_write},
        };
    }
    if (result == SOLAR_OS_NATIVE_OK) {
        result = s->provider->register_many(sshd->lease, endpoints, SSHD_SHELL_MAX, &sshd->ports_registration);
    }
    return result;
}

bool sshd_shells_stop(sshd_t *sshd)
{
    const sshd_services_t *s = &sshd->services;
    sshd_shells_service(sshd, sshd_now_ms(sshd) + 1000U);
    if (sshd_shell_count(sshd)) return false;
    if (sshd->ports_registration) {
        if (s->provider->close(sshd->ports_registration) != SOLAR_OS_NATIVE_OK) return false;
        sshd->ports_registration = 0;
    }
    for (unsigned i = 0; i < SSHD_SHELL_MAX; i++) {
        sshd_shell_t *shell = &sshd->shells[i];
        if (shell->input_ready && s->queue->close(shell->input_ready) == SOLAR_OS_NATIVE_OK) shell->input_ready = 0;
        if (shell->output_space && s->queue->close(shell->output_space) == SOLAR_OS_NATIVE_OK) shell->output_space = 0;
        if (shell->input_ready || shell->output_space) return false;
    }
    if (sshd->shell_lock) {
        (void)s->thread->mutex_destroy(sshd->shell_lock);
        sshd->shell_lock = NULL;
    }
    return true;
}
