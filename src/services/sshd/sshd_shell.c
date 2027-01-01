/* Interactive shells: each is a SolarOS byte port served by a port shell.
 *
 * The shell runs on its own task and reads and writes the port; the SSH
 * worker moves the same bytes to and from a channel. The two meet in a pair
 * of small rings. A semaphore per direction lets either side sleep until
 * the other has made progress, so nothing polls while a shell idles. */
#include "sshd_internal.h"

#include "solar_os_port.h"
#include "solar_os_port_shell.h"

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

static void lock(const sshd_shell_t *shell)
{
    (void)xSemaphoreTake(shell->sshd->shell_lock, portMAX_DELAY);
}

static void unlock(const sshd_shell_t *shell)
{
    (void)xSemaphoreGive(shell->sshd->shell_lock);
}

/* ---- port side: runs on the shell's task ---- */

static esp_err_t port_read(void *user, uint8_t *bytes, size_t capacity, uint32_t timeout_ms, size_t *count)
{
    sshd_shell_t *shell = user;
    if (!bytes || !count) return ESP_ERR_INVALID_ARG;
    *count = 0;
    for (unsigned pass = 0; pass < 2U; pass++) {
        lock(shell);
        const bool attached = shell->attached;
        const size_t taken = attached ? ring_take(&shell->input, bytes, capacity) : 0;
        unlock(shell);
        if (taken) {
            *count = taken;
            sshd_wake(shell->sshd); /* The channel's receive window has reopened. */
            return ESP_OK;
        }
        if (pass || !timeout_ms) break;
        /* A detached shell is being stopped; just keep it from spinning. */
        if (!attached && timeout_ms > 50U) timeout_ms = 50U;
        shell->reading = true;
        (void)xSemaphoreTake(shell->input_ready, pdMS_TO_TICKS(timeout_ms));
        shell->reading = false;
    }
    return ESP_ERR_TIMEOUT;
}

/* The shell treats a short write as an error, so this waits for the client
 * to take the output, exactly as a terminal with flow control would. */
static esp_err_t port_write(void *user, const uint8_t *bytes, size_t size, size_t *count)
{
    sshd_shell_t *shell = user;
    size_t done = 0;
    if (count) *count = 0;
    if (!bytes && size) return ESP_ERR_INVALID_ARG;
    while (done < size) {
        lock(shell);
        const bool attached = shell->attached;
        const bool was_empty = shell->output.size == 0U;
        const size_t put = attached ? ring_put(&shell->output, bytes + done, size - done) : size - done;
        unlock(shell);
        done += put;
        if (attached && (was_empty || done < size)) sshd_wake(shell->sshd);
        if (done < size) (void)xSemaphoreTake(shell->output_space, pdMS_TO_TICKS(200));
    }
    if (count) *count = size;
    return ESP_OK;
}

static esp_err_t port_open(void *user)
{
    sshd_shell_t *shell = user;
    shell->released = false;
    return ESP_OK;
}

/* The shell session let go of the port: it ended or was stopped. */
static esp_err_t port_close(void *user)
{
    sshd_shell_t *shell = user;
    shell->released = true;
    sshd_wake(shell->sshd);
    return ESP_OK;
}

/* ---- channel side: runs on the SSH worker ---- */

static size_t stream_window(void *stream)
{
    sshd_shell_t *shell = stream;
    lock(shell);
    const size_t space = shell->input.capacity - shell->input.size;
    unlock(shell);
    return space;
}

static void stream_write(void *stream, const uint8_t *data, size_t size)
{
    sshd_shell_t *shell = stream;
    lock(shell);
    (void)ring_put(&shell->input, data, size);
    unlock(shell);
    (void)xSemaphoreGive(shell->input_ready);
}

static size_t stream_read(void *stream, uint8_t *out, size_t capacity, bool *done, uint32_t *exit_status)
{
    sshd_shell_t *shell = stream;
    lock(shell);
    const size_t taken = ring_take(&shell->output, out, capacity);
    const bool input_waiting = shell->input.size != 0U;
    unlock(shell);
    if (taken) {
        (void)xSemaphoreGive(shell->output_space);
        shell->checked_ms = sshd_now_ms();
        return taken;
    }
    /* Idle: notice a shell that ended by itself ("exit"). */
    if (shell->released) shell->ended = true;
    /* The client closed its input (a pipe into ssh, or no terminal at all):
     * once the shell took what was sent, is waiting for more and has gone
     * quiet, nothing more can happen in it. A command that is still
     * running does not wait for input, so it is left to finish. */
    if (shell->input_eof && !shell->ended) {
        if (input_waiting || !shell->reading) {
            shell->checked_ms = sshd_now_ms();
        } else if (sshd_now_ms() - shell->checked_ms >= SSHD_SHELL_EOF_QUIET_MS) {
            (void)solar_os_port_shell_stop(shell->session, true);
            shell->ended = true;
        }
    }
    if (shell->ended) {
        *done = true;
        *exit_status = 0;
    }
    return 0;
}

static void stream_eof(void *stream)
{
    sshd_shell_t *shell = stream;
    shell->input_eof = true;
    shell->checked_ms = sshd_now_ms();
}

static void stream_resize(void *stream, uint16_t columns, uint16_t rows)
{
    const sshd_shell_t *shell = stream;
    if (!shell->released) (void)solar_os_port_shell_set_dimensions(shell->session, columns, rows);
}

static void stream_close(void *stream)
{
    sshd_shell_t *shell = stream;
    lock(shell);
    shell->attached = false;
    unlock(shell);
    (void)xSemaphoreGive(shell->input_ready);
    (void)xSemaphoreGive(shell->output_space);
    if (!shell->released) (void)solar_os_port_shell_stop(shell->session, true);
    shell->state = SSHD_SHELL_CLOSING;
    shell->checked_ms = sshd_now_ms();
}

static const ssh_stream_ops_t shell_ops = {
    .window = stream_window,
    .write = stream_write,
    .read = stream_read,
    .eof = stream_eof,
    .resize = stream_resize,
    .close = stream_close,
};

/* SolarOS terminal profile for a client's TERM. */
static solar_os_shell_terminal_profile_t profile_for(const ssh_stream_request_t *request)
{
    static const char *const plain[] = {"dumb", "unknown", "network"};
    if (!request->has_pty || !request->term[0]) return SOLAR_OS_SHELL_TERMINAL_PROFILE_DUMB;
    for (unsigned i = 0; i < sizeof(plain) / sizeof(plain[0]); i++) {
        if (ssh_text_equal(request->term, plain[i])) return SOLAR_OS_SHELL_TERMINAL_PROFILE_DUMB;
    }
    return SOLAR_OS_SHELL_TERMINAL_PROFILE_VT100;
}

bool sshd_shell_open(sshd_t *sshd, const ssh_stream_request_t *request,
                     const ssh_stream_ops_t **ops, void **stream)
{
    for (unsigned i = 0; i < SSHD_SHELL_MAX; i++) {
        sshd_shell_t *shell = &sshd->shells[i];
        if (shell->state != SSHD_SHELL_FREE) continue;
        lock(shell);
        shell->input.head = shell->input.size = 0;
        shell->output.head = shell->output.size = 0;
        shell->attached = true;
        unlock(shell);
        const solar_os_port_shell_options_t options = {
            .terminal_profile = profile_for(request),
            .charset = SOLAR_OS_SHELL_CHARSET_UTF8,
            .cols = request->has_pty && request->columns ? request->columns : 80,
            .rows = request->has_pty && request->rows ? request->rows : 24,
        };
        shell->released = false;
        shell->input_eof = false;
        shell->reading = false;
        if (solar_os_port_shell_start_with_options(&sshd->shell_context, shell->name, &options, false,
                                                   &shell->session) != ESP_OK) {
            lock(shell);
            shell->attached = false;
            unlock(shell);
            return false;
        }
        shell->ended = false;
        shell->state = SSHD_SHELL_ACTIVE;
        *ops = &shell_ops;
        *stream = shell;
        return true;
    }
    return false;
}

/* A shell's place is free again once its session has released the port. */
void sshd_shells_service(sshd_t *sshd, uint32_t now_ms)
{
    for (unsigned i = 0; i < SSHD_SHELL_MAX; i++) {
        sshd_shell_t *shell = &sshd->shells[i];
        if (shell->state != SSHD_SHELL_CLOSING || now_ms - shell->checked_ms < 50U) continue;
        shell->checked_ms = now_ms;
        solar_os_port_info_t info;
        if (solar_os_port_get_info(shell->name, &info) != ESP_OK || !info.claimed) shell->state = SSHD_SHELL_FREE;
    }
}

unsigned sshd_shell_count(const sshd_t *sshd)
{
    unsigned count = 0;
    for (unsigned i = 0; i < SSHD_SHELL_MAX; i++) count += sshd->shells[i].state != SSHD_SHELL_FREE;
    return count;
}

unsigned sshd_shell_closing_count(const sshd_t *sshd)
{
    unsigned count = 0;
    for (unsigned i = 0; i < SSHD_SHELL_MAX; i++) count += sshd->shells[i].state == SSHD_SHELL_CLOSING;
    return count;
}

esp_err_t sshd_shells_start(sshd_t *sshd)
{
    solar_os_port_driver_t drivers[SSHD_SHELL_MAX];
    sshd->shell_lock = xSemaphoreCreateMutex();
    if (!sshd->shell_lock) return ESP_ERR_NO_MEM;
    for (unsigned i = 0; i < SSHD_SHELL_MAX; i++) {
        sshd_shell_t *shell = &sshd->shells[i];
        shell->sshd = sshd;
        memcpy(shell->name, "ssh0", 5);
        shell->name[3] = (char)('0' + i);
        shell->input = (sshd_ring_t){.capacity = SSHD_SHELL_INPUT, .data = shell->input_bytes};
        shell->output = (sshd_ring_t){.capacity = SSHD_SHELL_OUTPUT, .data = shell->output_bytes};
        shell->input_ready = xSemaphoreCreateBinary();
        shell->output_space = xSemaphoreCreateBinary();
        if (!shell->input_ready || !shell->output_space) return ESP_ERR_NO_MEM;
        drivers[i] = (solar_os_port_driver_t){
            .name = shell->name,
            .label = "SSH shell session",
            .capabilities = SOLAR_OS_PORT_CAP_READ | SOLAR_OS_PORT_CAP_WRITE,
            .read = port_read,
            .write = port_write,
            .open = port_open,
            .close = port_close,
            .user = shell,
        };
    }
    const esp_err_t error = solar_os_port_register_many(drivers, SSHD_SHELL_MAX);
    sshd->ports_registered = error == ESP_OK;
    return error;
}

bool sshd_shells_stop(sshd_t *sshd)
{
    sshd_shells_service(sshd, sshd_now_ms() + 1000U);
    if (sshd_shell_count(sshd)) return false;
    if (sshd->ports_registered) {
        const char *names[SSHD_SHELL_MAX];
        for (unsigned i = 0; i < SSHD_SHELL_MAX; i++) names[i] = sshd->shells[i].name;
        if (solar_os_port_unregister_many(names, SSHD_SHELL_MAX) != ESP_OK) return false;
        sshd->ports_registered = false;
    }
    for (unsigned i = 0; i < SSHD_SHELL_MAX; i++) {
        sshd_shell_t *shell = &sshd->shells[i];
        if (shell->input_ready) vSemaphoreDelete(shell->input_ready);
        if (shell->output_space) vSemaphoreDelete(shell->output_space);
        shell->input_ready = shell->output_space = NULL;
    }
    if (sshd->shell_lock) vSemaphoreDelete(sshd->shell_lock);
    sshd->shell_lock = NULL;
    return true;
}
