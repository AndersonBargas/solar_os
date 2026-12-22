/* The sshd job: a thin front end that owns the command line and starts the
 * SSH server in the sshd-core library.
 *
 *   job start sshd [port...] [--password password]
 *
 * The same shape as the telnetd job's command line, with more ports. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "solar_os_native_job_abi.h"
#include "solar_os_native_library_abi.h"
#include "sshd_api.h"

static const solar_os_native_library_service_api_v1_t *libraries;
static const sshd_api_v1_t *api;
static uint32_t client_lease;

static bool text_equal(const char *a, const char *b)
{
    const size_t size = strlen(a);
    return strlen(b) == size && memcmp(a, b, size) == 0;
}

static bool parse_port(const char *text, uint16_t *port)
{
    uint32_t value = 0;
    if (!*text) return false;
    for (; *text; text++) {
        if (*text < '0' || *text > '9') return false;
        value = value * 10U + (uint32_t)(*text - '0');
        if (value > 65535U) return false;
    }
    *port = (uint16_t)value;
    return value != 0U;
}

static int start(int argc, char **argv)
{
    sshd_options_t options = {0};
    for (int i = 1; i < argc; i++) {
        if (text_equal(argv[i], "--password")) {
            if (++i >= argc || options.password) return SOLAR_OS_NATIVE_ERROR_INVALID_ARGUMENT;
            options.password = argv[i];
            if (!*options.password || strlen(options.password) >= SSHD_PASSWORD_MAX) {
                return SOLAR_OS_NATIVE_ERROR_INVALID_ARGUMENT;
            }
        } else if (options.port_count >= SSHD_CLIENT_MAX || !parse_port(argv[i], &options.ports[options.port_count++])) {
            return SOLAR_OS_NATIVE_ERROR_INVALID_ARGUMENT;
        }
    }
    if (api) return SOLAR_OS_NATIVE_ERROR_INVALID_STATE;
    const void *table = NULL;
    uint32_t server_lease = 0;
    int result = libraries->acquire(SSHD_LIBRARY_ID, SSHD_LIBRARY_ABI, sizeof(sshd_api_v1_t), &client_lease, &table);
    if (result != SOLAR_OS_NATIVE_OK) return result;
    /* The server keeps its own lease for its worker and ports. */
    result = libraries->retain(client_lease, &server_lease);
    if (result == SOLAR_OS_NATIVE_OK) {
        result = ((const sshd_api_v1_t *)table)->start(server_lease, &options);
        if (result != SOLAR_OS_NATIVE_OK) (void)libraries->release(server_lease);
    }
    if (result != SOLAR_OS_NATIVE_OK) {
        (void)libraries->release(client_lease);
        client_lease = 0;
        return result;
    }
    api = table;
    return SOLAR_OS_NATIVE_OK;
}

static void stop(void)
{
    if (!api) return;
    /* A shell that is slow to end keeps the server alive; it stays loaded
     * and a later stop finishes the job. */
    if (api->stop() != SOLAR_OS_NATIVE_OK) return;
    api = NULL;
    (void)libraries->release(client_lease);
    client_lease = 0;
}

static bool tick(uint32_t now_ms)
{
    (void)now_ms;
    return false;
}

static void detail(solar_os_native_job_write_fn write, void *user)
{
    if (api) api->status(write, user);
}

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    const solar_os_native_job_host_api_v1_t *host = solar_os_native_job_host_v1();
    if (!host || host->abi_version != SOLAR_OS_NATIVE_JOB_LIFECYCLE_ABI ||
        host->struct_size < sizeof(*host) || !host->register_job || !host->get_service) {
        return 1;
    }
    libraries = host->get_service(SOLAR_OS_NATIVE_LIBRARY_SERVICE, SOLAR_OS_NATIVE_LIBRARY_ABI,
                                  (uint32_t)(offsetof(solar_os_native_library_service_api_v1_t, release) + sizeof(void *)));
    if (!libraries) return 2;
    static const solar_os_native_detailed_job_descriptor_v1_t descriptor = {
        .named = {
            .base = {
                .abi_version = SOLAR_OS_NATIVE_JOB_LIFECYCLE_ABI,
                .struct_size = sizeof(descriptor),
                .id = "sshd",
                .summary = "SSH server: remote shell and SFTP file transfer",
                .tick_interval_ms = 1000,
                .tick_deadline_ms = 10,
                .start = start,
                .stop = stop,
                .tick = tick,
            },
            .name = "sshd",
        },
        .detail = detail,
    };
    return host->register_job(&descriptor.named.base);
}
