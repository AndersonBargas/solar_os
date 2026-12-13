#include <stdbool.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ESP-IDF error codes, kept local because this ELF build does not include esp_err.h. */
#define CF_ERR_NO_MEM 0x101
#define CF_ERR_INVALID_ARG 0x102
#define CF_ERR_INVALID_STATE 0x103
#define CF_ERR_INVALID_SIZE 0x104
#define CF_ERR_NOT_FOUND 0x105
#define CF_ERR_NOT_SUPPORTED 0x106
#define CF_ERR_TIMEOUT 0x107
#define CF_ERR_INVALID_RESPONSE 0x108

#include "compat.h"
#include "cloudflare_ca.h"
#include "device.h"
#include "tls_client.h"
#include "solar_os_native_data_abi.h"
#include "solar_os_native_diagnostics_abi.h"
#include "solar_os_native_job_abi.h"
#include "solar_os_native_jobs_abi.h"
#include "solar_os_native_thread_abi.h"
#include "solar_os_native_time_abi.h"
#include "solar_os_native_memory_status_abi.h"
#include "solar_os_native_service_abi.h"
#include "util.h"

static const solar_os_native_job_host_api_v1_t *job_host;
static cloudflared_services services;
static tunnel *job_tunnel;
static void *job_worker;
static uint16_t job_port;
static char job_token[256];
static volatile bool job_running;
static volatile bool job_done;
static volatile bool job_cancel;
static char job_error[128];

static const void *service_lookup(const char *name, size_t size)
{
    return job_host && job_host->get_service
               ? job_host->get_service(name, 1, (uint32_t)size)
               : NULL;
}

static void job_log(const char *text)
{
    if (services.log && services.log->text) {
        services.log->text(SOLAR_OS_NATIVE_LOG_INFO, "cloudflared", text);
    }
}

static int job_start_fail(int error, const char *detail)
{
    if (services.log && services.log->text) {
        char message[96];
        snprintf(message, sizeof(message), "start failed: %s", detail);
        services.log->text(SOLAR_OS_NATIVE_LOG_ERROR, "cloudflared", message);
    }
    return error;
}

static bool job_cancelled(void *user)
{
    (void)user;
    return job_cancel;
}

static void worker_entry(void *argument)
{
    (void)argument;
    char error[128];
    error[0] = 0;
    const int result = cloudflared_device_run(job_tunnel, job_port, job_token,
                                              &services, error, sizeof(error));
    if (result != 0) {
        snprintf(job_error, sizeof(job_error), "%s",
                 error[0] ? error : "tunnel failed");
        job_log(job_error);
    }
    job_done = true;
}

static int cloudflared_start(int argc, char **argv)
{
    if (job_running) return job_start_fail(CF_ERR_INVALID_STATE, "already running");
    if (argc < 2 || !argv[1]) return CF_ERR_INVALID_ARG;
    const int port = atoi(argv[1]);
    if (port <= 0 || port > 65535) return CF_ERR_INVALID_ARG;
    job_port = (uint16_t)port;
    job_token[0] = 0;
    if (argc >= 3 && argv[2] && argv[2][0]) {
        if (strlen(argv[2]) >= sizeof(job_token)) return CF_ERR_INVALID_SIZE;
        strcpy(job_token, argv[2]);
    }

    memset(&services, 0, sizeof(services));
    const size_t net_minimum = offsetof(solar_os_native_net_api_v1_t, tls_connect) +
        sizeof(((solar_os_native_net_api_v1_t *)0)->tls_connect);
    services.net = service_lookup("net", net_minimum);
    services.memory = service_lookup("memory", sizeof(solar_os_native_memory_api_v1_t));
    services.crypto = service_lookup("crypto",
        offsetof(solar_os_native_crypto_api_v1_t, random) +
            sizeof(((solar_os_native_crypto_api_v1_t *)0)->random));
    services.clock = service_lookup("clock",
        offsetof(solar_os_native_clock_api_v1_t, epoch_ms) +
            sizeof(((solar_os_native_clock_api_v1_t *)0)->epoch_ms));
    services.log = service_lookup("log",
        offsetof(solar_os_native_log_api_v1_t, text) +
            sizeof(((solar_os_native_log_api_v1_t *)0)->text));
    services.files = service_lookup("storage.files",
        offsetof(solar_os_native_files_api_v1_t, close) +
            sizeof(((solar_os_native_files_api_v1_t *)0)->close));
    services.time = service_lookup("time", sizeof(solar_os_native_time_api_v1_t));
    services.cancelled = job_cancelled;
    services.cancel_user = NULL;
    const solar_os_native_thread_api_v1_t *thread = service_lookup(
        "thread", sizeof(solar_os_native_thread_api_v1_t));
    const solar_os_native_libc_api_v1_t *libc = service_lookup(
        "libc", offsetof(solar_os_native_libc_api_v1_t, format) +
                    sizeof(((solar_os_native_libc_api_v1_t *)0)->format));

    if (!services.net || !services.net->tls_connect ||
        !services.net->tcp_connect || !services.net->send ||
        !services.net->receive || !services.net->channel_close ||
        !services.net->create || !services.net->cancel || !services.net->close) {
        return job_start_fail(CF_ERR_NOT_SUPPORTED, "net service or base ABI method missing");
    }
    if (!services.clock || !services.clock->epoch_ms) {
        return job_start_fail(CF_ERR_TIMEOUT, "clock service or epoch_ms missing");
    }
    if (!services.memory) {
        return job_start_fail(CF_ERR_NO_MEM, "memory service missing");
    }
    if (!services.crypto || !services.crypto->random) {
        return job_start_fail(CF_ERR_INVALID_RESPONSE, "crypto service or random missing");
    }
    if (!services.time || !services.time->sleep_ms) {
        return job_start_fail(CF_ERR_TIMEOUT, "time service or sleep_ms missing");
    }
    if (!thread || !thread->worker_start || !thread->worker_join) {
        return job_start_fail(CF_ERR_INVALID_STATE, "thread service missing");
    }
    if (!libc || !libc->format) {
        return job_start_fail(CF_ERR_INVALID_ARG, "libc service or format missing");
    }
    if (job_token[0] == '/' &&
        (!services.files || !services.files->open ||
         !services.files->read || !services.files->close)) {
        return job_start_fail(CF_ERR_NOT_FOUND, "storage.files service missing for token path");
    }
    cloudflared_set_libc(libc);
    util_set_random_source((util_random_fn)services.crypto->random);

    if (services.net->create("cloudflared", &services.net_context) !=
        SOLAR_OS_NATIVE_OK) {
        return job_start_fail(CF_ERR_INVALID_STATE, "net session create failed");
    }
    /* Diagnostic preflight: prove the embedded TLS stack, clock and CA work
     * before starting the worker. This does not use net.tls_connect_ca. */
    tls_client *probe = NULL;
    char probe_error[128] = {0};
    if (tls_client_connect(&probe, services.net, services.net_context,
                           services.memory, services.crypto, services.time,
                           services.clock, "region1.v2.argotunnel.com", 7844,
                           "h2.cftunnel.com", k_cloudflare_origin_ca_pem, 20000,
                           services.cancelled, services.cancel_user,
                           probe_error, sizeof(probe_error)) != 0) {
        services.net->close(services.net_context);
        services.net_context = 0;
        const int stage = tls_client_last_stage();
        int code = CF_ERR_INVALID_RESPONSE;
        if (stage == 3) code = CF_ERR_TIMEOUT;
        else if (stage == 5) code = CF_ERR_INVALID_STATE;
        else if (stage == 6 || stage == 9) code = CF_ERR_NOT_SUPPORTED;
        else if (stage == 7) code = CF_ERR_NO_MEM;
        else if (stage == 10) code = CF_ERR_INVALID_STATE;
        return job_start_fail(code,
                              probe_error[0] ? probe_error : "TLS preflight failed");
    }
    tls_client_close(probe);
    job_tunnel = services.memory->alloc(sizeof(*job_tunnel));
    if (!job_tunnel) {
        services.net->close(services.net_context);
        services.net_context = 0;
        return job_start_fail(CF_ERR_NO_MEM, "tunnel allocation failed");
    }
    memset(job_tunnel, 0, sizeof(*job_tunnel));
    job_cancel = false;
    job_done = false;
    job_error[0] = 0;
    if (thread->worker_start(&job_worker, worker_entry, NULL, 16384, 0) != 0) {
        services.memory->free(job_tunnel);
        job_tunnel = NULL;
        services.net->close(services.net_context);
        services.net_context = 0;
        return job_start_fail(CF_ERR_NO_MEM, "worker start failed");
    }
    job_running = true;
    job_log("tunnel worker started");
    return 0;
}

static void cloudflared_stop(void)
{
    job_cancel = true;
    if (services.net && services.net_context) {
        services.net->cancel(services.net_context, true);
    }
    const solar_os_native_thread_api_v1_t *thread = service_lookup(
        "thread", sizeof(solar_os_native_thread_api_v1_t));
    if (thread && thread->worker_join && job_worker) {
        thread->worker_join(job_worker);
        job_worker = NULL;
    }
    if (services.net && services.net_context) {
        services.net->close(services.net_context);
        services.net_context = 0;
    }
    if (services.memory && job_tunnel) {
        services.memory->free(job_tunnel);
        job_tunnel = NULL;
    }
    job_running = false;
    job_done = false;
    job_token[0] = 0;
}

static bool cloudflared_tick(uint32_t now_ms)
{
    (void)now_ms;
    if (!job_running || !job_done) return false;
    job_running = false;
    const solar_os_native_jobs_api_v1_t *jobs = service_lookup(
        "jobs", offsetof(solar_os_native_jobs_api_v1_t, complete) +
                    sizeof(((solar_os_native_jobs_api_v1_t *)0)->complete));
    if (jobs && jobs->find && jobs->complete) {
        solar_os_job_inspection_v1_t inspection;
        memset(&inspection, 0, sizeof(inspection));
        if (jobs->find("cloudflared", &inspection) == SOLAR_OS_NATIVE_OK) {
            jobs->complete("cloudflared", inspection.status.generation,
                           job_error[0] ? SOLAR_OS_NATIVE_ERROR_FAILED
                                        : SOLAR_OS_NATIVE_OK);
        }
    }
    const solar_os_native_thread_api_v1_t *thread = service_lookup(
        "thread", sizeof(solar_os_native_thread_api_v1_t));
    if (thread && thread->worker_join && job_worker) {
        thread->worker_join(job_worker);
        job_worker = NULL;
    }
    if (services.net && services.net_context) {
        services.net->close(services.net_context);
        services.net_context = 0;
    }
    if (services.memory && job_tunnel) {
        services.memory->free(job_tunnel);
        job_tunnel = NULL;
    }
    job_done = false;
    return false;
}

static const solar_os_native_job_descriptor_v1_t descriptor = {
    .abi_version = SOLAR_OS_NATIVE_JOB_LIFECYCLE_ABI,
    .struct_size = sizeof(descriptor),
    .id = "cloudflared",
    .summary = "Expose a local HTTP port through a Cloudflare quick tunnel",
    .tick_interval_ms = 1000,
    .tick_deadline_ms = 100,
    .start = cloudflared_start,
    .stop = cloudflared_stop,
    .tick = cloudflared_tick,
};

int solaros_cloudflared_entry(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    job_host = solar_os_native_job_host_v1();
    if (!job_host || job_host->abi_version != SOLAR_OS_NATIVE_JOB_LIFECYCLE_ABI ||
        job_host->struct_size < offsetof(solar_os_native_job_host_api_v1_t, get_service) ||
        !job_host->register_job || !job_host->get_service) {
        return 1;
    }
    return job_host->register_job(&descriptor);
}
