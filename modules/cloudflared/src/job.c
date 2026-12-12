#include <stdbool.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "compat.h"
#include "device.h"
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
    if (job_running) return -1;
    if (argc < 2 || !argv[1]) return -1;
    const int port = atoi(argv[1]);
    if (port <= 0 || port > 65535) return -1;
    job_port = (uint16_t)port;
    job_token[0] = 0;
    if (argc >= 3 && argv[2] && argv[2][0]) {
        if (strlen(argv[2]) >= sizeof(job_token)) return -1;
        strcpy(job_token, argv[2]);
    }

    memset(&services, 0, sizeof(services));
    services.net = service_lookup("net", sizeof(solar_os_native_net_api_v1_t));
    services.memory = service_lookup("memory", sizeof(solar_os_native_memory_api_v1_t));
    services.crypto = service_lookup("crypto",
        offsetof(solar_os_native_crypto_api_v1_t, random) +
            sizeof(((solar_os_native_crypto_api_v1_t *)0)->random));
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

    if (!services.net || !services.net->tls_connect_ca ||
        !services.net->tcp_connect || !services.net->send ||
        !services.net->receive || !services.net->channel_close ||
        !services.net->create || !services.net->cancel || !services.net->close ||
        !services.memory || !services.crypto || !services.crypto->random ||
        !services.time || !services.time->sleep_ms ||
        !thread || !thread->worker_start || !thread->worker_join ||
        !libc || !libc->format ||
        (job_token[0] == '/' && (!services.files || !services.files->open ||
                                 !services.files->read || !services.files->close))) {
        return -1;
    }
    cloudflared_set_libc(libc);
    util_set_random_source((util_random_fn)services.crypto->random);

    if (services.net->create("cloudflared", &services.net_context) !=
        SOLAR_OS_NATIVE_OK) {
        return -1;
    }
    job_tunnel = services.memory->alloc(sizeof(*job_tunnel));
    if (!job_tunnel) {
        services.net->close(services.net_context);
        services.net_context = 0;
        return -1;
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
        return -1;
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
