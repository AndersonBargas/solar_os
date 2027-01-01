/* The sshd job: the command line of the SSH server in services/sshd.
 *
 *   job start sshd [port] [--password password]
 *
 * The same shape as the telnetd job's command line. Login with a public
 * key from .ssh/authorized_keys is always on. */
#include "solar_os_sshd_job.h"

#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "solar_os_jobs.h"
#include "solar_os_shell_io.h"
#include "solar_os_shutdown.h"
#include "sshd/sshd.h"

#define SSHD_STOP_WAIT_MS 2000U

/* Written by start, read by the server's worker when it ends. */
static uint32_t sshd_job_generation;

static bool sshd_parse_port(const char *text, uint16_t *port)
{
    uint32_t value = 0;
    if (!*text) return false;
    for (; *text; text++) {
        if (*text < '0' || *text > '9') return false;
        value = value * 10U + (uint32_t)(*text - '0');
        if (value > UINT16_MAX) return false;
    }
    *port = (uint16_t)value;
    return value != 0U;
}

/* New login methods and options are parsed here and handed to the server
 * in sshd_options_t. */
static esp_err_t sshd_parse_args(int argc, char **argv, sshd_options_t *options)
{
    const int first = argc > 0 && argv && argv[0] && strcmp(argv[0], solar_os_sshd_job.name) == 0 ? 1 : 0;
    *options = (sshd_options_t){0};
    for (int i = first; i < argc; i++) {
        if (!argv || !argv[i]) return ESP_ERR_INVALID_ARG;
        if (strcmp(argv[i], "--password") == 0) {
            if (++i >= argc || !argv[i] || options->password) return ESP_ERR_INVALID_ARG;
            options->password = argv[i];
            if (!*options->password || strlen(options->password) >= SSHD_PASSWORD_MAX) return ESP_ERR_INVALID_ARG;
        } else if (options->port || !sshd_parse_port(argv[i], &options->port)) {
            return ESP_ERR_INVALID_ARG;
        }
    }
    return ESP_OK;
}

/* The server ended on its own schedule, for example after a shell that
 * was inside a command when the stop was requested. */
static void sshd_job_stopped(void *user)
{
    (void)user;
    (void)solar_os_jobs_mark_stopped(solar_os_sshd_job.name, sshd_job_generation, ESP_OK);
}

static esp_err_t sshd_job_start(solar_os_context_t *ctx, int argc, char **argv)
{
    sshd_options_t options;
    if (!ctx || sshd_parse_args(argc, argv, &options) != ESP_OK) return ESP_ERR_INVALID_ARG;
    /* A server that is still closing its shells cannot be replaced yet. */
    if (sshd_active()) return ESP_ERR_INVALID_STATE;
    esp_err_t error = solar_os_jobs_get_generation(solar_os_sshd_job.name, &sshd_job_generation);
    if (error == ESP_OK) error = sshd_start(ctx, &options, sshd_job_stopped, NULL);
    if (error != ESP_OK) return error;
    char resource[16];
    snprintf(resource, sizeof(resource), "tcp:%u", (unsigned)(options.port ? options.port : SSHD_DEFAULT_PORT));
    (void)solar_os_jobs_note_resource(solar_os_sshd_job.name, SOLAR_OS_JOB_RESOURCE_NET, resource, "listen");
    return ESP_OK;
}

static void sshd_job_stop(solar_os_context_t *ctx)
{
    (void)ctx;
    if (!sshd_active()) return;
    sshd_request_stop();
    for (uint32_t waited = 0; sshd_active() && waited < SSHD_STOP_WAIT_MS; waited += 25U) {
        vTaskDelay(pdMS_TO_TICKS(25));
    }
    /* Stopped from one of its own shells, the server ends when that shell's
     * command returns. */
    if (sshd_active() && solar_os_shutdown_requested()) solar_os_shutdown_note_failure(ESP_ERR_TIMEOUT);
}

static void sshd_job_detail(solar_os_context_t *ctx)
{
    sshd_print_status(solar_os_context_shell_io(ctx));
}

const solar_os_job_t solar_os_sshd_job = {
    .name = "sshd",
    .summary = "SSH server: remote shell and SFTP file transfer",
    .start = sshd_job_start,
    .stop = sshd_job_stop,
    .event = NULL,
    .worker_stack_bytes = SSHD_WORKER_STACK,
    .worker_stack_external = false,
    .detail = sshd_job_detail,
    .secret_options = "--password",
};
