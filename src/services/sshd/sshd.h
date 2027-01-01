/* The SolarOS SSH server: remote shells and SFTP over SSH-2.
 *
 * One worker task serves every client. The engine in ssh*.c and sftp.c is
 * portable and owns no sockets, files or algorithms; sshd_*.c connects it
 * to SolarOS. */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"
#include "solar_os.h"

#define SSHD_DEFAULT_PORT 22U
#define SSHD_PASSWORD_MAX 64U
#define SSHD_WORKER_STACK 8192U

typedef struct {
    uint16_t port;         /* TCP port; 0 selects SSHD_DEFAULT_PORT. */
    const char *password;  /* NULL or "" disables password login. Copied. */
} sshd_options_t;

/* Called on the worker, as its last act, once everything is released. */
typedef void (*sshd_stopped_fn)(void *user);

/* Start serving. ESP_ERR_INVALID_STATE while a previous server is still
 * shutting down. */
esp_err_t sshd_start(solar_os_context_t *ctx, const sshd_options_t *options,
                     sshd_stopped_fn stopped, void *user);
/* Ask the server to close its clients and end. Returns at once; stopped()
 * reports the end. A shell that is busy delays it until its command ends. */
void sshd_request_stop(void);
bool sshd_active(void);
void sshd_print_status(solar_os_shell_io_t *io);
