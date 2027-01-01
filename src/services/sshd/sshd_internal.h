/* SolarOS side of the SSH server: shared state of sshd_*.c. */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "solar_os_memory.h"
#include "solar_os_storage.h"

#include "sftp.h"
#include "ssh.h"
#include "sshd.h"

#define SSHD_VERSION "SSH-2.0-SolarOS_sshd"
/* Connections served at once, for example a shell in one terminal and a
 * file copy from another. Each holds two packet buffers while it lasts. */
#define SSHD_CLIENT_MAX 2U
/* Interactive shells, across all clients. SolarOS itself allows four port
 * shells including the serial console. */
#define SSHD_SHELL_MAX 3U
/* Packet buffer per direction and connection. */
#define SSHD_BUFFER_SIZE 8192U
/* Storing a block opens, syncs and closes the file, which costs far more
 * than the write itself. Uploads are gathered into blocks of this size
 * first: one SFTP write request of the usual client. */
#define SSHD_WRITE_BEHIND 32768U
#define SSHD_SHELL_INPUT 256U
#define SSHD_SHELL_OUTPUT 2048U
/* A shell whose client closed its input ends after waiting this long at
 * its prompt. */
#define SSHD_SHELL_EOF_QUIET_MS 500U
#define SSHD_AUTHORIZED_KEYS_MAX 8192U
#define SSHD_LIST_BATCH 4U
#define SSHD_PEER_MAX 24U

typedef struct sshd sshd_t;

typedef struct {
    uint32_t head, size, capacity;
    uint8_t *data;
} sshd_ring_t;

typedef enum {
    SSHD_SHELL_FREE = 0,
    SSHD_SHELL_ACTIVE,   /* Attached to an SSH channel. */
    SSHD_SHELL_CLOSING,  /* Channel gone; waiting for the shell task to end. */
} sshd_shell_state_t;

/* One interactive shell: a SolarOS port whose two byte directions are
 * rings shared between the shell's task and the SSH worker. */
typedef struct {
    sshd_t *sshd;
    uint8_t state;       /* sshd_shell_state_t; worker only. */
    uint8_t session;     /* Port shell session id. */
    bool attached;       /* Guarded by the shell lock. */
    bool ended;          /* The shell session is gone; worker only. */
    bool input_eof;      /* The client will send nothing more; worker only. */
    volatile bool reading; /* The shell's task is waiting for input. */
    volatile bool released; /* The shell let go of the port. */
    uint32_t checked_ms;
    SemaphoreHandle_t input_ready, output_space;
    sshd_ring_t input, output;
    char name[8];
    uint8_t input_bytes[SSHD_SHELL_INPUT], output_bytes[SSHD_SHELL_OUTPUT];
} sshd_shell_t;

/* What one connected client needs; it exists only while the client does. */
typedef struct {
    ssh_conn_t conn;
    uint8_t rx[SSHD_BUFFER_SIZE], tx[SSHD_BUFFER_SIZE];
} sshd_link_t;

typedef struct {
    int fd;                  /* -1 while the place is free. */
    sshd_link_t *link;
    char peer[SSHD_PEER_MAX];
} sshd_client_t;

struct sshd {
    uint16_t port;
    bool has_password, latency_lease;
    uint8_t password_hash[32];
    volatile bool stopping;
    volatile bool wake_pending, wake_failed;
    int listen_fd, wake_fd;
    TaskHandle_t worker;
    SemaphoreHandle_t shell_lock;
    sshd_stopped_fn stopped;
    void *stopped_user;
    solar_os_context_t shell_context;
    ssh_host_keys_t keys;
    ssh_server_t server;
    sftp_config_t sftp;
    char authorized_keys[SFTP_PATH_MAX];
    uint32_t logins, failures, refused;
    char last_user[SSH_USER_MAX + 1U];
    /* Directory listing read-ahead, shared by all SFTP sessions. */
    struct {
        char path[SFTP_PATH_MAX];
        uint64_t cursor, next;
        uint32_t count;
        bool more;
        solar_os_storage_entry_t entries[SSHD_LIST_BATCH];
    } list;
    /* Write-behind for one uploading file; see sshd_files.c. */
    struct {
        uint8_t *data;   /* SSHD_WRITE_BEHIND bytes, held only during an upload. */
        uint32_t size;
        uint64_t offset;
        int error;       /* First SFTP_* failure not yet reported. */
        char path[SFTP_PATH_MAX];
    } behind;
    bool ports_registered;
    sshd_shell_t shells[SSHD_SHELL_MAX];
    sshd_client_t clients[SSHD_CLIENT_MAX];
};

extern const sftp_fs_t sshd_files;
/* Store pending file data and give its buffer back. */
void sshd_files_release(sshd_t *sshd);

uint32_t sshd_now_ms(void);
/* Wake the worker from another task. */
void sshd_wake(sshd_t *sshd);

esp_err_t sshd_shells_start(sshd_t *sshd);
/* Returns false while a shell task still runs. */
bool sshd_shells_stop(sshd_t *sshd);
/* Reap shells whose channel has closed. */
void sshd_shells_service(sshd_t *sshd, uint32_t now_ms);
bool sshd_shell_open(sshd_t *sshd, const ssh_stream_request_t *request,
                     const ssh_stream_ops_t **ops, void **stream);
unsigned sshd_shell_count(const sshd_t *sshd);
/* Shells that left their channel and have not ended yet. */
unsigned sshd_shell_closing_count(const sshd_t *sshd);
