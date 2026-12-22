/* SolarOS side of the SSH server: shared state of the platform layer. */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sftp.h"
#include "ssh.h"
#include "sshd_api.h"

#include "solar_os_native_crypto_abi.h"
#include "solar_os_native_fs_abi.h"
#include "solar_os_native_libc_abi.h"
#include "solar_os_native_library_abi.h"
#include "solar_os_native_port_provider_abi.h"
#include "solar_os_native_ports_abi.h"
#include "solar_os_native_queue_abi.h"
#include "solar_os_native_service_abi.h"
#include "solar_os_native_sessions_abi.h"
#include "solar_os_native_tcp_stream_abi.h"
#include "solar_os_native_thread_abi.h"
#include "solar_os_native_time_abi.h"

/* Simultaneous clients. Stock firmware serves one TCP connection per
 * listener name; further slots work only where the firmware lets several
 * names share a TCP port, and are skipped otherwise. */
#define SSHD_VERSION "SSH-2.0-SolarOS_sshd"
#define SSHD_CONN_MAX SSHD_CLIENT_MAX
/* Interactive shells, across all clients. SolarOS itself allows four port
 * shells including the serial console. */
#define SSHD_SHELL_MAX 3U
/* Packet buffer per direction and connection. */
#define SSHD_BUFFER_SIZE 8192U
/* The fs service opens, syncs and closes the file on every write, which
 * costs far more than the write itself. Uploads are gathered into blocks of
 * this size first: one SFTP write request of the usual client. */
#define SSHD_WRITE_BEHIND 32768U
#define SSHD_SHELL_INPUT 256U
#define SSHD_SHELL_OUTPUT 2048U
/* The worker's stack is internal RAM. Its measured peak is 4.3 KiB, across
 * every key exchange and signature type, shells and file transfers. */
#define SSHD_WORKER_STACK 8192U
#define SSHD_AUTHORIZED_KEYS_MAX 8192U
#define SSHD_LIST_BATCH 4U

typedef struct {
    const solar_os_native_tcp_stream_api_v1_t *tcp;
    const solar_os_native_ports_api_v1_t *ports;
    const solar_os_native_port_provider_api_v1_t *provider;
    const solar_os_native_sessions_api_v1_t *sessions;
    const solar_os_native_thread_api_v1_t *thread;
    const solar_os_native_queue_api_v1_t *queue;
    const solar_os_native_time_api_v1_t *time;
    const solar_os_native_memory_api_v1_t *memory;
    const solar_os_native_fs_api_v1_t *fs;
    const solar_os_native_crypto_api_v1_t *crypto;
    const solar_os_native_library_service_api_v1_t *library;
    const solar_os_native_libc_api_v1_t *libc;
} sshd_services_t;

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
    uint8_t state;       /* sshd_shell_state_t; worker only. */
    bool attached;       /* Guarded by the shell lock. */
    bool ended;          /* The shell session is gone; worker only. */
    uint32_t session, checked_ms;
    solar_os_native_handle_t input_ready, output_space;
    sshd_ring_t input, output;
    char name[8];
    uint8_t input_bytes[SSHD_SHELL_INPUT], output_bytes[SSHD_SHELL_OUTPUT];
} sshd_shell_t;

/* What one connected client needs; it exists only while the client does. */
typedef struct {
    ssh_conn_t conn;
    uint8_t rx[SSHD_BUFFER_SIZE], tx[SSHD_BUFFER_SIZE];
} sshd_link_t;

/* One place for a client: a TCP listener name and its claim. */
typedef struct {
    bool claimed;
    volatile bool connected; /* Written by the worker; status reads it. */
    uint16_t tcp_port;
    solar_os_native_handle_t port;
    uint32_t retry_ms;
    char name[12];
    sshd_link_t *link;       /* Worker only. */
} sshd_slot_t;

typedef struct {
    sshd_services_t services;
    uint32_t lease;
    bool started, has_password;
    uint8_t password_hash[32];
    volatile uint32_t stopping;
    void *worker, *shell_lock;
    solar_os_native_handle_t wake, ports_registration;
    ssh_host_keys_t keys;
    ssh_server_t server;
    sftp_config_t sftp;
    char home[SFTP_PATH_MAX], authorized_keys[SFTP_PATH_MAX];
    uint32_t logins, failures;
    char last_user[SSH_USER_MAX + 1U];
    /* Directory listing read-ahead, shared by all SFTP sessions. */
    struct {
        char path[SFTP_PATH_MAX];
        uint64_t cursor, next;
        uint32_t count;
        bool more;
        solar_os_native_fs_entry_v1_t entries[SSHD_LIST_BATCH];
    } list;
    /* Write-behind for one uploading file; see sshd_files.c. */
    struct {
        uint8_t *data;   /* SSHD_WRITE_BEHIND bytes, held only during an upload. */
        uint32_t size;
        uint64_t offset;
        int error;       /* First SFTP_* failure not yet reported. */
        char path[SFTP_PATH_MAX];
    } behind;
    sshd_shell_t shells[SSHD_SHELL_MAX];
    unsigned slot_count;               /* Listeners that work on this firmware. */
    sshd_slot_t slots[SSHD_CONN_MAX];
} sshd_t;

extern const sftp_fs_t sshd_files;
/* Store pending file data and give its buffer back. */
void sshd_files_release(sshd_t *sshd);

uint32_t sshd_now_ms(const sshd_t *sshd);
/* Wake the worker from another task. */
void sshd_wake(sshd_t *sshd);

int sshd_shells_start(sshd_t *sshd);
/* Returns false while a shell task still runs. */
bool sshd_shells_stop(sshd_t *sshd);
/* Reap shells whose channel has closed. */
void sshd_shells_service(sshd_t *sshd, uint32_t now_ms);
bool sshd_shell_open(sshd_t *sshd, const ssh_stream_request_t *request,
                     const ssh_stream_ops_t **ops, void **stream);
unsigned sshd_shell_count(const sshd_t *sshd);
