/* API of the sshd-core library, used by the sshd job. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define SSHD_LIBRARY_ID "sshd-core"
#define SSHD_LIBRARY_ABI 1U
#define SSHD_PASSWORD_MAX 64U
#define SSHD_CLIENT_MAX 3U /* Clients served at the same time. */

typedef struct {
    /* TCP ports to listen on; none selects 22. Each port serves one client.
     * Places left over go to the first port, on firmware whose TCP
     * listeners can share a port. */
    uint16_t ports[SSHD_CLIENT_MAX];
    uint32_t port_count;
    const char *password;  /* NULL or "" disables password login. Copied. */
} sshd_options_t;

typedef int (*sshd_write_fn)(const char *text, size_t size, void *user);

typedef struct {
    uint32_t abi_version, struct_size;
    /* Start serving. lease is a library lease the server owns from here
     * on: it pins this code while the worker and its ports exist, and is
     * released by stop. On failure the caller keeps the lease. */
    int (*start)(uint32_t lease, const sshd_options_t *options);
    /* Close every connection and release everything. Returns nonzero and
     * keeps running if a session could not be stopped yet; call again. */
    int (*stop)(void);
    void (*status)(sshd_write_fn write, void *user);
} sshd_api_v1_t;
