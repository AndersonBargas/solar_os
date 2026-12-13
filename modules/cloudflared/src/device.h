#ifndef CLOUDFLARED_DEVICE_H
#define CLOUDFLARED_DEVICE_H

#include <stddef.h>
#include <stdint.h>

#include "solar_os_native_clock_abi.h"
#include "solar_os_native_crypto_abi.h"
#include "solar_os_native_data_abi.h"
#include "solar_os_native_diagnostics_abi.h"
#include "solar_os_native_net_abi.h"
#include "solar_os_native_service_abi.h"
#include "solar_os_native_time_abi.h"
#include "tunnel.h"

typedef struct {
    const solar_os_native_net_api_v1_t *net;
    solar_os_native_handle_t net_context;
    const solar_os_native_memory_api_v1_t *memory;
    const solar_os_native_crypto_api_v1_t *crypto;
    const solar_os_native_clock_api_v1_t *clock;
    const solar_os_native_log_api_v1_t *log;
    const solar_os_native_files_api_v1_t *files;
    const solar_os_native_time_api_v1_t *time;
    bool (*cancelled)(void *user);
    void *cancel_user;
} cloudflared_services;

#define CLOUDFLARED_EDGE_CONNECTIONS 4U

int cloudflared_device_run(tunnel *tunnels, uint16_t port, const char *token_path,
                           const cloudflared_services *services,
                           char *error, size_t error_capacity);

#endif
