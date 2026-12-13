#ifndef CLOUDFLARED_PLATFORM_MBEDTLS_H
#define CLOUDFLARED_PLATFORM_MBEDTLS_H

#include "solar_os_native_clock_abi.h"
#include "solar_os_native_crypto_abi.h"
#include "solar_os_native_service_abi.h"
#include "solar_os_native_time_abi.h"
#include "mbedtls/platform_time.h"

int cloudflared_mbedtls_platform_setup(void);
void *cf_platform_calloc(size_t count, size_t size);
void cf_platform_free(void *buffer);
mbedtls_time_t cf_platform_time(mbedtls_time_t *output);
int cf_platform_random(void *output, size_t length);

void platform_mbedtls_bind(const solar_os_native_memory_api_v1_t *memory,
                           const solar_os_native_crypto_api_v1_t *crypto,
                           const solar_os_native_time_api_v1_t *time,
                           const solar_os_native_clock_api_v1_t *clock);

#endif
