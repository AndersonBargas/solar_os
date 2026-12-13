#include "platform_mbedtls.h"

#include <stddef.h>
#include <string.h>

#include "compat.h"
#include "mbedtls/platform.h"
#include "mbedtls/platform_time.h"
#include "psa/crypto.h"

static const solar_os_native_memory_api_v1_t *platform_memory;
static const solar_os_native_crypto_api_v1_t *platform_crypto;
static const solar_os_native_time_api_v1_t *platform_time;
static const solar_os_native_clock_api_v1_t *platform_clock;

void *cf_platform_calloc(size_t count, size_t size)
{
    if (!platform_memory || count == 0 || size == 0) return NULL;
    if (count > SIZE_MAX / size) return NULL;
    const size_t bytes = count * size;
    void *buffer = platform_memory->alloc(bytes);
    if (buffer) memset(buffer, 0, bytes);
    return buffer;
}

void cf_platform_free(void *buffer)
{
    if (platform_memory && buffer) platform_memory->free(buffer);
}

mbedtls_time_t cf_platform_time(mbedtls_time_t *output)
{
    uint64_t milliseconds = 0;
    if (!platform_clock || !platform_clock->epoch_ms ||
        platform_clock->epoch_ms(&milliseconds) != SOLAR_OS_NATIVE_OK) {
        if (output) *output = 0;
        return 0;
    }
    const mbedtls_time_t seconds = (mbedtls_time_t)(milliseconds / 1000ULL);
    if (output) *output = seconds;
    return seconds;
}

mbedtls_ms_time_t mbedtls_ms_time(void)
{
    if (!platform_time || !platform_time->now_us) return 0;
    return (mbedtls_ms_time_t)(platform_time->now_us() / 1000);
}

int cloudflared_mbedtls_platform_setup(void)
{
    if (!platform_memory || !platform_crypto || !platform_time || !platform_clock) {
        return -1;
    }
    if (mbedtls_platform_set_calloc_free(cf_platform_calloc, cf_platform_free) != 0 ||
        mbedtls_platform_set_snprintf(cf_snprintf) != 0 ||
        mbedtls_platform_set_time(cf_platform_time) != 0) {
        return -1;
    }
    return 0;
}

void platform_mbedtls_bind(const solar_os_native_memory_api_v1_t *memory,
                           const solar_os_native_crypto_api_v1_t *crypto,
                           const solar_os_native_time_api_v1_t *time,
                           const solar_os_native_clock_api_v1_t *clock)
{
    platform_memory = memory;
    platform_crypto = crypto;
    platform_time = time;
    platform_clock = clock;
}

int cf_platform_random(void *output, size_t length)
{
    return platform_crypto && platform_crypto->random &&
           platform_crypto->random(output, length) == SOLAR_OS_NATIVE_OK ? 0 : -1;
}

psa_status_t mbedtls_psa_external_get_random(
    mbedtls_psa_external_random_context_t *context,
    uint8_t *output, size_t output_size, size_t *output_length)
{
    (void)context;
    if (!output_length || (!output && output_size)) return PSA_ERROR_INVALID_ARGUMENT;
    *output_length = 0;
    if (output_size == 0) return PSA_SUCCESS;
    if (!platform_crypto || !platform_crypto->random ||
        platform_crypto->random(output, output_size) != SOLAR_OS_NATIVE_OK) {
        return PSA_ERROR_HARDWARE_FAILURE;
    }
    *output_length = output_size;
    return PSA_SUCCESS;
}
