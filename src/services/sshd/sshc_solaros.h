/* Context types of the SolarOS crypto backend; see sshc.h. */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "solar_os_config.h"

/* mbedTLS 4 keeps its HMAC functions behind this switch; the firmware's
 * own crypto service uses them the same way. */
#if defined(SOLAR_OS_SDK_PSA_CRYPTO) && !defined(MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS)
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#endif
#include "aes/esp_aes.h"
#include "mbedtls/md.h"
#include "solar_os_crypto.h"

typedef struct {
    solar_os_crypto_sha256_t state;
} sshc_sha256_t;

typedef struct {
    mbedtls_md_context_t md;
    bool open;
} sshc_hmac_t;

typedef struct {
    esp_aes_context aes;
    size_t offset;
    uint8_t counter[16], block[16];
    bool open;
} sshc_aes_ctr_t;
