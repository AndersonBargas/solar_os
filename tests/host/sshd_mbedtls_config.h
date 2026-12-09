/*
 * Minimal mbedTLS configuration for the host SSH e2e harness: only the
 * primitives used by src/services/solar_os_sshd.c. Used with the ESP-IDF
 * copy of mbedTLS 3.6 through MBEDTLS_CONFIG_FILE.
 * SPDX-License-Identifier: MIT
 */
#ifndef SSHD_MBEDTLS_CONFIG_H
#define SSHD_MBEDTLS_CONFIG_H

#define MBEDTLS_AES_C
#define MBEDTLS_CIPHER_MODE_CTR
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_BASE64_C
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_DP_CURVE25519_ENABLED
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ERROR_C
#define MBEDTLS_MD_C
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_SHA256_C

#endif
