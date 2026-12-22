/* RSA signature verification, RSASSA-PKCS1-v1_5 (RFC 8017 section 8.2.2),
 * for the SSH rsa-sha2-256 and rsa-sha2-512 public key algorithms. Only the
 * public operation is implemented; every input is public. */
#pragma once

#include "sshc_util.h"

#define SSHC_RSA_MIN_BITS 2048U
#define SSHC_RSA_MAX_BITS 4096U

typedef enum {
    SSHC_RSA_SHA256 = 256,
    SSHC_RSA_SHA512 = 512,
} sshc_rsa_hash_t;

/* modulus and exponent are unsigned big endian and may carry leading zero
 * bytes (SSH mpints do). The modulus must be odd and between
 * SSHC_RSA_MIN_BITS and SSHC_RSA_MAX_BITS long; the exponent must be odd,
 * at least 3 and fit in 32 bits. digest holds 32 or 64 bytes according to
 * hash. The signature may be shorter than the modulus (leading zeros
 * stripped) but never longer, and its value must be below the modulus. The
 * EMSA-PKCS1-v1_5 encoding is rebuilt and compared in full. */
bool sshc_rsa_verify_pkcs1(const uint8_t *modulus, size_t modulus_size,
                           const uint8_t *exponent, size_t exponent_size,
                           sshc_rsa_hash_t hash, const uint8_t *digest,
                           const uint8_t *signature, size_t signature_size);
