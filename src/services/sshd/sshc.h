/* The cryptography the SSH engine needs, and nothing else.
 *
 * The engine holds no algorithm code. On SolarOS these calls go to the
 * firmware's crypto (sshc_solaros.c); the host tests bring their own
 * implementation. A backend supplies the three context types below in the
 * header named by SSHC_BACKEND_HEADER.
 *
 * Contexts start zeroed. A zeroed context is closed, and closing twice is
 * harmless. */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef SSHC_BACKEND_HEADER
#include SSHC_BACKEND_HEADER
#else
#include "sshc_solaros.h"
#endif

#define SSHC_P256_POINT_SIZE 65U
#define SSHC_RSA_MIN_BITS 2048U
#define SSHC_RSA_MAX_BITS 4096U

typedef enum {
    SSHC_KEY_X25519 = 1,  /* Public key and shared secret: 32 bytes. */
    SSHC_KEY_ED25519,     /* Secret is the seed; public key: 32 bytes. */
    SSHC_KEY_P256,        /* Public key: uncompressed point, 65 bytes. */
} sshc_key_t;

void sshc_wipe(void *data, size_t size);
bool sshc_random(uint8_t *out, size_t size);

/* Constant time. */
static inline bool sshc_ct_equal(const void *a, const void *b, size_t size)
{
    const uint8_t *x = a, *y = b;
    uint32_t diff = 0;
    for (size_t i = 0; i < size; i++) diff |= (uint32_t)(x[i] ^ y[i]);
    return ((diff - 1U) >> 31) != 0U;
}

/* ---- SHA-256 ---- */
void sshc_sha256(const void *data, size_t size, uint8_t out[32]);
/* Start a new hash; a running one is dropped. */
void sshc_sha256_init(sshc_sha256_t *hash);
/* Make `to` continue from the state of `from`. */
void sshc_sha256_copy(sshc_sha256_t *to, const sshc_sha256_t *from);
void sshc_sha256_update(sshc_sha256_t *hash, const void *data, size_t size);
/* Writes the digest and closes the hash. */
void sshc_sha256_final(sshc_sha256_t *hash, uint8_t out[32]);
void sshc_sha256_close(sshc_sha256_t *hash);

/* ---- HMAC-SHA-256 (size 32) and HMAC-SHA-512 (size 64) ----
 * The key is as long as the digest. */
bool sshc_hmac_open(sshc_hmac_t *hmac, size_t size, const uint8_t *key);
void sshc_hmac_update(sshc_hmac_t *hmac, const void *data, size_t size);
/* Writes the MAC and makes the context ready for the next message. */
void sshc_hmac_finish(sshc_hmac_t *hmac, uint8_t *mac);
void sshc_hmac_close(sshc_hmac_t *hmac);

/* ---- AES-128/256 in counter mode; the stream continues across calls ---- */
bool sshc_aes_ctr_open(sshc_aes_ctr_t *aes, const uint8_t *key, size_t key_size, const uint8_t counter[16]);
void sshc_aes_ctr_xor(sshc_aes_ctr_t *aes, const uint8_t *in, uint8_t *out, size_t size);
void sshc_aes_ctr_close(sshc_aes_ctr_t *aes);

/* ---- ChaCha20 (64-bit nonce, as OpenSSH uses it) and Poly1305 ---- */
void sshc_chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[8],
                       const uint8_t *in, uint8_t *out, size_t size);
void sshc_poly1305(const uint8_t key[32], const void *data, size_t size, uint8_t tag[16]);

/* ---- keys ----
 * Secrets are 32 bytes. Signatures are 64 bytes: Ed25519 as in RFC 8032,
 * P-256 as r || s over the SHA-256 of the data. */
bool sshc_key_public(sshc_key_t type, const uint8_t secret[32], uint8_t *public_key, size_t capacity);
bool sshc_key_agree(sshc_key_t type, const uint8_t secret[32], const uint8_t *peer, size_t peer_size,
                    uint8_t shared[32]);
bool sshc_sign(sshc_key_t type, const uint8_t secret[32], const void *data, size_t size, uint8_t signature[64]);
bool sshc_verify(sshc_key_t type, const uint8_t *public_key, size_t public_size, const void *data, size_t size,
                 const uint8_t signature[64]);
/* RSASSA-PKCS1-v1_5 with SHA-256 (digest_size 32) or SHA-512 (64). */
bool sshc_verify_rsa(size_t digest_size, const uint8_t *modulus, size_t modulus_size, const uint8_t *exponent,
                     size_t exponent_size, const void *data, size_t size, const uint8_t *signature,
                     size_t signature_size);
