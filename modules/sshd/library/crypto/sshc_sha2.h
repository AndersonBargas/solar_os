/* SHA-256, SHA-512 and their HMACs (FIPS 180-4, RFC 2104). */
#pragma once

#include "sshc_util.h"

#define SSHC_SHA256_SIZE 32U
#define SSHC_SHA512_SIZE 64U

typedef struct {
    uint32_t state[8];
    uint64_t bytes;
    uint8_t block[64];
} sshc_sha256_t;

typedef struct {
    uint64_t state[8];
    uint64_t bytes; /* Inputs beyond 2^64 bytes are not supported. */
    uint8_t block[128];
} sshc_sha512_t;

void sshc_sha256_init(sshc_sha256_t *ctx);
void sshc_sha256_update(sshc_sha256_t *ctx, const void *data, size_t size);
/* Final leaves the context wiped; call init before reuse. */
void sshc_sha256_final(sshc_sha256_t *ctx, uint8_t digest[SSHC_SHA256_SIZE]);
void sshc_sha256(const void *data, size_t size, uint8_t digest[SSHC_SHA256_SIZE]);

void sshc_sha512_init(sshc_sha512_t *ctx);
void sshc_sha512_update(sshc_sha512_t *ctx, const void *data, size_t size);
void sshc_sha512_final(sshc_sha512_t *ctx, uint8_t digest[SSHC_SHA512_SIZE]);
void sshc_sha512(const void *data, size_t size, uint8_t digest[SSHC_SHA512_SIZE]);

/* HMAC keeps the keyed inner and outer states so one key can authenticate
 * many messages: init once, then start/update/final per message. */
typedef struct {
    sshc_sha256_t inner, outer, work;
} sshc_hmac_sha256_t;

typedef struct {
    sshc_sha512_t inner, outer, work;
} sshc_hmac_sha512_t;

void sshc_hmac_sha256_init(sshc_hmac_sha256_t *ctx, const void *key, size_t key_size);
void sshc_hmac_sha256_start(sshc_hmac_sha256_t *ctx);
void sshc_hmac_sha256_update(sshc_hmac_sha256_t *ctx, const void *data, size_t size);
void sshc_hmac_sha256_final(sshc_hmac_sha256_t *ctx, uint8_t mac[SSHC_SHA256_SIZE]);

void sshc_hmac_sha512_init(sshc_hmac_sha512_t *ctx, const void *key, size_t key_size);
void sshc_hmac_sha512_start(sshc_hmac_sha512_t *ctx);
void sshc_hmac_sha512_update(sshc_hmac_sha512_t *ctx, const void *data, size_t size);
void sshc_hmac_sha512_final(sshc_hmac_sha512_t *ctx, uint8_t mac[SSHC_SHA512_SIZE]);
