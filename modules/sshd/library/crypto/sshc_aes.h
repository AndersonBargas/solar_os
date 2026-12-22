/* AES block encryption (FIPS 197) and CTR mode with a big-endian 128-bit
 * counter, as used by aes128-ctr / aes192-ctr / aes256-ctr in RFC 4344. Only
 * the forward cipher is needed. */
#pragma once

#include "sshc_util.h"

typedef struct {
    uint32_t round_keys[60];
    uint32_t rounds;
} sshc_aes_t;

/* key_size is 16, 24 or 32 bytes. Returns false for any other size. */
bool sshc_aes_init(sshc_aes_t *aes, const uint8_t *key, size_t key_size);
void sshc_aes_encrypt_block(const sshc_aes_t *aes, const uint8_t in[16], uint8_t out[16]);

/* XOR keystream into the data and advance the counter by the number of
 * blocks consumed. size must be a multiple of 16. in and out may be the same
 * buffer or must not overlap. */
void sshc_aes_ctr_xor(const sshc_aes_t *aes, uint8_t counter[16],
                      const uint8_t *in, uint8_t *out, size_t size);
