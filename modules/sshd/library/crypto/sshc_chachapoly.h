/* ChaCha20 (original 64-bit counter / 64-bit nonce layout, as used by
 * chacha20-poly1305@openssh.com) and Poly1305 (RFC 8439 section 2.5). */
#pragma once

#include "sshc_util.h"

/* XOR size bytes of keystream into the data, starting at the given 64-bit
 * block counter. The state words are: constants, key, counter (low word
 * first, little endian), then the 8 nonce bytes. in and out may be the same
 * buffer or must not overlap. A final partial block is supported. */
void sshc_chacha20_xor(const uint8_t key[32], uint64_t counter, const uint8_t nonce[8],
                       const uint8_t *in, uint8_t *out, size_t size);

typedef struct {
    uint32_t r[5], h[5], pad[4];
    uint8_t block[16];
    uint32_t fill;
} sshc_poly1305_t;

void sshc_poly1305_init(sshc_poly1305_t *ctx, const uint8_t key[32]);
void sshc_poly1305_update(sshc_poly1305_t *ctx, const void *data, size_t size);
/* Final wipes the context. */
void sshc_poly1305_final(sshc_poly1305_t *ctx, uint8_t tag[16]);
