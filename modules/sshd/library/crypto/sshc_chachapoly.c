#include "sshc_chachapoly.h"

/* At -Os the compiler would otherwise call the shared helpers out of line on
 * the hot path; these local copies are forced inline. */
#define HOT_INLINE static inline __attribute__((always_inline))

HOT_INLINE uint32_t ld32le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

HOT_INLINE void st32le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

/* ---------------------------------------------------------------- ChaCha20 */

#define ROTL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

#define CHACHA_QR(a, b, c, d) do { \
    a += b; d ^= a; d = ROTL32(d, 16); \
    c += d; b ^= c; b = ROTL32(b, 12); \
    a += b; d ^= a; d = ROTL32(d, 8);  \
    c += d; b ^= c; b = ROTL32(b, 7);  \
} while (0)

/* One 64-byte keystream block as 16 little-endian words. */
HOT_INLINE void chacha20_block(const uint32_t state[16], uint32_t out[16])
{
    uint32_t x0 = state[0], x1 = state[1], x2 = state[2], x3 = state[3];
    uint32_t x4 = state[4], x5 = state[5], x6 = state[6], x7 = state[7];
    uint32_t x8 = state[8], x9 = state[9], x10 = state[10], x11 = state[11];
    uint32_t x12 = state[12], x13 = state[13], x14 = state[14], x15 = state[15];
    for (unsigned i = 0; i < 10; i++) {
        CHACHA_QR(x0, x4, x8, x12);
        CHACHA_QR(x1, x5, x9, x13);
        CHACHA_QR(x2, x6, x10, x14);
        CHACHA_QR(x3, x7, x11, x15);
        CHACHA_QR(x0, x5, x10, x15);
        CHACHA_QR(x1, x6, x11, x12);
        CHACHA_QR(x2, x7, x8, x13);
        CHACHA_QR(x3, x4, x9, x14);
    }
    out[0] = x0 + state[0];   out[1] = x1 + state[1];   out[2] = x2 + state[2];   out[3] = x3 + state[3];
    out[4] = x4 + state[4];   out[5] = x5 + state[5];   out[6] = x6 + state[6];   out[7] = x7 + state[7];
    out[8] = x8 + state[8];   out[9] = x9 + state[9];   out[10] = x10 + state[10]; out[11] = x11 + state[11];
    out[12] = x12 + state[12]; out[13] = x13 + state[13]; out[14] = x14 + state[14]; out[15] = x15 + state[15];
}

void sshc_chacha20_xor(const uint8_t key[32], uint64_t counter, const uint8_t nonce[8],
                       const uint8_t *in, uint8_t *out, size_t size)
{
    uint32_t state[16], ks[16];
    state[0] = 0x61707865U; state[1] = 0x3320646eU; state[2] = 0x79622d32U; state[3] = 0x6b206574U;
    for (unsigned i = 0; i < 8; i++) state[4 + i] = ld32le(key + 4U * i);
    state[14] = ld32le(nonce);
    state[15] = ld32le(nonce + 4);

    while (size) {
        state[12] = (uint32_t)counter;
        state[13] = (uint32_t)(counter >> 32);
        chacha20_block(state, ks);
        counter++;
        if (size >= 64) {
            /* Word-wise load/xor/store keeps in == out safe. */
            for (unsigned i = 0; i < 16; i++)
                st32le(out + 4U * i, ld32le(in + 4U * i) ^ ks[i]);
            in += 64; out += 64; size -= 64;
        } else {
            for (size_t i = 0; i < size; i++)
                out[i] = (uint8_t)(in[i] ^ (uint8_t)(ks[i >> 2] >> (8U * (i & 3U))));
            size = 0;
        }
    }
    sshc_wipe(ks, sizeof(ks));
    sshc_wipe(state, sizeof(state));
}

/* ---------------------------------------------------------------- Poly1305 */

/* The accumulator h and the clamped key r are held as five 26-bit limbs so
 * that every limb product fits in 64 bits with room for the sums. */
#define M26 0x3ffffffU

static void poly1305_blocks(sshc_poly1305_t *ctx, const uint8_t *m, size_t blocks, uint32_t hibit)
{
    const uint32_t r0 = ctx->r[0], r1 = ctx->r[1], r2 = ctx->r[2], r3 = ctx->r[3], r4 = ctx->r[4];
    /* 2^130 = 5 (mod p): products that land above limb 4 fold back times 5. */
    const uint32_t s1 = r1 * 5U, s2 = r2 * 5U, s3 = r3 * 5U, s4 = r4 * 5U;
    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4];

    while (blocks--) {
        const uint32_t t0 = ld32le(m), t1 = ld32le(m + 4);
        const uint32_t t2 = ld32le(m + 8), t3 = ld32le(m + 12);
        h0 += t0 & M26;
        h1 += ((t0 >> 26) | (t1 << 6)) & M26;
        h2 += ((t1 >> 20) | (t2 << 12)) & M26;
        h3 += ((t2 >> 14) | (t3 << 18)) & M26;
        h4 += (t3 >> 8) | hibit;

        const uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 +
                            (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 +
                      (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 +
                      (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 +
                      (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 +
                      (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

        /* Partial carry: limbs end up below 2^26 except h1, which may exceed
         * it slightly; the next multiply tolerates that. */
        h0 = (uint32_t)d0 & M26; d1 += d0 >> 26;
        h1 = (uint32_t)d1 & M26; d2 += d1 >> 26;
        h2 = (uint32_t)d2 & M26; d3 += d2 >> 26;
        h3 = (uint32_t)d3 & M26; d4 += d3 >> 26;
        h4 = (uint32_t)d4 & M26;
        h0 += (uint32_t)(d4 >> 26) * 5U;
        h1 += h0 >> 26; h0 &= M26;
        m += 16;
    }
    ctx->h[0] = h0; ctx->h[1] = h1; ctx->h[2] = h2; ctx->h[3] = h3; ctx->h[4] = h4;
}

void sshc_poly1305_init(sshc_poly1305_t *ctx, const uint8_t key[32])
{
    const uint32_t t0 = ld32le(key), t1 = ld32le(key + 4);
    const uint32_t t2 = ld32le(key + 8), t3 = ld32le(key + 12);
    /* r &= 0x0ffffffc0ffffffc0ffffffc0fffffff, split into 26-bit limbs. */
    ctx->r[0] = t0 & 0x3ffffffU;
    ctx->r[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03U;
    ctx->r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ffU;
    ctx->r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3f03fffU;
    ctx->r[4] = (t3 >> 8) & 0x00fffffU;
    for (unsigned i = 0; i < 5; i++) ctx->h[i] = 0;
    for (unsigned i = 0; i < 4; i++) ctx->pad[i] = ld32le(key + 16 + 4U * i);
    memset(ctx->block, 0, sizeof(ctx->block));
    ctx->fill = 0;
}

void sshc_poly1305_update(sshc_poly1305_t *ctx, const void *data, size_t size)
{
    const uint8_t *p = (const uint8_t *)data;
    if (ctx->fill) {
        size_t take = 16U - ctx->fill;
        if (take > size) take = size;
        memcpy(ctx->block + ctx->fill, p, take);
        ctx->fill += (uint32_t)take; p += take; size -= take;
        if (ctx->fill < 16) return;
        poly1305_blocks(ctx, ctx->block, 1, 1U << 24);
        ctx->fill = 0;
    }
    if (size >= 16) {
        const size_t whole = size & ~(size_t)15;
        poly1305_blocks(ctx, p, whole >> 4, 1U << 24);
        p += whole; size -= whole;
    }
    if (size) {
        memcpy(ctx->block, p, size);
        ctx->fill = (uint32_t)size;
    }
}

void sshc_poly1305_final(sshc_poly1305_t *ctx, uint8_t tag[16])
{
    if (ctx->fill) {
        /* The final short block carries its own 0x01 terminator instead of
         * the implicit 2^128 bit. Its length is public. */
        ctx->block[ctx->fill] = 1;
        memset(ctx->block + ctx->fill + 1, 0, 15U - ctx->fill);
        poly1305_blocks(ctx, ctx->block, 1, 0);
    }

    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4];
    uint32_t c;
    /* Full carry, twice around, so every limb is below 2^26 except possibly
     * h4 when h >= 2^130. */
    c = h1 >> 26; h1 &= M26; h2 += c;
    c = h2 >> 26; h2 &= M26; h3 += c;
    c = h3 >> 26; h3 &= M26; h4 += c;
    c = h4 >> 26; h4 &= M26; h0 += c * 5U;
    c = h0 >> 26; h0 &= M26; h1 += c;
    c = h1 >> 26; h1 &= M26; h2 += c;
    c = h2 >> 26; h2 &= M26; h3 += c;
    c = h3 >> 26; h3 &= M26; h4 += c;

    /* g = h + 5 - 2^130; use g when it is non-negative (h >= p). */
    uint32_t g0 = h0 + 5U;  c = g0 >> 26; g0 &= M26;
    uint32_t g1 = h1 + c;   c = g1 >> 26; g1 &= M26;
    uint32_t g2 = h2 + c;   c = g2 >> 26; g2 &= M26;
    uint32_t g3 = h3 + c;   c = g3 >> 26; g3 &= M26;
    uint32_t g4 = h4 + c - (1U << 26);
    const uint32_t use_g = (g4 >> 31) - 1U; /* all ones when g4 >= 0 */
    h0 = (h0 & ~use_g) | (g0 & use_g);
    h1 = (h1 & ~use_g) | (g1 & use_g);
    h2 = (h2 & ~use_g) | (g2 & use_g);
    h3 = (h3 & ~use_g) | (g3 & use_g);
    h4 = (h4 & ~use_g) | (g4 & use_g);

    /* tag = (h + s) mod 2^128 */
    const uint32_t w0 = h0 | (h1 << 26);
    const uint32_t w1 = (h1 >> 6) | (h2 << 20);
    const uint32_t w2 = (h2 >> 12) | (h3 << 14);
    const uint32_t w3 = (h3 >> 18) | (h4 << 8);
    uint64_t f;
    f = (uint64_t)w0 + ctx->pad[0];             st32le(tag, (uint32_t)f);
    f = (uint64_t)w1 + ctx->pad[1] + (f >> 32); st32le(tag + 4, (uint32_t)f);
    f = (uint64_t)w2 + ctx->pad[2] + (f >> 32); st32le(tag + 8, (uint32_t)f);
    f = (uint64_t)w3 + ctx->pad[3] + (f >> 32); st32le(tag + 12, (uint32_t)f);

    sshc_wipe(ctx, sizeof(*ctx));
}
