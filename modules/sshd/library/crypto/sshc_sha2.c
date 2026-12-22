#include "sshc_sha2.h"

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

static void sha256_block(uint32_t state[8], const uint8_t block[64])
{
    uint32_t w[16], s[8];
    memcpy(s, state, sizeof(s));
    for (unsigned i = 0; i < 64; i++) {
        uint32_t wi;
        if (i < 16) {
            wi = w[i] = sshc_load32_be(block + 4U * i);
        } else {
            const uint32_t w15 = w[(i + 1) & 15], w2 = w[(i + 14) & 15];
            const uint32_t s0 = ROR32(w15, 7) ^ ROR32(w15, 18) ^ (w15 >> 3);
            const uint32_t s1 = ROR32(w2, 17) ^ ROR32(w2, 19) ^ (w2 >> 10);
            wi = w[i & 15] = w[i & 15] + s0 + w[(i + 9) & 15] + s1;
        }
        const uint32_t e = s[4], a = s[0];
        const uint32_t t1 = s[7] + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) +
            ((e & s[5]) ^ (~e & s[6])) + K256[i] + wi;
        const uint32_t t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) +
            ((a & s[1]) ^ (a & s[2]) ^ (s[1] & s[2]));
        s[7] = s[6]; s[6] = s[5]; s[5] = s[4]; s[4] = s[3] + t1;
        s[3] = s[2]; s[2] = s[1]; s[1] = s[0]; s[0] = t1 + t2;
    }
    for (unsigned i = 0; i < 8; i++) state[i] += s[i];
}

/* SHA-512 hashes secrets (the Ed25519 nonce, HMAC keys). The Xtensa compiler
 * turns the carry of a plain 64-bit addition into a conditional branch, which
 * would make the running time depend on the data, so sums are spelled out in
 * 32-bit halves, where the carry is a set-on-less-than instruction. */
static inline uint64_t add64(uint64_t a, uint64_t b)
{
    const uint32_t low = (uint32_t)a + (uint32_t)b;
    const uint32_t high = (uint32_t)(a >> 32) + (uint32_t)(b >> 32) + (low < (uint32_t)b);
    return (uint64_t)high << 32 | low;
}

static void sha512_block(uint64_t state[8], const uint8_t block[128])
{
    uint64_t w[16], s[8];
    memcpy(s, state, sizeof(s));
    for (unsigned i = 0; i < 80; i++) {
        uint64_t wi;
        if (i < 16) {
            wi = w[i] = sshc_load64_be(block + 8U * i);
        } else {
            const uint64_t w15 = w[(i + 1) & 15], w2 = w[(i + 14) & 15];
            const uint64_t s0 = ROR64(w15, 1) ^ ROR64(w15, 8) ^ (w15 >> 7);
            const uint64_t s1 = ROR64(w2, 19) ^ ROR64(w2, 61) ^ (w2 >> 6);
            wi = w[i & 15] = add64(add64(w[i & 15], s0), add64(w[(i + 9) & 15], s1));
        }
        const uint64_t e = s[4], a = s[0];
        const uint64_t t1 = add64(add64(add64(s[7], ROR64(e, 14) ^ ROR64(e, 18) ^ ROR64(e, 41)),
                                        add64((e & s[5]) ^ (~e & s[6]), K512[i])), wi);
        const uint64_t t2 = add64(ROR64(a, 28) ^ ROR64(a, 34) ^ ROR64(a, 39),
                                  (a & s[1]) ^ (a & s[2]) ^ (s[1] & s[2]));
        s[7] = s[6]; s[6] = s[5]; s[5] = s[4]; s[4] = add64(s[3], t1);
        s[3] = s[2]; s[2] = s[1]; s[1] = s[0]; s[0] = add64(t1, t2);
    }
    for (unsigned i = 0; i < 8; i++) state[i] = add64(state[i], s[i]);
}

void sshc_sha256_init(sshc_sha256_t *ctx)
{
    static const uint32_t initial[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    };
    memcpy(ctx->state, initial, sizeof(initial));
    ctx->bytes = 0;
}

void sshc_sha256_update(sshc_sha256_t *ctx, const void *data, size_t size)
{
    const uint8_t *bytes = (const uint8_t *)data;
    size_t fill = (size_t)(ctx->bytes & 63U);
    ctx->bytes += size;
    if (fill) {
        size_t take = 64U - fill;
        if (take > size) take = size;
        memcpy(ctx->block + fill, bytes, take);
        bytes += take; size -= take; fill += take;
        if (fill < 64U) return;
        sha256_block(ctx->state, ctx->block);
    }
    for (; size >= 64U; bytes += 64, size -= 64U) sha256_block(ctx->state, bytes);
    if (size) memcpy(ctx->block, bytes, size);
}

void sshc_sha256_final(sshc_sha256_t *ctx, uint8_t digest[SSHC_SHA256_SIZE])
{
    const uint64_t bits = ctx->bytes << 3;
    size_t fill = (size_t)(ctx->bytes & 63U);
    ctx->block[fill++] = 0x80;
    if (fill > 56U) {
        memset(ctx->block + fill, 0, 64U - fill);
        sha256_block(ctx->state, ctx->block);
        fill = 0;
    }
    memset(ctx->block + fill, 0, 56U - fill);
    sshc_store64_be(ctx->block + 56, bits);
    sha256_block(ctx->state, ctx->block);
    for (unsigned i = 0; i < 8; i++) sshc_store32_be(digest + 4U * i, ctx->state[i]);
    sshc_wipe(ctx, sizeof(*ctx));
}

void sshc_sha256(const void *data, size_t size, uint8_t digest[SSHC_SHA256_SIZE])
{
    sshc_sha256_t ctx;
    sshc_sha256_init(&ctx);
    sshc_sha256_update(&ctx, data, size);
    sshc_sha256_final(&ctx, digest);
}

void sshc_sha512_init(sshc_sha512_t *ctx)
{
    static const uint64_t initial[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
    };
    memcpy(ctx->state, initial, sizeof(initial));
    ctx->bytes = 0;
}

void sshc_sha512_update(sshc_sha512_t *ctx, const void *data, size_t size)
{
    const uint8_t *bytes = (const uint8_t *)data;
    size_t fill = (size_t)(ctx->bytes & 127U);
    ctx->bytes += size;
    if (fill) {
        size_t take = 128U - fill;
        if (take > size) take = size;
        memcpy(ctx->block + fill, bytes, take);
        bytes += take; size -= take; fill += take;
        if (fill < 128U) return;
        sha512_block(ctx->state, ctx->block);
    }
    for (; size >= 128U; bytes += 128, size -= 128U) sha512_block(ctx->state, bytes);
    if (size) memcpy(ctx->block, bytes, size);
}

void sshc_sha512_final(sshc_sha512_t *ctx, uint8_t digest[SSHC_SHA512_SIZE])
{
    const uint64_t bits = ctx->bytes << 3, high = ctx->bytes >> 61;
    size_t fill = (size_t)(ctx->bytes & 127U);
    ctx->block[fill++] = 0x80;
    if (fill > 112U) {
        memset(ctx->block + fill, 0, 128U - fill);
        sha512_block(ctx->state, ctx->block);
        fill = 0;
    }
    memset(ctx->block + fill, 0, 112U - fill);
    sshc_store64_be(ctx->block + 112, high);
    sshc_store64_be(ctx->block + 120, bits);
    sha512_block(ctx->state, ctx->block);
    for (unsigned i = 0; i < 8; i++) sshc_store64_be(digest + 8U * i, ctx->state[i]);
    sshc_wipe(ctx, sizeof(*ctx));
}

void sshc_sha512(const void *data, size_t size, uint8_t digest[SSHC_SHA512_SIZE])
{
    sshc_sha512_t ctx;
    sshc_sha512_init(&ctx);
    sshc_sha512_update(&ctx, data, size);
    sshc_sha512_final(&ctx, digest);
}

void sshc_hmac_sha256_init(sshc_hmac_sha256_t *ctx, const void *key, size_t key_size)
{
    uint8_t pad[64], digest[SSHC_SHA256_SIZE];
    memset(pad, 0, sizeof(pad));
    if (key_size > sizeof(pad)) {
        sshc_sha256(key, key_size, digest);
        memcpy(pad, digest, sizeof(digest));
    } else if (key_size) {
        memcpy(pad, key, key_size);
    }
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] ^= 0x36;
    sshc_sha256_init(&ctx->inner);
    sshc_sha256_update(&ctx->inner, pad, sizeof(pad));
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] ^= 0x36 ^ 0x5c;
    sshc_sha256_init(&ctx->outer);
    sshc_sha256_update(&ctx->outer, pad, sizeof(pad));
    ctx->work = ctx->inner;
    sshc_wipe(pad, sizeof(pad));
    sshc_wipe(digest, sizeof(digest));
}

void sshc_hmac_sha256_start(sshc_hmac_sha256_t *ctx)
{
    ctx->work = ctx->inner;
}

void sshc_hmac_sha256_update(sshc_hmac_sha256_t *ctx, const void *data, size_t size)
{
    sshc_sha256_update(&ctx->work, data, size);
}

void sshc_hmac_sha256_final(sshc_hmac_sha256_t *ctx, uint8_t mac[SSHC_SHA256_SIZE])
{
    uint8_t digest[SSHC_SHA256_SIZE];
    sshc_sha256_final(&ctx->work, digest);
    ctx->work = ctx->outer;
    sshc_sha256_update(&ctx->work, digest, sizeof(digest));
    sshc_sha256_final(&ctx->work, mac);
    sshc_wipe(digest, sizeof(digest));
}

void sshc_hmac_sha512_init(sshc_hmac_sha512_t *ctx, const void *key, size_t key_size)
{
    uint8_t pad[128], digest[SSHC_SHA512_SIZE];
    memset(pad, 0, sizeof(pad));
    if (key_size > sizeof(pad)) {
        sshc_sha512(key, key_size, digest);
        memcpy(pad, digest, sizeof(digest));
    } else if (key_size) {
        memcpy(pad, key, key_size);
    }
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] ^= 0x36;
    sshc_sha512_init(&ctx->inner);
    sshc_sha512_update(&ctx->inner, pad, sizeof(pad));
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] ^= 0x36 ^ 0x5c;
    sshc_sha512_init(&ctx->outer);
    sshc_sha512_update(&ctx->outer, pad, sizeof(pad));
    ctx->work = ctx->inner;
    sshc_wipe(pad, sizeof(pad));
    sshc_wipe(digest, sizeof(digest));
}

void sshc_hmac_sha512_start(sshc_hmac_sha512_t *ctx)
{
    ctx->work = ctx->inner;
}

void sshc_hmac_sha512_update(sshc_hmac_sha512_t *ctx, const void *data, size_t size)
{
    sshc_sha512_update(&ctx->work, data, size);
}

void sshc_hmac_sha512_final(sshc_hmac_sha512_t *ctx, uint8_t mac[SSHC_SHA512_SIZE])
{
    uint8_t digest[SSHC_SHA512_SIZE];
    sshc_sha512_final(&ctx->work, digest);
    ctx->work = ctx->outer;
    sshc_sha512_update(&ctx->work, digest, sizeof(digest));
    sshc_sha512_final(&ctx->work, mac);
    sshc_wipe(digest, sizeof(digest));
}
