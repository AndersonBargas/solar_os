#include "sshc_rsa.h"

/* RSASSA-PKCS1-v1_5 verification (RFC 8017 sections 8.2.2 and 9.2).
 *
 * Numbers are little-endian arrays of 32-bit limbs, at most
 * SSHC_RSA_LIMBS_MAX long; "limbs" is the modulus length in limbs and every
 * number in the computation uses that same length. Montgomery arithmetic
 * uses R = 2^(32 * limbs). Every input is public, so the code is free to
 * branch on data; correctness and strict validation are what matter.
 *
 * Stack: the verify frame holds four numbers (n, the accumulator, the base
 * and the Montgomery product, limbs + 1 words), 4 * 129 * 4 = 2064 bytes
 * at 4096 bits, plus a few scalars. The helpers it calls keep only scalars. */

#define SSHC_RSA_LIMBS_MAX (SSHC_RSA_MAX_BITS / 32U)

static const uint8_t DIGEST_INFO_SHA256[19] = {
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
};

static const uint8_t DIGEST_INFO_SHA512[19] = {
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
};

static const uint8_t *strip_zeros(const uint8_t *bytes, size_t *size)
{
    while (*size && bytes[0] == 0) { bytes++; (*size)--; }
    return bytes;
}

/* Big-endian bytes (size <= 4 * limbs) into little-endian limbs, zero-padded. */
static void load_number(uint32_t *x, size_t limbs, const uint8_t *bytes, size_t size)
{
    memset(x, 0, limbs * sizeof(uint32_t));
    for (size_t i = 0; i < size; i++) {
        const size_t pos = size - 1U - i; /* Byte significance, 0 = least. */
        x[pos / 4U] |= (uint32_t)bytes[i] << (8U * (pos % 4U));
    }
}

/* Returns -1, 0 or 1 as a <, ==, > b. */
static int compare(const uint32_t *a, const uint32_t *b, size_t limbs)
{
    for (size_t i = limbs; i-- > 0;) {
        if (a[i] != b[i]) return a[i] > b[i] ? 1 : -1;
    }
    return 0;
}

/* x -= n, modulo 2^(32 * limbs). */
static void subtract(uint32_t *x, const uint32_t *n, size_t limbs)
{
    uint32_t borrow = 0;
    for (size_t i = 0; i < limbs; i++) {
        const uint64_t d = (uint64_t)x[i] - n[i] - borrow;
        x[i] = (uint32_t)d;
        borrow = (uint32_t)(d >> 63);
    }
}

/* x = 2x mod n, for x < n. */
static void mod_double(uint32_t *x, const uint32_t *n, size_t limbs)
{
    uint32_t carry = 0;
    for (size_t i = 0; i < limbs; i++) {
        const uint32_t top = x[i] >> 31;
        x[i] = (x[i] << 1) | carry;
        carry = top;
    }
    /* 2x < 2n: one subtraction suffices; with a carry out the borrow of
     * the subtraction cancels it. */
    if (carry || compare(x, n, limbs) >= 0) subtract(x, n, limbs);
}

/* -n^-1 mod 2^32 for odd n0, by Newton iteration (each step doubles the
 * number of correct low bits; n0 * n0 = 1 mod 8 gives three to start). */
static uint32_t mont_n0(uint32_t n0)
{
    uint32_t x = n0;
    for (unsigned i = 0; i < 4; i++) x *= 2U - n0 * x;
    return 0U - x;
}

/* r = a * b / R mod n, fully reduced, for a, b < n (CIOS with the
 * multiplication and reduction passes fused into one inner loop).
 * r has limbs + 1 words and must not overlap a, b or n; a and b may be the
 * same array (squaring). */
static void mont_mul(uint32_t *r, const uint32_t *a, const uint32_t *b,
                     const uint32_t *n, uint32_t n0, size_t limbs)
{
    memset(r, 0, (limbs + 1U) * sizeof(uint32_t));
    for (size_t i = 0; i < limbs; i++) {
        const uint32_t bi = b[i];
        uint64_t p = (uint64_t)a[0] * bi + r[0];
        const uint32_t m = (uint32_t)p * n0;
        uint64_t q = (uint64_t)m * n[0] + (uint32_t)p; /* Low word is zero. */
        uint64_t c1 = p >> 32, c2 = q >> 32;
        for (size_t j = 1; j < limbs; j++) {
            p = (uint64_t)a[j] * bi + r[j] + c1;
            c1 = p >> 32;
            q = (uint64_t)m * n[j] + (uint32_t)p + c2;
            c2 = q >> 32;
            r[j - 1U] = (uint32_t)q;
        }
        p = (uint64_t)r[limbs] + c1 + c2;
        r[limbs - 1U] = (uint32_t)p;
        r[limbs] = (uint32_t)(p >> 32);
    }
    /* r < 2n here; r[limbs] is the bit above the top limb. */
    if (r[limbs] || compare(r, n, limbs) >= 0) subtract(r, n, limbs);
}

/* Expected EMSA-PKCS1-v1_5 byte at index i (0 = most significant) of a
 * k-byte block: 00 01 FF..FF 00 DigestInfo digest. */
static uint8_t expected_byte(size_t i, size_t k, const uint8_t *info,
                             const uint8_t *digest, size_t digest_size)
{
    const size_t t_start = k - (sizeof(DIGEST_INFO_SHA256) + digest_size);
    if (i == 0) return 0x00;
    if (i == 1) return 0x01;
    if (i < t_start - 1U) return 0xff;
    if (i == t_start - 1U) return 0x00;
    i -= t_start;
    return i < sizeof(DIGEST_INFO_SHA256) ? info[i] : digest[i - sizeof(DIGEST_INFO_SHA256)];
}

bool sshc_rsa_verify_pkcs1(const uint8_t *modulus, size_t modulus_size,
                           const uint8_t *exponent, size_t exponent_size,
                           sshc_rsa_hash_t hash, const uint8_t *digest,
                           const uint8_t *signature, size_t signature_size)
{
    if (!modulus || !exponent || !digest || !signature) return false;

    const uint8_t *info;
    size_t digest_size;
    if (hash == SSHC_RSA_SHA256) { info = DIGEST_INFO_SHA256; digest_size = 32; }
    else if (hash == SSHC_RSA_SHA512) { info = DIGEST_INFO_SHA512; digest_size = 64; }
    else return false;

    modulus = strip_zeros(modulus, &modulus_size);
    exponent = strip_zeros(exponent, &exponent_size);
    signature = strip_zeros(signature, &signature_size);

    /* Modulus: bit length within bounds, odd. */
    if (modulus_size == 0 || modulus_size > SSHC_RSA_MAX_BITS / 8U) return false;
    size_t bits = 8U * (modulus_size - 1U);
    for (uint8_t top = modulus[0]; top; top >>= 1) bits++;
    if (bits < SSHC_RSA_MIN_BITS || bits > SSHC_RSA_MAX_BITS) return false;
    if ((modulus[modulus_size - 1U] & 1U) == 0) return false;

    /* Exponent: at most 32 bits, odd, at least 3. */
    if (exponent_size == 0 || exponent_size > 4) return false;
    uint32_t e = 0;
    for (size_t i = 0; i < exponent_size; i++) e = (e << 8) | exponent[i];
    if ((e & 1U) == 0 || e < 3U) return false;

    /* Signature: nonzero (zero can never verify), no longer than k bytes. */
    const size_t k = modulus_size;
    if (signature_size == 0 || signature_size > k) return false;
    if (k < 11U + sizeof(DIGEST_INFO_SHA256) + digest_size) return false; /* Unreachable at >= 2048 bits. */

    const size_t limbs = (k + 3U) / 4U;
    uint32_t n[SSHC_RSA_LIMBS_MAX], acc[SSHC_RSA_LIMBS_MAX], base[SSHC_RSA_LIMBS_MAX];
    uint32_t t[SSHC_RSA_LIMBS_MAX + 1U];

    load_number(n, limbs, modulus, modulus_size);
    load_number(acc, limbs, signature, signature_size);
    if (compare(acc, n, limbs) >= 0) return false;
    const uint32_t n0 = mont_n0(n[0]);

    /* base = R mod n: 2^(bits-1) is already below n (n is odd and has that
     * bit set), then double up to 2^(32 * limbs). */
    memset(base, 0, limbs * sizeof(uint32_t));
    base[(bits - 1U) / 32U] = 1U << ((bits - 1U) % 32U);
    for (size_t i = bits - 1U; i < 32U * limbs; i++) mod_double(base, n, limbs);

    /* base = R^2 mod n: base holds the Montgomery form of 1; raise 2 to
     * E = 32 * limbs in the Montgomery domain, where multiplying by 2 is a
     * modular doubling. The result is Mont(2^E) = 2^E * R = R^2 mod n. */
    const uint32_t big_e = 32U * (uint32_t)limbs;
    for (int bit = 12; bit >= 0; bit--) { /* big_e <= 4096 < 2^13 */
        mont_mul(t, base, base, n, n0, limbs);
        memcpy(base, t, limbs * sizeof(uint32_t));
        if ((big_e >> bit) & 1U) mod_double(base, n, limbs);
    }

    /* base = s * R mod n (Montgomery form of the signature). */
    mont_mul(t, acc, base, n, n0, limbs);
    memcpy(base, t, limbs * sizeof(uint32_t));

    /* acc = base^e, left to right; e >= 3 so the top bit is not bit 0. */
    int top = 31;
    while (((e >> top) & 1U) == 0) top--;
    memcpy(acc, base, limbs * sizeof(uint32_t));
    for (int bit = top - 1; bit >= 0; bit--) {
        mont_mul(t, acc, acc, n, n0, limbs);
        memcpy(acc, t, limbs * sizeof(uint32_t));
        if ((e >> bit) & 1U) {
            mont_mul(t, acc, base, n, n0, limbs);
            memcpy(acc, t, limbs * sizeof(uint32_t));
        }
    }

    /* Leave the Montgomery domain: t = acc * 1 / R = s^e mod n. */
    memset(base, 0, limbs * sizeof(uint32_t));
    base[0] = 1;
    mont_mul(t, acc, base, n, n0, limbs);

    /* Compare all k bytes of m against the canonical encoding, streaming.
     * m < n < 2^(8k), so the limb bytes above k are zero. */
    uint32_t diff = 0;
    for (size_t i = 0; i < k; i++) {
        const size_t pos = k - 1U - i;
        const uint8_t got = (uint8_t)(t[pos / 4U] >> (8U * (pos % 4U)));
        diff |= (uint32_t)(got ^ expected_byte(i, k, info, digest, digest_size));
    }
    return diff == 0;
}
