/* Host tests for sshc_25519.c.
 *
 *   test_25519                 run every vector group (exit status 1 on failure)
 *   SSHC_TEST_MILLION=1 ...    also run the 1,000,000-iteration RFC 7748 test
 *   test_25519 batch           read commands from stdin, one per line, answer on stdout:
 *                                edpub <seed>            -> <public>
 *                                sign <seed> <msg>       -> <public> <signature>
 *                                verify <pub> <msg> <sig>-> ok | fail
 *                                xpub <secret>           -> <public>
 *                                x25519 <secret> <peer>  -> <shared> | zero
 *                              (hex fields; "-" stands for an empty message)
 *   test_25519 <command...>    one batch command given as arguments
 *   test_25519 bench           rough timings
 *
 * diff_25519.py drives the batch mode against OpenSSL and Wycheproof. */
#include "test_util.h"
#include <time.h>
#include "sshc_25519.h"
#include "sshc_25519_tables.h"
#include "sshc_sha2.h"

/* ---- Independent arithmetic modulo p = 2^255 - 19 ---------------------
 * Deliberately naive and unrelated to the code under test: eight 32-bit
 * words, always fully reduced, affine Edwards addition with an inversion
 * per coordinate. Used to re-derive the constants and the base table. */

typedef struct { uint32_t w[8]; } bn;

static const bn BN_P = { { 0xffffffedU, 0xffffffffU, 0xffffffffU, 0xffffffffU,
                           0xffffffffU, 0xffffffffU, 0xffffffffU, 0x7fffffffU } };

static int bn_cmp(const bn *a, const bn *b)
{
    for (int i = 7; i >= 0; i--) if (a->w[i] != b->w[i]) return a->w[i] < b->w[i] ? -1 : 1;
    return 0;
}

/* r = t mod p for an n-word value, n <= 16, using 2^256 = 38 (mod p). */
static void bn_reduce(bn *r, const uint32_t *t, unsigned n)
{
    uint32_t lo[9];
    uint64_t carry = 0;
    for (unsigned i = 0; i < 8; i++) {
        carry += t[i];
        if (i + 8 < n) carry += (uint64_t)38 * t[i + 8];
        lo[i] = (uint32_t)carry; carry >>= 32;
    }
    lo[8] = (uint32_t)carry;
    while (lo[8]) {
        carry = (uint64_t)38 * lo[8];
        lo[8] = 0;
        for (unsigned i = 0; i < 9; i++) { carry += lo[i]; lo[i] = (uint32_t)carry; carry >>= 32; }
    }
    memcpy(r->w, lo, sizeof(r->w));
    while (bn_cmp(r, &BN_P) >= 0) {
        uint64_t borrow = 0;
        for (unsigned i = 0; i < 8; i++) {
            const uint64_t d = (uint64_t)r->w[i] - BN_P.w[i] - borrow;
            r->w[i] = (uint32_t)d; borrow = d >> 63;
        }
    }
}

static bn bn_small(uint32_t v) { bn r; memset(&r, 0, sizeof(r)); r.w[0] = v; return r; }

static bn bn_add(const bn *a, const bn *b)
{
    uint32_t t[9]; uint64_t carry = 0; bn r;
    for (unsigned i = 0; i < 8; i++) { carry += (uint64_t)a->w[i] + b->w[i]; t[i] = (uint32_t)carry; carry >>= 32; }
    t[8] = (uint32_t)carry;
    bn_reduce(&r, t, 9);
    return r;
}

static bn bn_neg(const bn *a)
{
    uint32_t t[8]; uint64_t borrow = 0; bn r;
    for (unsigned i = 0; i < 8; i++) {
        const uint64_t d = (uint64_t)BN_P.w[i] - a->w[i] - borrow;
        t[i] = (uint32_t)d; borrow = d >> 63;
    }
    bn_reduce(&r, t, 8);
    return r;
}

static bn bn_sub(const bn *a, const bn *b) { const bn n = bn_neg(b); return bn_add(a, &n); }

static bn bn_mul(const bn *a, const bn *b)
{
    uint32_t t[16]; bn r;
    memset(t, 0, sizeof(t));
    for (unsigned i = 0; i < 8; i++) {
        uint64_t carry = 0;
        for (unsigned j = 0; j < 8; j++) {
            carry += (uint64_t)a->w[i] * b->w[j] + t[i + j];
            t[i + j] = (uint32_t)carry; carry >>= 32;
        }
        t[i + 8] = (uint32_t)carry;
    }
    bn_reduce(&r, t, 16);
    return r;
}

/* base^exponent; the exponent is a plain 256-bit integer. */
static bn bn_pow(const bn *base, const bn *exponent)
{
    bn r = bn_small(1);
    for (int i = 255; i >= 0; i--) {
        r = bn_mul(&r, &r);
        if ((exponent->w[i >> 5] >> (i & 31)) & 1U) r = bn_mul(&r, base);
    }
    return r;
}

static bn bn_inv(const bn *a)
{
    bn e = BN_P;
    e.w[0] -= 2;
    return bn_pow(a, &e);
}

static void bn_bytes(uint8_t out[32], const bn *a)
{
    for (unsigned i = 0; i < 32; i++) out[i] = (uint8_t)(a->w[i >> 2] >> (8U * (i & 3U)));
}

/* Value of ten signed limbs with weights 2^ceil(25.5 i). */
static bn bn_from_limbs(const int32_t limbs[10])
{
    bn r = bn_small(0);
    unsigned offset = 0;
    for (unsigned i = 0; i < 10; i++) {
        bn weight = bn_small(0), term;
        weight.w[offset >> 5] = 1U << (offset & 31U);
        term = bn_small((uint32_t)(limbs[i] < 0 ? -limbs[i] : limbs[i]));
        term = bn_mul(&term, &weight);
        r = limbs[i] < 0 ? bn_sub(&r, &term) : bn_add(&r, &term);
        offset += 26U - (i & 1U);
    }
    return r;
}

typedef struct { bn x, y; } point;

static bn curve_d(void)
{
    const bn num = bn_small(121665), den = bn_small(121666);
    const bn inv = bn_inv(&den), q = bn_mul(&num, &inv);
    return bn_neg(&q);
}

/* Affine addition on -x^2 + y^2 = 1 + d x^2 y^2. */
static point point_add(const point *p, const point *q, const bn *d)
{
    const bn one = bn_small(1);
    const bn x1y2 = bn_mul(&p->x, &q->y), x2y1 = bn_mul(&q->x, &p->y);
    const bn y1y2 = bn_mul(&p->y, &q->y), x1x2 = bn_mul(&p->x, &q->x);
    bn t = bn_mul(&x1x2, &y1y2);
    t = bn_mul(&t, d);
    bn nx = bn_add(&x1y2, &x2y1), ny = bn_add(&y1y2, &x1x2);
    bn dx = bn_add(&one, &t), dy = bn_sub(&one, &t);
    dx = bn_inv(&dx); dy = bn_inv(&dy);
    point r;
    r.x = bn_mul(&nx, &dx);
    r.y = bn_mul(&ny, &dy);
    return r;
}

static void check_bn(const char *name, const bn *actual, const bn *expected)
{
    uint8_t a[32], e[32];
    bn_bytes(a, actual); bn_bytes(e, expected);
    test_check_bytes(name, a, e, 32);
}

static void constants_and_table(void)
{
    const bn one = bn_small(1), two = bn_small(2), zero = bn_small(0);
    const bn d = curve_d();

    /* d, 2d, sqrt(-1). */
    bn v = bn_from_limbs(SSHC_25519_D);
    check_bn("constant d", &v, &d);
    bn d2 = bn_add(&d, &d);
    v = bn_from_limbs(SSHC_25519_D2);
    check_bn("constant 2d", &v, &d2);
    bn e = BN_P;                                /* (p - 1) / 4 */
    e.w[0] -= 1;
    for (unsigned i = 0; i < 8; i++) e.w[i] = (e.w[i] >> 2) | (i < 7 ? e.w[i + 1] << 30 : 0);
    const bn root = bn_pow(&two, &e);
    v = bn_from_limbs(SSHC_25519_SQRTM1);
    check_bn("constant sqrt(-1)", &v, &root);
    v = bn_mul(&v, &v);
    v = bn_add(&v, &one);
    check_bn("sqrt(-1)^2 + 1", &v, &zero);
    for (unsigned i = 0; i < 10; i++) {
        const int32_t bound = (i & 1U) ? (1 << 24) : (1 << 25);
        TEST_CHECK(SSHC_25519_D[i] >= -bound && SSHC_25519_D[i] <= bound);
        TEST_CHECK(SSHC_25519_D2[i] >= -bound && SSHC_25519_D2[i] <= bound);
        TEST_CHECK(SSHC_25519_SQRTM1[i] >= -bound && SSHC_25519_SQRTM1[i] <= bound);
    }

    /* Group order, as RFC 8032 writes it. */
    uint8_t order[32];
    for (unsigned i = 0; i < 32; i++) order[i] = (uint8_t)(SSHC_25519_L[i >> 2] >> (8U * (i & 3U)));
    test_check_hex("constant L", order, "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", 32);

    /* Base point: entry [0][0], y = 4/5, x even, on the curve. */
    const bn ypx = bn_from_limbs(SSHC_25519_BASE[0][0].ypx), ymx = bn_from_limbs(SSHC_25519_BASE[0][0].ymx);
    const bn half = bn_inv(&two);
    point base;
    base.y = bn_add(&ypx, &ymx); base.y = bn_mul(&base.y, &half);
    base.x = bn_sub(&ypx, &ymx); base.x = bn_mul(&base.x, &half);
    const bn five = bn_small(5), four = bn_small(4);
    v = bn_mul(&base.y, &five);
    check_bn("base point y = 4/5", &v, &four);
    TEST_CHECK((base.x.w[0] & 1U) == 0);
    const bn xx = bn_mul(&base.x, &base.x), yy = bn_mul(&base.y, &base.y);
    bn lhs = bn_sub(&yy, &xx), rhs = bn_mul(&xx, &yy);
    rhs = bn_mul(&rhs, &d);
    rhs = bn_add(&rhs, &one);
    check_bn("base point on curve", &lhs, &rhs);
    /* u = (1 + y) / (1 - y) of the base point is the X25519 base point 9. */
    bn den = bn_sub(&one, &base.y), num = bn_add(&one, &base.y);
    den = bn_inv(&den);
    v = bn_mul(&num, &den);
    const bn nine = bn_small(9);
    check_bn("base point maps to u = 9", &v, &nine);

    /* L * B is the neutral element (0, 1), and B is not. */
    point acc = { zero, one };
    for (int i = 255; i >= 0; i--) {
        acc = point_add(&acc, &acc, &d);
        if ((SSHC_25519_L[i >> 5] >> (i & 31)) & 1U) acc = point_add(&acc, &base, &d);
    }
    check_bn("L * B, x", &acc.x, &zero);
    check_bn("L * B, y", &acc.y, &one);
    TEST_CHECK(bn_cmp(&base.x, &zero) != 0);

    /* Every table entry: (j + 1) * 2^(32 i) * B as (y + x, y - x, 2dxy),
     * with limbs inside the range the field code calls reduced. */
    point power = base;
    for (unsigned i = 0; i < 8; i++) {
        point multiple = power;
        for (unsigned j = 0; j < 8; j++) {
            const sshc_25519_affine_t *entry = &SSHC_25519_BASE[i][j];
            char name[40];
            bn t = bn_add(&multiple.y, &multiple.x);
            snprintf(name, sizeof(name), "base table [%u][%u] y+x", i, j);
            v = bn_from_limbs(entry->ypx);
            check_bn(name, &v, &t);
            t = bn_sub(&multiple.y, &multiple.x);
            snprintf(name, sizeof(name), "base table [%u][%u] y-x", i, j);
            v = bn_from_limbs(entry->ymx);
            check_bn(name, &v, &t);
            t = bn_mul(&multiple.x, &multiple.y);
            t = bn_mul(&t, &d2);
            snprintf(name, sizeof(name), "base table [%u][%u] 2dxy", i, j);
            v = bn_from_limbs(entry->t2d);
            check_bn(name, &v, &t);
            for (unsigned n = 0; n < 10; n++) {
                const int32_t bound = (n & 1U) ? (1 << 24) : (1 << 25);
                TEST_CHECK(entry->ypx[n] >= -bound && entry->ypx[n] <= bound);
                TEST_CHECK(entry->ymx[n] >= -bound && entry->ymx[n] <= bound);
                TEST_CHECK(entry->t2d[n] >= -bound && entry->t2d[n] <= bound);
            }
            multiple = point_add(&multiple, &power, &d);
        }
        for (unsigned n = 0; n < 32; n++) power = point_add(&power, &power, &d);
    }
}

/* ---- RFC 7748 --------------------------------------------------------- */

static void x25519_check(const char *name, const char *scalar_hex, const char *u_hex, const char *out_hex)
{
    uint8_t scalar[32], u[32], out[32];
    test_unhex(scalar_hex, scalar, 32); test_unhex(u_hex, u, 32);
    TEST_CHECK(sshc_x25519_shared(out, scalar, u));
    test_check_hex(name, out, out_hex, 32);
}

static void x25519_iterated(unsigned long count, const char *expected)
{
    uint8_t k[32] = { 9 }, u[32] = { 9 }, out[32];
    char name[48];
    for (unsigned long i = 0; i < count; i++) {
        TEST_CHECK(sshc_x25519_shared(out, k, u));
        memcpy(u, k, 32); memcpy(k, out, 32);
    }
    snprintf(name, sizeof(name), "x25519 iterated %lu", count);
    test_check_hex(name, k, expected, 32);
}

static void x25519_vectors(void)
{
    x25519_check("x25519 rfc7748 5.2 #1",
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    x25519_check("x25519 rfc7748 5.2 #2",
        "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
        "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
    x25519_iterated(1, "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
    x25519_iterated(1000, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
    if (getenv("SSHC_TEST_MILLION"))
        x25519_iterated(1000000, "7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424");

    /* Section 6.1. */
    uint8_t a[32], b[32], pa[32], pb[32], k1[32], k2[32];
    test_unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a, 32);
    test_unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", b, 32);
    sshc_x25519_public(pa, a); sshc_x25519_public(pb, b);
    test_check_hex("x25519 alice public", pa, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", 32);
    test_check_hex("x25519 bob public", pb, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", 32);
    TEST_CHECK(sshc_x25519_shared(k1, a, pb)); TEST_CHECK(sshc_x25519_shared(k2, b, pa));
    test_check_hex("x25519 alice shared", k1, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", 32);
    test_check_hex("x25519 bob shared", k2, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", 32);
}

/* Small deterministic generator for the self-consistency loops. */
static uint64_t prng_state = 0x243f6a8885a308d3ULL;
static void prng_fill(uint8_t *out, size_t size)
{
    for (size_t i = 0; i < size; i++) {
        prng_state ^= prng_state << 13; prng_state ^= prng_state >> 7; prng_state ^= prng_state << 17;
        out[i] = (uint8_t)(prng_state >> 32);
    }
}

static void x25519_small_order(void)
{
    /* The points of order 1, 2, 4 and 8 on the curve and its twist, and their
     * non-canonical encodings: every one must give "false" and zeros. */
    static const char *const points[] = {
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    };
    static const uint8_t zero[32] = { 0 };
    for (unsigned i = 0; i < sizeof(points) / sizeof(points[0]); i++) {
        for (unsigned round = 0; round < 4; round++) {
            uint8_t secret[32], peer[32], out[32];
            prng_fill(secret, 32);
            test_unhex(points[i], peer, 32);
            memset(out, 0xa5, 32);
            TEST_CHECK(!sshc_x25519_shared(out, secret, peer));
            test_check_bytes("x25519 small order output", out, zero, 32);
        }
    }
}

static void x25519_consistency(void)
{
    /* The fixed-base path (Edwards table) against the ladder on u = 9, the
     * high bit of the peer value being ignored, and Diffie-Hellman agreement. */
    static const uint8_t nine[32] = { 9 };
    for (unsigned i = 0; i < 300; i++) {
        uint8_t a[32], b[32], pa[32], pb[32], ladder[32], k1[32], k2[32];
        prng_fill(a, 32); prng_fill(b, 32);
        if (i == 0) memset(a, 0, 32);
        if (i == 1) memset(a, 0xff, 32);
        sshc_x25519_public(pa, a); sshc_x25519_public(pb, b);
        TEST_CHECK(sshc_x25519_shared(ladder, a, nine));
        test_check_bytes("x25519 public == ladder(9)", pa, ladder, 32);
        TEST_CHECK(sshc_x25519_shared(k1, a, pb)); TEST_CHECK(sshc_x25519_shared(k2, b, pa));
        test_check_bytes("x25519 agreement", k1, k2, 32);
        pb[31] |= 0x80;
        TEST_CHECK(sshc_x25519_shared(k2, a, pb));
        test_check_bytes("x25519 ignores bit 255", k2, k1, 32);
    }
}

/* ---- RFC 8032 --------------------------------------------------------- */

static void ed25519_check(const char *name, const char *seed_hex, const char *public_hex,
                          const char *message_hex, const char *signature_hex)
{
    uint8_t seed[32], public_key[32], expected_public[32], message[1024], signature[64], expected[64];
    char label[64];
    test_unhex(seed_hex, seed, 32);
    test_unhex(public_hex, expected_public, 32);
    test_unhex(signature_hex, expected, 64);
    const size_t size = test_unhex(message_hex, message, sizeof(message));
    sshc_ed25519_public(public_key, seed);
    snprintf(label, sizeof(label), "ed25519 %s public", name);
    test_check_bytes(label, public_key, expected_public, 32);
    sshc_ed25519_sign(signature, seed, public_key, message, size);
    snprintf(label, sizeof(label), "ed25519 %s signature", name);
    test_check_bytes(label, signature, expected, 64);
    if (!sshc_ed25519_verify(expected, expected_public, message, size)) {
        test_failures++;
        fprintf(stderr, "FAIL ed25519 %s verify\n", name);
    }
}

static const char MESSAGE_1024[] =
        "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1"
        "e355f6c50544e23fb1433ddf73be84d879de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d"
        "658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc1a858efcb8550ee3a5e1998bd177e93a"
        "7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e"
        "06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd75499da96bd68a8a97b928a8bbc10"
        "3b6621fcde2beca1231d206be6cd9ec7aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1"
        "85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2d17ba70eb6248e594e1a2297acbbb39d"
        "502f1a8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270"
        "88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089b"
        "eccf80cfe2df16a2cf65bd92dd597b0707e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba"
        "b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51addd3b75a2b1ae0784504df543af8969b"
        "e3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7"
        "51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb038dda0847dd988d"
        "cda6f3bfd15c4b4c4525004aa06eeff8ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34df"
        "f7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08d78ff4ef5d63653a65040cf9bfd4aca7"
        "984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4"
        "88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac09"
        "43bf6686b64b2579376504ccc493d97e6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5f"
        "b93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b50d334ba77c225bc307ba537152f3f161"
        "0e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d"
        "b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8ca"
        "c60c905c15fc910840b94c00a0b9d0";

static void ed25519_vectors(void)
{
    ed25519_check("TEST 1",
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    ed25519_check("TEST 2",
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    ed25519_check("TEST 3",
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");
    ed25519_check("TEST 1024",
        "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
        "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e", MESSAGE_1024,
        "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350"
        "aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03");
    ed25519_check("TEST SHA(abc)",
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
        "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704");
}

/* S + L, the same scalar modulo L but not canonical. */
static void add_order(uint8_t s[32])
{
    unsigned carry = 0;
    for (unsigned i = 0; i < 32; i++) {
        carry += s[i] + ((SSHC_25519_L[i >> 2] >> (8U * (i & 3U))) & 0xffU);
        s[i] = (uint8_t)carry; carry >>= 8;
    }
    TEST_CHECK(carry == 0);
}

static void ed25519_negative(void)
{
    uint8_t seed[32], public_key[32], message[64], signature[64], bad[64], bad_key[32];
    for (unsigned round = 0; round < 8; round++) {
        prng_fill(seed, 32); prng_fill(message, sizeof(message));
        sshc_ed25519_public(public_key, seed);
        sshc_ed25519_sign(signature, seed, public_key, message, sizeof(message));
        TEST_CHECK(sshc_ed25519_verify(signature, public_key, message, sizeof(message)));

        /* Every single-bit change of the signature and of the public key. */
        for (unsigned bit = 0; bit < 512; bit++) {
            memcpy(bad, signature, 64);
            bad[bit >> 3] ^= (uint8_t)(1U << (bit & 7U));
            TEST_CHECK(!sshc_ed25519_verify(bad, public_key, message, sizeof(message)));
        }
        for (unsigned bit = 0; bit < 256; bit++) {
            memcpy(bad_key, public_key, 32);
            bad_key[bit >> 3] ^= (uint8_t)(1U << (bit & 7U));
            TEST_CHECK(!sshc_ed25519_verify(signature, bad_key, message, sizeof(message)));
        }
        for (unsigned bit = 0; bit < 512; bit += 37) {
            message[bit >> 3] ^= (uint8_t)(1U << (bit & 7U));
            TEST_CHECK(!sshc_ed25519_verify(signature, public_key, message, sizeof(message)));
            message[bit >> 3] ^= (uint8_t)(1U << (bit & 7U));
        }
        TEST_CHECK(!sshc_ed25519_verify(signature, public_key, message, sizeof(message) - 1));

        /* S + L verifies under the group equation but is not canonical. */
        memcpy(bad, signature, 64);
        add_order(bad + 32);
        TEST_CHECK(!sshc_ed25519_verify(bad, public_key, message, sizeof(message)));
    }

    /* S = L itself and S = L - 1 (a canonical scalar, wrong signature). */
    memset(bad, 0, 64);
    bad[0] = 1;                                 /* R = neutral element */
    add_order(bad + 32);
    memset(bad_key, 0, 32); bad_key[0] = 1;     /* A = neutral element */
    TEST_CHECK(!sshc_ed25519_verify(bad, bad_key, "x", 1));

    /* With A the neutral element, (R, S) = (neutral, 0) satisfies S B = R + k A
     * for every message. It must pass (no small-order rejection, like OpenSSH)
     * while the non-canonical spellings of the same A and R must not:
     * y = p + 1, and x = 0 with the sign bit set. */
    memset(bad, 0, 64); bad[0] = 1;
    TEST_CHECK(sshc_ed25519_verify(bad, bad_key, "x", 1));
    uint8_t alias[32];
    test_unhex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", alias, 32);
    TEST_CHECK(!sshc_ed25519_verify(bad, alias, "x", 1));
    memcpy(bad, alias, 32);
    TEST_CHECK(!sshc_ed25519_verify(bad, bad_key, "x", 1));
    memset(bad, 0, 64); bad[0] = 1;
    bad_key[31] = 0x80;
    TEST_CHECK(!sshc_ed25519_verify(bad, bad_key, "x", 1));
    bad_key[31] = 0; bad[31] = 0x80;
    TEST_CHECK(!sshc_ed25519_verify(bad, bad_key, "x", 1));

    /* Small y values as the public key: some have no point on the curve and
     * must fail to decode; for the others k A is not the neutral element, so
     * (neutral, 0) is not their signature either. */
    memset(bad, 0, 64); bad[0] = 1;
    for (unsigned y = 2; y < 34; y++) {
        memset(bad_key, 0, 32); bad_key[0] = (uint8_t)y;
        TEST_CHECK(!sshc_ed25519_verify(bad, bad_key, "x", 1));
    }
}

static void ed25519_roundtrip(void)
{
    /* Random keys, message lengths around the SHA-512 block boundaries, and
     * signing with a message that is not a multiple of anything. */
    static uint8_t message[300];
    for (unsigned i = 0; i < 150; i++) {
        uint8_t seed[32], public_key[32], signature[64], again[64];
        const size_t size = i < 140 ? i : (size_t)(i - 140) * 17 + 140;
        prng_fill(seed, 32); prng_fill(message, sizeof(message));
        if (i == 0) memset(seed, 0, 32);
        if (i == 1) memset(seed, 0xff, 32);
        sshc_ed25519_public(public_key, seed);
        sshc_ed25519_sign(signature, seed, public_key, message, size);
        sshc_ed25519_sign(again, seed, public_key, message, size);
        test_check_bytes("ed25519 deterministic", again, signature, 64);
        TEST_CHECK(sshc_ed25519_verify(signature, public_key, message, size));
        TEST_CHECK((signature[63] & 0xf0U) <= 0x10U);
        message[size / 2] ^= 1;
        TEST_CHECK(size == 0 || !sshc_ed25519_verify(signature, public_key, message, size));
    }
}

/* ---- Command mode ----------------------------------------------------- */

static void print_hex(const uint8_t *data, size_t size)
{
    for (size_t i = 0; i < size; i++) printf("%02x", data[i]);
}

static int field(const char *hex, uint8_t *out, size_t exact, size_t capacity, size_t *size)
{
    size_t n = 0;
    if (strcmp(hex, "-") == 0) hex = "";
    const size_t length = strlen(hex);
    if (length % 2 || length / 2 > capacity) return 0;
    for (; n < length / 2; n++) {
        unsigned value;
        if (sscanf(hex + 2 * n, "%2x", &value) != 1) return 0;
        out[n] = (uint8_t)value;
    }
    if (size) *size = n;
    return exact == 0 || n == exact;
}

#define MESSAGE_LIMIT 16384

static int command(int count, char **word)
{
    static uint8_t message[MESSAGE_LIMIT];
    uint8_t a[32], b[32], out[64];
    size_t size = 0;
    if (count == 2 && !strcmp(word[0], "edpub") && field(word[1], a, 32, 32, NULL)) {
        sshc_ed25519_public(out, a);
        print_hex(out, 32);
    } else if (count == 3 && !strcmp(word[0], "sign") && field(word[1], a, 32, 32, NULL) &&
               field(word[2], message, 0, MESSAGE_LIMIT, &size)) {
        sshc_ed25519_public(b, a);
        sshc_ed25519_sign(out, a, b, message, size);
        print_hex(b, 32); printf(" "); print_hex(out, 64);
    } else if (count == 4 && !strcmp(word[0], "verify") && field(word[1], a, 32, 32, NULL) &&
               field(word[2], message, 0, MESSAGE_LIMIT, &size)) {
        /* A signature of the wrong length is a failed verification, not a usage error. */
        printf(field(word[3], out, 64, 64, NULL) && sshc_ed25519_verify(out, a, message, size) ? "ok" : "fail");
    } else if (count == 2 && !strcmp(word[0], "xpub") && field(word[1], a, 32, 32, NULL)) {
        sshc_x25519_public(out, a);
        print_hex(out, 32);
    } else if (count == 3 && !strcmp(word[0], "x25519") && field(word[1], a, 32, 32, NULL) &&
               field(word[2], b, 32, 32, NULL)) {
        if (sshc_x25519_shared(out, a, b)) print_hex(out, 32);
        else printf("zero");
    } else {
        printf("error");
        printf("\n");
        return 2;
    }
    printf("\n");
    return 0;
}

static int batch(void)
{
    static char line[2 * MESSAGE_LIMIT + 512];
    int status = 0;
    while (fgets(line, sizeof(line), stdin)) {
        char *word[5];
        int count = 0;
        for (char *token = strtok(line, " \r\n"); token && count < 5; token = strtok(NULL, " \r\n")) word[count++] = token;
        if (count == 0) continue;
        if (command(count, word)) status = 2;
        fflush(stdout);
    }
    return status;
}

static double seconds(void) { return (double)clock() / CLOCKS_PER_SEC; }

static int bench(void)
{
    uint8_t seed[32], public_key[32], signature[64], peer[32], shared[32], message[100];
    const unsigned rounds = 2000;
    prng_fill(seed, 32); prng_fill(message, sizeof(message));
    sshc_x25519_public(peer, seed);
    double start = seconds();
    for (unsigned i = 0; i < rounds; i++) { sshc_x25519_public(shared, seed); seed[1] ^= shared[0]; }
    printf("x25519 public  %8.1f us\n", (seconds() - start) * 1e6 / rounds);
    start = seconds();
    for (unsigned i = 0; i < rounds; i++) { (void)sshc_x25519_shared(shared, seed, peer); seed[1] ^= shared[0]; }
    printf("x25519 shared  %8.1f us\n", (seconds() - start) * 1e6 / rounds);
    start = seconds();
    for (unsigned i = 0; i < rounds; i++) { sshc_ed25519_public(public_key, seed); seed[1] ^= public_key[0]; }
    printf("ed25519 public %8.1f us\n", (seconds() - start) * 1e6 / rounds);
    start = seconds();
    for (unsigned i = 0; i < rounds; i++) { sshc_ed25519_sign(signature, seed, public_key, message, sizeof(message)); message[1] ^= signature[0]; }
    printf("ed25519 sign   %8.1f us\n", (seconds() - start) * 1e6 / rounds);
    sshc_ed25519_public(public_key, seed);
    sshc_ed25519_sign(signature, seed, public_key, message, sizeof(message));
    unsigned good = 0;
    start = seconds();
    for (unsigned i = 0; i < rounds; i++) good += sshc_ed25519_verify(signature, public_key, message, sizeof(message));
    printf("ed25519 verify %8.1f us\n", (seconds() - start) * 1e6 / rounds);
    return good == rounds ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "batch")) return batch();
    if (argc == 2 && !strcmp(argv[1], "bench")) return bench();
    if (argc > 1) return command(argc - 1, argv + 1);

    constants_and_table();
    x25519_vectors();
    x25519_small_order();
    x25519_consistency();
    ed25519_vectors();
    ed25519_negative();
    ed25519_roundtrip();
    return test_result("test_25519");
}
