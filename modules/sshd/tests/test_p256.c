/* Host tests for sshc_p256.
 *
 *   test_p256            run the vectors and self-checks
 *   test_p256 batch      answer requests from stdin (driven by diff_p256.py):
 *                          pub <secret>                      -> point | fail
 *                          shared <secret> <point>           -> x | fail
 *                          sign <secret> <digest|->          -> r||s | fail
 *                          verify <r> <s> <point> <digest|-> -> ok | fail
 *   test_p256 bench      time the four public operations
 */
#include "test_util.h"
#include <time.h>
#include "sshc_p256.h"
#include "sshc_p256_internal.h"
#include "sshc_sha2.h"

static const char *const P_HEX = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
static const char *const N_HEX = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
static const char *const GX_HEX = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
static const char *const GY_HEX = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

/* k, X and Y of k * G. Every row was produced by OpenSSL 4.1.1 (`openssl pkey
 * -pubout` on a DER key built from k) and matched against an independent
 * Python implementation; none is typed from memory. k = 1..20, n-20..n-1,
 * 112233445566778899 and 112233445566778899112233445566778899 are scalars
 * from the NIST point multiplication list; the rest are extra edge cases
 * (2^128 - 1, 2^255, (n-1)/2, (n+1)/2). diff_p256.py rechecks them live. */
static const struct { const char *k, *x, *y; } multiples[] = {
    { "0000000000000000000000000000000000000000000000000000000000000001",
      "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
      "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5" },
    { "0000000000000000000000000000000000000000000000000000000000000002",
      "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
      "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1" },
    { "0000000000000000000000000000000000000000000000000000000000000003",
      "5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c",
      "8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032" },
    { "0000000000000000000000000000000000000000000000000000000000000004",
      "e2534a3532d08fbba02dde659ee62bd0031fe2db785596ef509302446b030852",
      "e0f1575a4c633cc719dfee5fda862d764efc96c3f30ee0055c42c23f184ed8c6" },
    { "0000000000000000000000000000000000000000000000000000000000000005",
      "51590b7a515140d2d784c85608668fdfef8c82fd1f5be52421554a0dc3d033ed",
      "e0c17da8904a727d8ae1bf36bf8a79260d012f00d4d80888d1d0bb44fda16da4" },
    { "0000000000000000000000000000000000000000000000000000000000000006",
      "b01a172a76a4602c92d3242cb897dde3024c740debb215b4c6b0aae93c2291a9",
      "e85c10743237dad56fec0e2dfba703791c00f7701c7e16bdfd7c48538fc77fe2" },
    { "0000000000000000000000000000000000000000000000000000000000000007",
      "8e533b6fa0bf7b4625bb30667c01fb607ef9f8b8a80fef5b300628703187b2a3",
      "73eb1dbde03318366d069f83a6f5900053c73633cb041b21c55e1a86c1f400b4" },
    { "0000000000000000000000000000000000000000000000000000000000000008",
      "62d9779dbee9b0534042742d3ab54cadc1d238980fce97dbb4dd9dc1db6fb393",
      "ad5accbd91e9d8244ff15d771167cee0a2ed51f6bbe76a78da540a6a0f09957e" },
    { "0000000000000000000000000000000000000000000000000000000000000009",
      "ea68d7b6fedf0b71878938d51d71f8729e0acb8c2c6df8b3d79e8a4b90949ee0",
      "2a2744c972c9fce787014a964a8ea0c84d714feaa4de823fe85a224a4dd048fa" },
    { "000000000000000000000000000000000000000000000000000000000000000a",
      "cef66d6b2a3a993e591214d1ea223fb545ca6c471c48306e4c36069404c5723f",
      "878662a229aaae906e123cdd9d3b4c10590ded29fe751eeeca34bbaa44af0773" },
    { "000000000000000000000000000000000000000000000000000000000000000b",
      "3ed113b7883b4c590638379db0c21cda16742ed0255048bf433391d374bc21d1",
      "9099209accc4c8a224c843afa4f4c68a090d04da5e9889dae2f8eefce82a3740" },
    { "000000000000000000000000000000000000000000000000000000000000000c",
      "741dd5bda817d95e4626537320e5d55179983028b2f82c99d500c5ee8624e3c4",
      "0770b46a9c385fdc567383554887b1548eeb912c35ba5ca71995ff22cd4481d3" },
    { "000000000000000000000000000000000000000000000000000000000000000d",
      "177c837ae0ac495a61805df2d85ee2fc792e284b65ead58a98e15d9d46072c01",
      "63bb58cd4ebea558a24091adb40f4e7226ee14c3a1fb4df39c43bbe2efc7bfd8" },
    { "000000000000000000000000000000000000000000000000000000000000000e",
      "54e77a001c3862b97a76647f4336df3cf126acbe7a069c5e5709277324d2920b",
      "f599f1bb29f4317542121f8c05a2e7c37171ea77735090081ba7c82f60d0b375" },
    { "000000000000000000000000000000000000000000000000000000000000000f",
      "f0454dc6971abae7adfb378999888265ae03af92de3a0ef163668c63e59b9d5f",
      "b5b93ee3592e2d1f4e6594e51f9643e62a3b21ce75b5fa3f47e59cde0d034f36" },
    { "0000000000000000000000000000000000000000000000000000000000000010",
      "76a94d138a6b41858b821c629836315fcd28392eff6ca038a5eb4787e1277c6e",
      "a985fe61341f260e6cb0a1b5e11e87208599a0040fc78baa0e9ddd724b8c5110" },
    { "0000000000000000000000000000000000000000000000000000000000000011",
      "47776904c0f1cc3a9c0984b66f75301a5fa68678f0d64af8ba1abce34738a73e",
      "aa005ee6b5b957286231856577648e8381b2804428d5733f32f787ff71f1fcdc" },
    { "0000000000000000000000000000000000000000000000000000000000000012",
      "1057e0ab5780f470defc9378d1c7c87437bb4c6f9ea55c63d936266dbd781fda",
      "f6f1645a15cbe5dc9fa9b7dfd96ee5a7dcc11b5c5ef4f1f78d83b3393c6a45a2" },
    { "0000000000000000000000000000000000000000000000000000000000000013",
      "cb6d2861102c0c25ce39b7c17108c507782c452257884895c1fc7b74ab03ed83",
      "58d7614b24d9ef515c35e7100d6d6ce4a496716e30fa3e03e39150752bcecdaa" },
    { "0000000000000000000000000000000000000000000000000000000000000014",
      "83a01a9378395bab9bcd6a0ad03cc56d56e6b19250465a94a234dc4c6b28da9a",
      "76e49b6de2f73234ae6a5eb9d612b75c9f2202bb6923f54ff8240aaa86f640b8" },
    { "000000000000000000000000000000000000000000000000018ebbb95eed0e13",
      "339150844ec15234807fe862a86be77977dbfb3ae3d96f4c22795513aeaab82f",
      "b1c14ddfdc8ec1b2583f51e85a5eb3a155840f2034730e9b5ada38b674336a21" },
    { "0000000000000000000000000000000000159d893d4cdd747246cdca43590e13",
      "1b7e046a076cc25e6d7fa5003f6729f665cc3241b5adab12b498cd32f2803264",
      "bfea79be2b666b073db69a2a241adab0738fe9d2dd28b5604eb8c8cf097c457b" },
    { "00000000000000000000000000000000ffffffffffffffffffffffffffffffff",
      "faa31e824f8143caeb2b0e68deee70bd45dc5b9a78fa0741ee22a6a7b9d0b22f",
      "e6078b5a598df8b65ba3d288e70db604a25d90279d586d11282d704f8bd18f2d" },
    { "8000000000000000000000000000000000000000000000000000000000000000",
      "77b20a912e6b23135066e911891524bc4efe3560e3e92350b52dec8f375f2b54",
      "a3dc291825cea3f7f7b10bfcdd038a72df623da1e850e0f1caa801fcd6cc67ff" },
    { "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8",
      "2afa386b3f2bdcdb83f4d83f8fa3874d7b74dcb454bd644fdd6bf3d1f2da8db6",
      "72184be1caa8563462b536f10852d665ae8a64fdf1eb8d4c946ad589796f729c" },
    { "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a9",
      "2afa386b3f2bdcdb83f4d83f8fa3874d7b74dcb454bd644fdd6bf3d1f2da8db6",
      "8de7b41d3557a9cc9d4ac90ef7ad299a51759b030e1472b36b952a7686908d63" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63253d",
      "83a01a9378395bab9bcd6a0ad03cc56d56e6b19250465a94a234dc4c6b28da9a",
      "891b64911d08cdcc5195a14629ed48a360ddfd4596dc0ab007dbf5557909bf47" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63253e",
      "cb6d2861102c0c25ce39b7c17108c507782c452257884895c1fc7b74ab03ed83",
      "a7289eb3db2610afa3ca18eff292931b5b698e92cf05c1fc1c6eaf8ad4313255" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63253f",
      "1057e0ab5780f470defc9378d1c7c87437bb4c6f9ea55c63d936266dbd781fda",
      "090e9ba4ea341a246056482026911a58233ee4a4a10b0e08727c4cc6c395ba5d" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632540",
      "47776904c0f1cc3a9c0984b66f75301a5fa68678f0d64af8ba1abce34738a73e",
      "55ffa1184a46a8d89dce7a9a889b717c7e4d7fbcd72a8cc0cd0878008e0e0323" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632541",
      "76a94d138a6b41858b821c629836315fcd28392eff6ca038a5eb4787e1277c6e",
      "567a019dcbe0d9f2934f5e4a1ee178df7a665ffcf0387455f162228db473aeef" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632542",
      "f0454dc6971abae7adfb378999888265ae03af92de3a0ef163668c63e59b9d5f",
      "4a46c11ba6d1d2e1b19a6b1ae069bc19d5c4de328a4a05c0b81a6321f2fcb0c9" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632543",
      "54e77a001c3862b97a76647f4336df3cf126acbe7a069c5e5709277324d2920b",
      "0a660e43d60bce8bbdede073fa5d183c8e8e15898caf6ff7e45837d09f2f4c8a" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632544",
      "177c837ae0ac495a61805df2d85ee2fc792e284b65ead58a98e15d9d46072c01",
      "9c44a731b1415aa85dbf6e524bf0b18dd911eb3d5e04b20c63bc441d10384027" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632545",
      "741dd5bda817d95e4626537320e5d55179983028b2f82c99d500c5ee8624e3c4",
      "f88f4b9463c7a024a98c7caab7784eab71146ed4ca45a358e66a00dd32bb7e2c" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632546",
      "3ed113b7883b4c590638379db0c21cda16742ed0255048bf433391d374bc21d1",
      "6f66df64333b375edb37bc505b0b3975f6f2fb26a16776251d07110317d5c8bf" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632547",
      "cef66d6b2a3a993e591214d1ea223fb545ca6c471c48306e4c36069404c5723f",
      "78799d5cd655517091edc32262c4b3efa6f212d7018ae11135cb4455bb50f88c" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632548",
      "ea68d7b6fedf0b71878938d51d71f8729e0acb8c2c6df8b3d79e8a4b90949ee0",
      "d5d8bb358d36031978feb569b5715f37b28eb0165b217dc017a5ddb5b22fb705" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632549",
      "62d9779dbee9b0534042742d3ab54cadc1d238980fce97dbb4dd9dc1db6fb393",
      "52a533416e1627dcb00ea288ee98311f5d12ae0a4418958725abf595f0f66a81" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254a",
      "8e533b6fa0bf7b4625bb30667c01fb607ef9f8b8a80fef5b300628703187b2a3",
      "8c14e2411fcce7ca92f9607c590a6fffac38c9cd34fbe4de3aa1e5793e0bff4b" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254b",
      "b01a172a76a4602c92d3242cb897dde3024c740debb215b4c6b0aae93c2291a9",
      "17a3ef8acdc8252b9013f1d20458fc86e3ff0890e381e9420283b7ac7038801d" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254c",
      "51590b7a515140d2d784c85608668fdfef8c82fd1f5be52421554a0dc3d033ed",
      "1f3e82566fb58d83751e40c9407586d9f2fed1002b27f7772e2f44bb025e925b" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254d",
      "e2534a3532d08fbba02dde659ee62bd0031fe2db785596ef509302446b030852",
      "1f0ea8a4b39cc339e62011a02579d289b103693d0cf11ffaa3bd3dc0e7b12739" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254e",
      "5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c",
      "78cb9bf2b6670082c8b4f931e59b5d1327d54fcac7b047c265864ed85d82afcd" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f",
      "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
      "f888aaee24712fc0d6c26539608bcf244582521ac3167dd661fb4862dd878c2e" },
    { "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
      "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
      "b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a" },
};

static void bytes32(uint8_t out[32], const char *hex)
{
    if (test_unhex(hex, out, 32) != 32) { fprintf(stderr, "bad 32-byte constant\n"); exit(2); }
}

static void make_point(uint8_t out[65], const char *x_hex, const char *y_hex)
{
    out[0] = 0x04;
    bytes32(out + 1, x_hex);
    bytes32(out + 33, y_hex);
}

/* out = a - b for big-endian 32-byte numbers with a >= b. */
static void sub32(uint8_t out[32], const uint8_t a[32], const uint8_t b[32])
{
    int borrow = 0;
    for (int i = 31; i >= 0; i--) {
        const int t = (int)a[i] - b[i] - borrow;
        out[i] = (uint8_t)t;
        borrow = t < 0;
    }
}

static int all_zero(const uint8_t *bytes, size_t size)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < size; i++) acc |= bytes[i];
    return acc == 0;
}

static void curve_constants(void)
{
    uint8_t g[65], one[32] = { 0 }, k[32], p[32], n[32], point[65], expect[65], x[32];
    one[31] = 1;
    bytes32(p, P_HEX); bytes32(n, N_HEX);
    make_point(g, GX_HEX, GY_HEX);

    /* 1 * G is the generator, and the generator passes point validation. */
    TEST_CHECK(sshc_p256_public(point, one));
    test_check_bytes("1*G", point, g, 65);
    TEST_CHECK(sshc_p256_shared(x, one, g));
    test_check_bytes("x(1*G) via ecdh", x, g + 1, 32);

    /* (n - 1) * G = -G, so n * G is the point at infinity. */
    sub32(k, n, one);
    memcpy(expect, g, 65);
    sub32(expect + 33, p, g + 33);
    TEST_CHECK(sshc_p256_public(point, k));
    test_check_bytes("(n-1)*G == -G", point, expect, 65);
    TEST_CHECK(sshc_p256_shared(x, k, g));
    test_check_bytes("x((n-1)*G) via ecdh", x, g + 1, 32);

    /* 0 and n are not secrets. */
    memset(k, 0, 32);
    memset(point, 0xaa, 65);
    TEST_CHECK(!sshc_p256_public(point, k));
    TEST_CHECK(!sshc_p256_public(point, n));
    memset(k, 0xff, 32);
    TEST_CHECK(!sshc_p256_public(point, k));
}

/* Recompute every entry of the fixed-base comb table through the public API. */
static void comb_table(void)
{
    TEST_CHECK(SSHC_P256_COMB_TEETH * SSHC_P256_COMB_SPACING >= 256U);
    TEST_CHECK(SSHC_P256_COMB_ENTRIES == (1U << SSHC_P256_COMB_TEETH) - 1U);
    TEST_CHECK(sizeof(sshc_p256_comb_table) == SSHC_P256_COMB_ENTRIES * 64U);
    for (unsigned t = 1; t <= SSHC_P256_COMB_ENTRIES; t++) {
        uint8_t k[32] = { 0 }, point[65], stored[65];
        char name[32];
        for (unsigned tooth = 0; tooth < SSHC_P256_COMB_TEETH; tooth++) {
            const unsigned bit = tooth * SSHC_P256_COMB_SPACING;
            if ((t >> tooth) & 1U) k[31U - bit / 8U] |= (uint8_t)(1U << (bit % 8U));
        }
        stored[0] = 0x04;
        for (unsigned i = 0; i < 8; i++) {
            sshc_store32_be(stored + 1 + 4U * (7U - i), sshc_p256_comb_table[t - 1U][i]);
            sshc_store32_be(stored + 33 + 4U * (7U - i), sshc_p256_comb_table[t - 1U][8U + i]);
        }
        TEST_CHECK(sshc_p256_public(point, k));
        snprintf(name, sizeof(name), "comb table entry %u", t);
        test_check_bytes(name, point, stored, 65);
    }
}

static void known_multiples(void)
{
    uint8_t g[65];
    make_point(g, GX_HEX, GY_HEX);
    for (size_t i = 0; i < sizeof(multiples) / sizeof(multiples[0]); i++) {
        uint8_t k[32], point[65], expect[65], x[32];
        char name[96];
        bytes32(k, multiples[i].k);
        make_point(expect, multiples[i].x, multiples[i].y);
        snprintf(name, sizeof(name), "k*G fixed base, k=%.64s", multiples[i].k);
        TEST_CHECK(sshc_p256_public(point, k));
        test_check_bytes(name, point, expect, 65);
        /* The same multiple through the variable-base path. */
        snprintf(name, sizeof(name), "k*G variable base, k=%.64s", multiples[i].k);
        TEST_CHECK(sshc_p256_shared(x, k, g));
        test_check_bytes(name, x, expect + 1, 32);
    }
}

/* RFC 6979 appendix A.2.5. */
static void rfc6979(void)
{
    static const struct { const char *message; int sha512; const char *r, *s; } cases[] = {
        { "sample", 0, "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
                       "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8" },
        { "test", 0,   "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367",
                       "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083" },
        { "sample", 1, "8496a60b5e9b47c825488827e0495b0e3fa109ec4568fd3f8d1097678eb97f00",
                       "2362ab1adbe2b8adf9cb9edab740ea6049c028114f2460f96554f61fae3302fe" },
        { "test", 1,   "461d93f31b6540894788fd206c07cfa0cc35f46fa3c91816fff1040ad1581a04",
                       "39af9f15de0db8d97e72719c74820d304ce5226e32dedae67519e840d1194e55" },
    };
    uint8_t secret[32], point[65], expect[65];
    bytes32(secret, "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    make_point(expect, "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
                       "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");
    TEST_CHECK(sshc_p256_public(point, secret));
    test_check_bytes("rfc6979 public key", point, expect, 65);

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t digest[64], r[32], s[32], want_r[32], want_s[32];
        size_t size = 32;
        if (cases[i].sha512) { sshc_sha512(cases[i].message, strlen(cases[i].message), digest); size = 64; }
        else sshc_sha256(cases[i].message, strlen(cases[i].message), digest);
        bytes32(want_r, cases[i].r); bytes32(want_s, cases[i].s);
        /* The RFC's signature verifies, including the truncated SHA-512 digest. */
        TEST_CHECK(sshc_p256_verify(want_r, want_s, expect, digest, size));
        TEST_CHECK(sshc_p256_sign(r, s, secret, digest, size));
        TEST_CHECK(sshc_p256_verify(r, s, expect, digest, size));
        if (!cases[i].sha512) {
            /* Our nonce is always HMAC-SHA-256, so only these reproduce the
             * RFC's r and s; the SHA-512 vectors use an HMAC-SHA-512 nonce. */
            test_check_bytes("rfc6979 r", r, want_r, 32);
            test_check_bytes("rfc6979 s", s, want_s, 32);
        }
    }
}

/* RFC 5903 section 8.1. */
static void rfc5903(void)
{
    uint8_t i[32], r[32], gi[65], gr[65], point[65], z[32], want[32];
    bytes32(i, "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433");
    bytes32(r, "c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53");
    make_point(gi, "dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180",
                   "5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3");
    make_point(gr, "d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63",
                   "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab");
    bytes32(want, "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de");
    TEST_CHECK(sshc_p256_public(point, i));
    test_check_bytes("rfc5903 g^i", point, gi, 65);
    TEST_CHECK(sshc_p256_public(point, r));
    test_check_bytes("rfc5903 g^r", point, gr, 65);
    TEST_CHECK(sshc_p256_shared(z, i, gr));
    test_check_bytes("rfc5903 g^ir (initiator)", z, want, 32);
    TEST_CHECK(sshc_p256_shared(z, r, gi));
    test_check_bytes("rfc5903 g^ir (responder)", z, want, 32);
}

static void verify_negative(void)
{
    uint8_t secret[32], point[65], bad[65], digest[32], r[32], s[32], t[32], n[32], p[32], zero[32] = { 0 };
    bytes32(n, N_HEX); bytes32(p, P_HEX);
    bytes32(secret, "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    sshc_sha256("sample", 6, digest);
    TEST_CHECK(sshc_p256_public(point, secret));
    TEST_CHECK(sshc_p256_sign(r, s, secret, digest, 32));
    TEST_CHECK(sshc_p256_verify(r, s, point, digest, 32));

    /* Every single-bit flip of the digest, r and s is rejected. */
    for (unsigned bit = 0; bit < 256; bit++) {
        const uint8_t mask = (uint8_t)(1U << (bit & 7U));
        digest[bit >> 3] ^= mask;
        TEST_CHECK(!sshc_p256_verify(r, s, point, digest, 32));
        digest[bit >> 3] ^= mask;
        r[bit >> 3] ^= mask;
        TEST_CHECK(!sshc_p256_verify(r, s, point, digest, 32));
        r[bit >> 3] ^= mask;
        s[bit >> 3] ^= mask;
        TEST_CHECK(!sshc_p256_verify(r, s, point, digest, 32));
        s[bit >> 3] ^= mask;
    }
    TEST_CHECK(sshc_p256_verify(r, s, point, digest, 32));

    /* r and s must lie in [1, n - 1]. */
    TEST_CHECK(!sshc_p256_verify(zero, s, point, digest, 32));
    TEST_CHECK(!sshc_p256_verify(r, zero, point, digest, 32));
    TEST_CHECK(!sshc_p256_verify(zero, zero, point, digest, 32));
    TEST_CHECK(!sshc_p256_verify(n, s, point, digest, 32));
    TEST_CHECK(!sshc_p256_verify(r, n, point, digest, 32));
    memset(t, 0xff, 32);
    TEST_CHECK(!sshc_p256_verify(t, s, point, digest, 32));
    TEST_CHECK(!sshc_p256_verify(r, t, point, digest, 32));
    /* n - s is the other valid signature for the same r (no low-s rule). */
    sub32(t, n, s);
    TEST_CHECK(sshc_p256_verify(r, t, point, digest, 32));
    /* A different digest length changes the message. */
    TEST_CHECK(!sshc_p256_verify(r, s, point, digest, 31));
    TEST_CHECK(!sshc_p256_verify(r, s, point, digest, 0));

    /* Malformed public points. */
    for (unsigned prefix = 0; prefix < 256; prefix++) {
        memcpy(bad, point, 65);
        bad[0] = (uint8_t)prefix;
        TEST_CHECK(sshc_p256_verify(r, s, bad, digest, 32) == (prefix == 4));
    }
    memcpy(bad, point, 65); bad[64] ^= 1;                    /* not on the curve */
    TEST_CHECK(!sshc_p256_verify(r, s, bad, digest, 32));
    memcpy(bad, point, 65); bad[1] ^= 0x80;
    TEST_CHECK(!sshc_p256_verify(r, s, bad, digest, 32));
    memcpy(bad, point, 65); memcpy(bad + 1, p, 32);          /* X = p */
    TEST_CHECK(!sshc_p256_verify(r, s, bad, digest, 32));
    memcpy(bad, point, 65); memset(bad + 1, 0xff, 32);       /* X = 2^256 - 1 */
    TEST_CHECK(!sshc_p256_verify(r, s, bad, digest, 32));
    memcpy(bad, point, 65); memcpy(bad + 33, p, 32);         /* Y = p */
    TEST_CHECK(!sshc_p256_verify(r, s, bad, digest, 32));
    memset(bad, 0, 65); bad[0] = 4;                          /* (0, 0) */
    TEST_CHECK(!sshc_p256_verify(r, s, bad, digest, 32));
    /* The right key's negation is a valid point but the wrong key. */
    memcpy(bad, point, 65); sub32(bad + 33, p, point + 33);
    TEST_CHECK(!sshc_p256_verify(r, s, bad, digest, 32));

    /* Sign refuses invalid secrets and nothing else. */
    TEST_CHECK(!sshc_p256_sign(r, s, zero, digest, 32));
    TEST_CHECK(!sshc_p256_sign(r, s, n, digest, 32));
    TEST_CHECK(sshc_p256_sign(r, s, secret, NULL, 0));
    TEST_CHECK(sshc_p256_verify(r, s, point, NULL, 0));
}

/* Signatures built (with the Python reference in diff_p256.py, and checked
 * with OpenSSL) so that verification's final addition u1*G + u2*Q hits its
 * exceptional cases: equal summands in the first, opposite in the second. */
static void verify_exceptional(void)
{
    uint8_t point[65], digest[32], r[32], s[32];
    make_point(point, "5e247613ba8ed01ca47ffe036046edfa596517db67d04e7889e2bd3b39787dda",
                      "9087d626af7f071353a7fb7219688d3b259b01693f322e87dfe580dee83f0027");
    bytes32(r, "cbac37427a648d3e65d141aa143fc05c1567ee5ecc327761eda68da2018ab3f3");
    bytes32(s, "24f931349989558474f39b6ac3a176ba26e871d72b058aa3cbb2a90db3e8ae50");
    bytes32(digest, "934a00184c17aa5690dc4691fa53f1bc7425e9baaf1433dd82e286c7b038d46b");
    TEST_CHECK(sshc_p256_verify(r, s, point, digest, 32));   /* u1*G == u2*Q: doubling */
    bytes32(digest, "6cb5ffe6b3e855aa6f23b96e05ac0e4348c110f2f8036aa770d743fb4c2a50e6");
    TEST_CHECK(!sshc_p256_verify(r, s, point, digest, 32));  /* u1*G == -u2*Q: infinity */
}

static void shared_negative(void)
{
    uint8_t secret[32], g[65], bad[65], out[32], n[32], p[32], zero[32] = { 0 }, big[32];
    bytes32(n, N_HEX); bytes32(p, P_HEX);
    bytes32(secret, "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433");
    make_point(g, GX_HEX, GY_HEX);
    memset(big, 0xff, 32);

#define EXPECT_REJECT(secret_, point_) do { \
        memset(out, 0xa5, sizeof(out)); \
        TEST_CHECK(!sshc_p256_shared(out, secret_, point_)); \
        TEST_CHECK(all_zero(out, sizeof(out))); \
    } while (0)

    TEST_CHECK(sshc_p256_shared(out, secret, g));
    EXPECT_REJECT(zero, g);
    EXPECT_REJECT(n, g);
    EXPECT_REJECT(big, g);
    for (unsigned prefix = 0; prefix < 256; prefix++) {
        if (prefix == 4) continue;
        memcpy(bad, g, 65); bad[0] = (uint8_t)prefix;
        EXPECT_REJECT(secret, bad);
    }
    for (unsigned byte = 1; byte < 65; byte++) {             /* off the curve */
        memcpy(bad, g, 65); bad[byte] ^= 0x01;
        EXPECT_REJECT(secret, bad);
    }
    memcpy(bad, g, 65); memcpy(bad + 1, p, 32);              /* X = p */
    EXPECT_REJECT(secret, bad);
    memcpy(bad, g, 65); memset(bad + 1, 0xff, 32);           /* X = 2^256 - 1 */
    EXPECT_REJECT(secret, bad);
    memcpy(bad, g, 65); memcpy(bad + 33, p, 32);             /* Y = p */
    EXPECT_REJECT(secret, bad);
    memcpy(bad, g, 65); memset(bad + 33, 0xff, 32);
    EXPECT_REJECT(secret, bad);
    memset(bad, 0, 65); bad[0] = 4;                          /* (0, 0) */
    EXPECT_REJECT(secret, bad);
    memset(bad, 0, 65);                                      /* SEC1 infinity, padded */
    EXPECT_REJECT(secret, bad);
    EXPECT_REJECT(zero, bad);                                /* both invalid */
#undef EXPECT_REJECT
}

/* Random-looking keys from a hash chain: ECDH agreement, sign/verify round
 * trips, digest length handling. */
static void self_consistency(void)
{
    uint8_t seed[32], a[32], b[32], pa[65], pb[65], za[32], zb[32], r[32], s[32], r2[32], s2[32];
    uint8_t digest[64], padded[32];
    sshc_sha256("sshc_p256 self consistency", 26, seed);
    for (unsigned round = 0; round < 24; round++) {
        sshc_sha256(seed, 32, a); sshc_sha256(a, 32, b); sshc_sha512(b, 32, digest);
        memcpy(seed, b, 32);
        if (!sshc_p256_public(pa, a) || !sshc_p256_public(pb, b)) continue; /* a or b >= n: 2^-32 */
        TEST_CHECK(sshc_p256_shared(za, a, pb));
        TEST_CHECK(sshc_p256_shared(zb, b, pa));
        test_check_bytes("ecdh agreement", za, zb, 32);
        TEST_CHECK(!all_zero(za, 32));

        static const size_t sizes[] = { 32, 64, 48, 33, 20, 1, 0 };
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
            const size_t size = sizes[i];
            TEST_CHECK(sshc_p256_sign(r, s, a, digest, size));
            TEST_CHECK(sshc_p256_verify(r, s, pa, digest, size));
            TEST_CHECK(!sshc_p256_verify(r, s, pb, digest, size));
            TEST_CHECK(sshc_p256_sign(r2, s2, a, digest, size)); /* deterministic */
            test_check_bytes("deterministic r", r2, r, 32);
            test_check_bytes("deterministic s", s2, s, 32);
            if (size > 32) {
                /* Only the leftmost 32 bytes count. */
                TEST_CHECK(sshc_p256_sign(r2, s2, a, digest, 32));
                test_check_bytes("truncated digest r", r2, r, 32);
                test_check_bytes("truncated digest s", s2, s, 32);
                TEST_CHECK(sshc_p256_verify(r, s, pa, digest, 32));
            } else if (size < 32) {
                /* A short digest is the same integer as its zero-padded form. */
                memset(padded, 0, 32);
                if (size) memcpy(padded + 32 - size, digest, size);
                TEST_CHECK(sshc_p256_sign(r2, s2, a, padded, 32));
                test_check_bytes("short digest r", r2, r, 32);
                test_check_bytes("short digest s", s2, s, 32);
            }
        }
    }
    /* Digests at and above n reduce modulo n: n and 0 sign identically,
     * and so do 2^256 - 1 and 2^256 - 1 - n. */
    uint8_t n[32], zero[32] = { 0 }, top[32], reduced[32];
    bytes32(n, N_HEX);
    memset(top, 0xff, 32); sub32(reduced, top, n);
    TEST_CHECK(sshc_p256_sign(r, s, a, n, 32) && sshc_p256_sign(r2, s2, a, zero, 32));
    test_check_bytes("digest n == digest 0 (r)", r, r2, 32);
    test_check_bytes("digest n == digest 0 (s)", s, s2, 32);
    TEST_CHECK(sshc_p256_verify(r, s, pa, zero, 32) && sshc_p256_verify(r, s, pa, n, 32));
    TEST_CHECK(sshc_p256_sign(r, s, a, top, 32) && sshc_p256_sign(r2, s2, a, reduced, 32));
    test_check_bytes("digest 2^256-1 reduced (r)", r, r2, 32);
    test_check_bytes("digest 2^256-1 reduced (s)", s, s2, 32);
}

/* ---- batch mode ----------------------------------------------------------- */

static void print_hex(const uint8_t *bytes, size_t size)
{
    for (size_t i = 0; i < size; i++) printf("%02x", bytes[i]);
    printf("\n");
}

/* Decode token into out; "-" is the empty string. Returns the size or -1. */
static long field(const char *token, uint8_t *out, size_t capacity)
{
    if (!token) return -1;
    if (strcmp(token, "-") == 0) return 0;
    const size_t length = strlen(token);
    if (length % 2 || length / 2 > capacity || strspn(token, "0123456789abcdefABCDEF") != length) return -1;
    return (long)test_unhex(token, out, capacity);
}

static int batch(void)
{
    char line[2048];
    while (fgets(line, sizeof(line), stdin)) {
        uint8_t a[32], b[32], point[65], digest[256], out[65], s[32];
        char *command = strtok(line, " \r\n");
        char *t1 = strtok(NULL, " \r\n"), *t2 = strtok(NULL, " \r\n");
        char *t3 = strtok(NULL, " \r\n"), *t4 = strtok(NULL, " \r\n");
        long size;
        if (!command) continue;
        if (strcmp(command, "pub") == 0 && field(t1, a, 32) == 32) {
            if (sshc_p256_public(out, a)) print_hex(out, 65); else printf("fail\n");
        } else if (strcmp(command, "shared") == 0 && field(t1, a, 32) == 32 && field(t2, point, 65) == 65) {
            memset(out, 0x5a, 32);
            if (sshc_p256_shared(out, a, point)) print_hex(out, 32);
            else printf(all_zero(out, 32) ? "fail\n" : "fail-output-not-zeroed\n");
        } else if (strcmp(command, "sign") == 0 && field(t1, a, 32) == 32 &&
                   (size = field(t2, digest, sizeof(digest))) >= 0) {
            if (sshc_p256_sign(out, s, a, digest, (size_t)size)) {
                memcpy(out + 32, s, 32);
                print_hex(out, 64);
            } else printf("fail\n");
        } else if (strcmp(command, "verify") == 0 && field(t1, a, 32) == 32 && field(t2, b, 32) == 32 &&
                   field(t3, point, 65) == 65 && (size = field(t4, digest, sizeof(digest))) >= 0) {
            printf(sshc_p256_verify(a, b, point, digest, (size_t)size) ? "ok\n" : "fail\n");
        } else {
            printf("badarg\n");
        }
    }
    return 0;
}

static double seconds(void)
{
    return (double)clock() / CLOCKS_PER_SEC;
}

static int bench(void)
{
    enum { ROUNDS = 2000 };
    uint8_t secret[32], point[65], peer[65], x[32], digest[32], r[32], s[32];
    unsigned sink = 0;
    sshc_sha256("bench secret", 12, secret); secret[0] &= 0x7f;
    sshc_sha256("bench digest", 12, digest);
    sshc_p256_public(peer, digest);
    double start = seconds();
    for (int i = 0; i < ROUNDS; i++) { secret[31] = (uint8_t)i; sink += sshc_p256_public(point, secret); }
    const double t_public = seconds() - start;
    start = seconds();
    for (int i = 0; i < ROUNDS; i++) { secret[31] = (uint8_t)i; sink += sshc_p256_shared(x, secret, peer); }
    const double t_shared = seconds() - start;
    start = seconds();
    for (int i = 0; i < ROUNDS; i++) { digest[31] = (uint8_t)i; sink += sshc_p256_sign(r, s, secret, digest, 32); }
    const double t_sign = seconds() - start;
    start = seconds();
    for (int i = 0; i < ROUNDS; i++) sink += sshc_p256_verify(r, s, point, digest, 32);
    const double t_verify = seconds() - start;
    printf("public %.1f us, shared %.1f us, sign %.1f us, verify %.1f us (%d rounds each, %u ok)\n",
           t_public / ROUNDS * 1e6, t_shared / ROUNDS * 1e6, t_sign / ROUNDS * 1e6, t_verify / ROUNDS * 1e6,
           ROUNDS, sink);
    return sink == 4U * ROUNDS ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "batch") == 0) return batch();
    if (argc > 1 && strcmp(argv[1], "bench") == 0) return bench();
    curve_constants();
    comb_table();
    known_multiples();
    rfc6979();
    rfc5903();
    verify_negative();
    verify_exceptional();
    shared_negative();
    self_consistency();
    return test_result("p256");
}
