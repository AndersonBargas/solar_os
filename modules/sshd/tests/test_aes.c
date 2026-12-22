#include "test_util.h"
#include "sshc_aes.h"

#include <time.h>

static uint64_t rng_state = 0x243f6a8885a308d3ULL;
static uint32_t rng32(void)
{
    rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17;
    return (uint32_t)(rng_state >> 16);
}
static void rng_fill(uint8_t *p, size_t n) { while (n--) *p++ = (uint8_t)rng32(); }

/* Round-key words are little-endian columns; compare as FIPS 197 prints them. */
static void check_word(const sshc_aes_t *aes, unsigned i, const char *hex)
{
    uint8_t b[4];
    sshc_store32_le(b, aes->round_keys[i]);
    char name[32];
    snprintf(name, sizeof(name), "key expansion w[%u]", i);
    test_check_hex(name, b, hex, 4);
}

static void fips197(void)
{
    uint8_t key[32], pt[16], ct[16];
    sshc_aes_t aes;
    for (unsigned i = 0; i < 32; i++) key[i] = (uint8_t)i;
    test_unhex("00112233445566778899aabbccddeeff", pt, 16);

    /* Appendix C.1, C.2, C.3 */
    TEST_CHECK(sshc_aes_init(&aes, key, 16) && aes.rounds == 10);
    sshc_aes_encrypt_block(&aes, pt, ct);
    test_check_hex("aes128 C.1", ct, "69c4e0d86a7b0430d8cdb78070b4c55a", 16);
    TEST_CHECK(sshc_aes_init(&aes, key, 24) && aes.rounds == 12);
    sshc_aes_encrypt_block(&aes, pt, ct);
    test_check_hex("aes192 C.2", ct, "dda97ca4864cdfe06eaf70a0ec0d7191", 16);
    TEST_CHECK(sshc_aes_init(&aes, key, 32) && aes.rounds == 14);
    sshc_aes_encrypt_block(&aes, pt, ct);
    test_check_hex("aes256 C.3", ct, "8ea2b7ca516745bfeafc49904b496089", 16);
    /* In place. */
    memcpy(ct, pt, 16);
    sshc_aes_encrypt_block(&aes, ct, ct);
    test_check_hex("aes256 C.3 in place", ct, "8ea2b7ca516745bfeafc49904b496089", 16);

    /* Appendix A key expansion spot checks. */
    test_unhex("2b7e151628aed2a6abf7158809cf4f3c", key, 16);
    TEST_CHECK(sshc_aes_init(&aes, key, 16));
    check_word(&aes, 4, "a0fafe17"); check_word(&aes, 5, "88542cb1"); check_word(&aes, 43, "b6630ca6");
    test_unhex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", key, 24);
    TEST_CHECK(sshc_aes_init(&aes, key, 24));
    check_word(&aes, 6, "fe0c91f7"); check_word(&aes, 51, "01002202");
    test_unhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", key, 32);
    TEST_CHECK(sshc_aes_init(&aes, key, 32));
    check_word(&aes, 8, "9ba35411"); check_word(&aes, 12, "a8b09c1a"); check_word(&aes, 59, "706c631e");

    /* Bad key sizes. */
    const size_t bad[] = {0, 1, 8, 15, 17, 20, 23, 25, 31, 33, 64};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) TEST_CHECK(!sshc_aes_init(&aes, key, bad[i]));
}

static const char *SP_PT =
    "6bc1bee22e409f96e93d7e117393172a" "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef" "f69f2445df4f9b17ad2b417be66c3710";

static void sp800_38a(void)
{
    uint8_t key[32], ctr[16], pt[64], out[64];
    sshc_aes_t aes;
    test_unhex(SP_PT, pt, 64);

    /* F.5.1 CTR-AES128.Encrypt, in two calls to check the counter state. */
    test_unhex("2b7e151628aed2a6abf7158809cf4f3c", key, 16);
    TEST_CHECK(sshc_aes_init(&aes, key, 16));
    test_unhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", ctr, 16);
    sshc_aes_ctr_xor(&aes, ctr, pt, out, 16);
    sshc_aes_ctr_xor(&aes, ctr, pt + 16, out + 16, 48);
    test_check_hex("aes128 ctr F.5.1", out,
        "874d6191b620e3261bef6864990db6ce" "9806f66b7970fdff8617187bb9fffdff"
        "5ae4df3edbd5d35e5b4f09020db03eab" "1e031dda2fbe03d1792170a0f3009cee", 64);
    test_check_hex("aes128 ctr F.5.1 counter", ctr, "f0f1f2f3f4f5f6f7f8f9fafbfcfdff03", 16);

    /* F.5.5 CTR-AES256.Encrypt, in place. */
    test_unhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", key, 32);
    TEST_CHECK(sshc_aes_init(&aes, key, 32));
    test_unhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", ctr, 16);
    memcpy(out, pt, 64);
    sshc_aes_ctr_xor(&aes, ctr, out, out, 64);
    test_check_hex("aes256 ctr F.5.5", out,
        "601ec313775789a5b7a7f504bbf3d228" "f443e3ca4d62b59aca84e990cacaf5c5"
        "2b0930daa23de94ce87017ba2d84988d" "dfc9c58db67aada613c2dd08457941a6", 64);
}

static void ctr_properties(void)
{
    uint8_t key[32], ctr[16], ctr2[16], zero[64], ks[64], blk[16];
    sshc_aes_t aes;
    memset(zero, 0, sizeof(zero));
    rng_fill(key, 32);
    TEST_CHECK(sshc_aes_init(&aes, key, 32));

    /* Wrap ff..ff -> 00..00: block 2 is E(0). */
    memset(ctr, 0xff, 16);
    sshc_aes_ctr_xor(&aes, ctr, zero, ks, 32);
    test_check_hex("ctr wrap counter", ctr, "00000000000000000000000000000001", 16);
    sshc_aes_encrypt_block(&aes, zero, blk);
    test_check_bytes("ctr wrap block", ks + 16, blk, 16);

    /* Carry across byte boundaries: 00..00 ff ff ff -> 00..01 00 00 00 */
    test_unhex("00112233445566778899aabbccffffff", ctr, 16);
    sshc_aes_ctr_xor(&aes, ctr, zero, ks, 16);
    test_check_hex("ctr carry 3 bytes", ctr, "00112233445566778899aabbcd000000", 16);
    test_unhex("00ffffffffffffffffffffffffffffff", ctr, 16);
    sshc_aes_ctr_xor(&aes, ctr, zero, ks, 16);
    test_check_hex("ctr carry 15 bytes", ctr, "01000000000000000000000000000000", 16);
    test_unhex("0000000000000000fffffffffffffffe", ctr, 16);
    sshc_aes_ctr_xor(&aes, ctr, zero, ks, 48);
    test_check_hex("ctr carry 64-bit half", ctr, "00000000000000010000000000000001", 16);
    test_unhex("00000000000000010000000000000000", blk, 16);
    sshc_aes_encrypt_block(&aes, blk, blk);
    test_check_bytes("ctr carry 64-bit block", ks + 32, blk, 16);

    /* Size 0 leaves the counter alone. */
    memcpy(ctr2, ctr, 16);
    sshc_aes_ctr_xor(&aes, ctr, zero, ks, 0);
    test_check_bytes("ctr size 0", ctr, ctr2, 16);

    /* In place equals out of place; split calls equal one call. */
    uint8_t msg[512], a[512], b[512];
    for (unsigned iter = 0; iter < 200; iter++) {
        const size_t len = 16U * (rng32() % 33U);
        const size_t ks_len = (rng32() % 3U) * 8U + 16U;
        rng_fill(key, 32); rng_fill(msg, len); rng_fill(ctr, 16);
        if (iter & 1) memset(ctr + 8, 0xff, 8);
        TEST_CHECK(sshc_aes_init(&aes, key, ks_len));
        memcpy(ctr2, ctr, 16);
        sshc_aes_ctr_xor(&aes, ctr, msg, a, len);
        const size_t split = 16U * (rng32() % (len / 16U + 1U));
        memcpy(b, msg, len);
        sshc_aes_ctr_xor(&aes, ctr2, b, b, split);
        sshc_aes_ctr_xor(&aes, ctr2, b + split, b + split, len - split);
        if (memcmp(a, b, len) != 0 || memcmp(ctr, ctr2, 16) != 0) {
            test_failures++;
            fprintf(stderr, "FAIL ctr in-place/split len=%zu\n", len);
            break;
        }
    }
}

/* stdin lines: "ctr <key> <counter16> <data|->" -> "<out|-> <new counter>" */
static int serve(void)
{
    static char line[16384];
    static uint8_t data[4096];
    char op[16], a[80], b[40], d[8200];
    uint8_t key[32], ctr[16];
    sshc_aes_t aes;
    while (fgets(line, sizeof(line), stdin)) {
        if (sscanf(line, "%15s %79s %39s %8199s", op, a, b, d) != 4 || strcmp(op, "ctr") != 0) {
            fprintf(stderr, "bad line: %s", line);
            return 2;
        }
        const size_t klen = test_unhex(a, key, sizeof(key));
        test_unhex(b, ctr, 16);
        const size_t n = test_unhex(d, data, sizeof(data));
        if (!sshc_aes_init(&aes, key, klen) || n % 16) return 2;
        sshc_aes_ctr_xor(&aes, ctr, data, data, n);
        if (n == 0) putchar('-');
        for (size_t i = 0; i < n; i++) printf("%02x", data[i]);
        putchar(' ');
        for (size_t i = 0; i < 16; i++) printf("%02x", ctr[i]);
        putchar('\n');
        fflush(stdout);
    }
    return 0;
}

static double seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void bench(void)
{
    static uint8_t buf[1 << 20];
    uint8_t key[32] = {3}, ctr[16] = {0};
    sshc_aes_t aes;
    const int reps = 16;
    for (size_t klen = 16; klen <= 32; klen += 16) {
        sshc_aes_init(&aes, key, klen);
        double t = seconds();
        for (int i = 0; i < reps; i++) sshc_aes_ctr_xor(&aes, ctr, buf, buf, sizeof(buf));
        t = seconds() - t;
        printf("aes-%zu-ctr: %.1f MB/s\n", klen * 8, reps * (sizeof(buf) / 1048576.0) / t);
    }
    printf("(sink %02x)\n", buf[12345]);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "serve") == 0) return serve();
    if (argc > 1 && strcmp(argv[1], "bench") == 0) { bench(); return 0; }
    fips197();
    sp800_38a();
    ctr_properties();
    return test_result("aes");
}
