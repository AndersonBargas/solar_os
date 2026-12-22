#include "test_util.h"
#include "sshc_chachapoly.h"

#include <time.h>

/* Deterministic generator for the randomized checks (test only). */
static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint32_t rng32(void)
{
    rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17;
    return (uint32_t)(rng_state >> 16);
}
static void rng_fill(uint8_t *p, size_t n) { while (n--) *p++ = (uint8_t)rng32(); }

static const char IETF_TEXT[] =
    "Any submission to the IETF intended by the Contributor for publication as all or part of an "
    "IETF Internet-Draft or RFC and any statement made within the context of an IETF activity is "
    "considered an \"IETF Contribution\". Such statements include oral statements in IETF sessions, "
    "as well as written and electronic communications made at any time or place, which are "
    "addressed to";

static const char JABBERWOCKY[] =
    "'Twas brillig, and the slithy toves\nDid gyre and gimble in the wabe:\n"
    "All mimsy were the borogoves,\nAnd the mome raths outgrabe.";

/* RFC 8439 uses a 32-bit counter and a 96-bit nonce. In the original layout
 * the first nonce word is the high half of the 64-bit counter. */
static void rfc8439_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce12[12],
                        const uint8_t *in, uint8_t *out, size_t size)
{
    const uint64_t c64 = (uint64_t)counter | ((uint64_t)sshc_load32_le(nonce12) << 32);
    sshc_chacha20_xor(key, c64, nonce12 + 4, in, out, size);
}

static void chacha_vectors(void)
{
    uint8_t key[32], nonce12[12], zero[128], out[128];
    memset(zero, 0, sizeof(zero));

    /* Original all-zero key/nonce keystream, counter 0 and the next block. */
    memset(key, 0, 32);
    sshc_chacha20_xor(key, 0, zero, zero, out, 128);
    test_check_hex("chacha zero key block 0", out,
        "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
        "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586", 64);
    test_check_hex("chacha zero key block 1", out + 64,
        "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed"
        "29b721769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f", 64);

    /* RFC 8439 2.3.2 block function. */
    for (unsigned i = 0; i < 32; i++) key[i] = (uint8_t)i;
    test_unhex("000000090000004a00000000", nonce12, 12);
    rfc8439_xor(key, 1, nonce12, zero, out, 64);
    test_check_hex("chacha rfc8439 2.3.2", out,
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e", 64);

    /* RFC 8439 2.4.2 "sunscreen" encryption, 114 bytes, also in place. */
    const char *pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
                     "for the future, sunscreen would be it.";
    const size_t n = strlen(pt);
    TEST_CHECK(n == 114);
    const char *ct_hex =
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
        "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
        "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42874d";
    test_unhex("000000000000004a00000000", nonce12, 12);
    rfc8439_xor(key, 1, nonce12, (const uint8_t *)pt, out, n);
    test_check_hex("chacha rfc8439 2.4.2", out, ct_hex, n);
    uint8_t inplace[128];
    memcpy(inplace, pt, n);
    rfc8439_xor(key, 1, nonce12, inplace, inplace, n);
    test_check_hex("chacha rfc8439 2.4.2 in place", inplace, ct_hex, n);
    rfc8439_xor(key, 1, nonce12, inplace, inplace, n);
    test_check_bytes("chacha rfc8439 2.4.2 decrypt", inplace, (const uint8_t *)pt, n);

    /* Size 0 writes nothing. */
    memset(out, 0xa5, 4);
    sshc_chacha20_xor(key, 0, zero, zero, out, 0);
    TEST_CHECK(out[0] == 0xa5 && out[3] == 0xa5);
}

static void chacha_properties(void)
{
    uint8_t key[32], nonce[8], zero[192], a[192], b[192];
    memset(zero, 0, sizeof(zero));
    rng_fill(key, 32); rng_fill(nonce, 8);

    /* Counter carry from word 12 into word 13. */
    sshc_chacha20_xor(key, 0xffffffffULL, nonce, zero, a, 128);
    sshc_chacha20_xor(key, 0x100000000ULL, nonce, zero, b, 64);
    test_check_bytes("chacha carry 2^32", a + 64, b, 64);
    sshc_chacha20_xor(key, 0, nonce, zero, b, 64);
    TEST_CHECK(memcmp(a + 64, b, 64) != 0); /* would match if the carry were lost */
    sshc_chacha20_xor(key, 0x1ffffffffULL, nonce, zero, a, 128);
    sshc_chacha20_xor(key, 0x200000000ULL, nonce, zero, b, 64);
    test_check_bytes("chacha carry 2^33", a + 64, b, 64);
    /* Full 64-bit wrap. */
    sshc_chacha20_xor(key, UINT64_MAX, nonce, zero, a, 128);
    sshc_chacha20_xor(key, 0, nonce, zero, b, 64);
    test_check_bytes("chacha carry 2^64 wrap", a + 64, b, 64);

    /* Chunked (block-aligned pieces with advancing counter) equals one shot,
     * and in place equals out of place, for random lengths 0..300. */
    uint8_t msg[300], one[300], piece[300], ip[300];
    for (unsigned iter = 0; iter < 500; iter++) {
        const size_t len = rng32() % 301;
        const uint64_t ctr = ((uint64_t)rng32() << 32) | rng32();
        rng_fill(msg, len); rng_fill(key, 32); rng_fill(nonce, 8);
        sshc_chacha20_xor(key, ctr, nonce, msg, one, len);
        size_t off = 0;
        while (off < len) {
            size_t take = 64U * (rng32() % 4U);
            if (take == 0) take = len - off;
            if (take > len - off) take = len - off;
            sshc_chacha20_xor(key, ctr + off / 64U, nonce, msg + off, piece + off, take);
            off += take;
        }
        memcpy(ip, msg, len);
        sshc_chacha20_xor(key, ctr, nonce, ip, ip, len);
        if (memcmp(one, piece, len) != 0 || memcmp(one, ip, len) != 0) {
            test_failures++;
            fprintf(stderr, "FAIL chacha chunk/in-place len=%zu iter=%u\n", len, iter);
            break;
        }
    }
}

static void poly_one(const char *name, const char *key_hex, const uint8_t *msg, size_t len, const char *tag_hex)
{
    uint8_t key[32], tag[16];
    sshc_poly1305_t ctx;
    if (test_unhex(key_hex, key, sizeof(key)) != 32) { test_failures++; fprintf(stderr, "bad key %s\n", name); return; }
    sshc_poly1305_init(&ctx, key);
    sshc_poly1305_update(&ctx, msg, len);
    sshc_poly1305_final(&ctx, tag);
    test_check_hex(name, tag, tag_hex, 16);
    /* Byte-at-a-time must agree. */
    sshc_poly1305_init(&ctx, key);
    for (size_t i = 0; i < len; i++) sshc_poly1305_update(&ctx, msg + i, 1);
    sshc_poly1305_final(&ctx, tag);
    test_check_hex(name, tag, tag_hex, 16);
}

static void poly_hex(const char *name, const char *r_hex, const char *s_hex, const char *msg_hex, const char *tag_hex)
{
    char key_hex[160];
    uint8_t msg[128];
    snprintf(key_hex, sizeof(key_hex), "%s%s", r_hex, s_hex);
    const size_t len = test_unhex(msg_hex, msg, sizeof(msg));
    poly_one(name, key_hex, msg, len, tag_hex);
}

static void poly_vectors(void)
{
    uint8_t zeros[64];
    memset(zeros, 0, sizeof(zeros));
    poly_one("poly rfc8439 2.5.2",
        "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
        (const uint8_t *)"Cryptographic Forum Research Group", 34, "a8061dc1305136c6c22b8baf0c0127a9");

    /* RFC 8439 Appendix A.3 */
    const char *z16 = "00000000000000000000000000000000";
    poly_one("poly A.3 #1", "0000000000000000000000000000000000000000000000000000000000000000",
        zeros, 64, z16);
    TEST_CHECK(strlen(IETF_TEXT) == 375);
    poly_one("poly A.3 #2", "0000000000000000000000000000000036e5f6b5c5e06070f0efca96227a863e",
        (const uint8_t *)IETF_TEXT, 375, "36e5f6b5c5e06070f0efca96227a863e");
    poly_one("poly A.3 #3", "36e5f6b5c5e06070f0efca96227a863e00000000000000000000000000000000",
        (const uint8_t *)IETF_TEXT, 375, "f3477e7cd95417af89a6b8794c310cf0");
    TEST_CHECK(strlen(JABBERWOCKY) == 127);
    poly_one("poly A.3 #4", "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
        (const uint8_t *)JABBERWOCKY, 127, "4541669a7eaaee61e708dc7cbcc5eb62");
    poly_hex("poly A.3 #5", "02000000000000000000000000000000", z16,
        "ffffffffffffffffffffffffffffffff", "03000000000000000000000000000000");
    poly_hex("poly A.3 #6", "02000000000000000000000000000000", "ffffffffffffffffffffffffffffffff",
        "02000000000000000000000000000000", "03000000000000000000000000000000");
    poly_hex("poly A.3 #7", "01000000000000000000000000000000", z16,
        "ffffffffffffffffffffffffffffffff" "f0ffffffffffffffffffffffffffffff"
        "11000000000000000000000000000000", "05000000000000000000000000000000");
    poly_hex("poly A.3 #8", "01000000000000000000000000000000", z16,
        "ffffffffffffffffffffffffffffffff" "fbfefefefefefefefefefefefefefefe"
        "01010101010101010101010101010101", z16);
    poly_hex("poly A.3 #9", "02000000000000000000000000000000", z16,
        "fdffffffffffffffffffffffffffffff", "faffffffffffffffffffffffffffffff");
    poly_hex("poly A.3 #10", "01000000000000000400000000000000", z16,
        "e33594d7505e43b90000000000000000" "3394d7505e4379cd0100000000000000"
        "00000000000000000000000000000000" "01000000000000000000000000000000",
        "14000000000000005500000000000000");
    poly_hex("poly A.3 #11", "01000000000000000400000000000000", z16,
        "e33594d7505e43b90000000000000000" "3394d7505e4379cd0100000000000000"
        "00000000000000000000000000000000", "13000000000000000000000000000000");

    /* Random chunking equals one shot; final wipes the context. */
    uint8_t key[32], msg[700], t1[16], t2[16];
    sshc_poly1305_t ctx;
    for (unsigned iter = 0; iter < 300; iter++) {
        const size_t len = rng32() % 700;
        rng_fill(key, 32); rng_fill(msg, len);
        sshc_poly1305_init(&ctx, key); sshc_poly1305_update(&ctx, msg, len); sshc_poly1305_final(&ctx, t1);
        sshc_poly1305_init(&ctx, key);
        size_t off = 0;
        while (off < len) {
            size_t take = rng32() % 70;
            if (take > len - off) take = len - off;
            sshc_poly1305_update(&ctx, msg + off, take);
            off += take;
        }
        sshc_poly1305_final(&ctx, t2);
        if (memcmp(t1, t2, 16) != 0) {
            test_failures++;
            fprintf(stderr, "FAIL poly chunked len=%zu\n", len);
            break;
        }
    }
    const uint8_t *raw = (const uint8_t *)&ctx;
    bool wiped = true;
    for (size_t i = 0; i < sizeof(ctx); i++) wiped = wiped && raw[i] == 0;
    TEST_CHECK(wiped);
}

/* chacha20-poly1305@openssh.com, built from the primitives as described in
 * OpenSSH PROTOCOL.chacha20poly1305. key = K_2 (main) || K_1 (header).
 * buf holds 4 length bytes followed by payload_len bytes and is encrypted in
 * place; the tag is written to tag. */
static void ssh_seal(const uint8_t key[64], uint32_t seqnr, uint8_t *buf, size_t payload_len, uint8_t tag[16])
{
    uint8_t nonce[8], poly_key[32];
    memset(poly_key, 0, 32);
    sshc_store64_be(nonce, seqnr);
    sshc_chacha20_xor(key, 0, nonce, poly_key, poly_key, 32);
    sshc_chacha20_xor(key + 32, 0, nonce, buf, buf, 4);
    sshc_chacha20_xor(key, 1, nonce, buf + 4, buf + 4, payload_len);
    sshc_poly1305_t ctx;
    sshc_poly1305_init(&ctx, poly_key);
    sshc_poly1305_update(&ctx, buf, 4 + payload_len);
    sshc_poly1305_final(&ctx, tag);
    sshc_wipe(poly_key, sizeof(poly_key));
}

static bool ssh_open(const uint8_t key[64], uint32_t seqnr, uint8_t *buf, size_t payload_len, const uint8_t tag[16])
{
    uint8_t nonce[8], poly_key[32], expect[16];
    memset(poly_key, 0, 32);
    sshc_store64_be(nonce, seqnr);
    sshc_chacha20_xor(key, 0, nonce, poly_key, poly_key, 32);
    sshc_poly1305_t ctx;
    sshc_poly1305_init(&ctx, poly_key);
    sshc_poly1305_update(&ctx, buf, 4 + payload_len);
    sshc_poly1305_final(&ctx, expect);
    sshc_wipe(poly_key, sizeof(poly_key));
    if (!sshc_ct_equal(expect, tag, 16)) return false;
    sshc_chacha20_xor(key + 32, 0, nonce, buf, buf, 4);
    sshc_chacha20_xor(key, 1, nonce, buf + 4, buf + 4, payload_len);
    return true;
}

static void ssh_packet(void)
{
    uint8_t key[64], buf[4 + 48], orig[4 + 48], tag[16];
    for (unsigned i = 0; i < 64; i++) key[i] = (uint8_t)i;
    sshc_store32_be(buf, 44);
    for (unsigned i = 0; i < 48; i++) buf[4 + i] = (uint8_t)(0xa0 + i);
    memcpy(orig, buf, sizeof(buf));
    ssh_seal(key, 7, buf, 48, tag);
    /* Regression values produced by tests/diff_ciphers.py with Python
     * cryptography's ChaCha20 and Poly1305 (independent implementation). */
    test_check_hex("ssh chachapoly ciphertext", buf,
        "a39afc86" "88e7b7e0ea268cf9c4c4115b7b227d8384038285ca568b34f8d3a1643ceebdeb"
        "64963366d1a7327e641bace5dfffc5b8", sizeof(buf));
    test_check_hex("ssh chachapoly tag", tag, "bc684e34e861b05e375460a5993e4d08", 16);
    TEST_CHECK(ssh_open(key, 7, buf, 48, tag));
    test_check_bytes("ssh chachapoly roundtrip", buf, orig, sizeof(buf));
    ssh_seal(key, 7, buf, 48, tag);
    buf[10] ^= 1;
    TEST_CHECK(!ssh_open(key, 7, buf, 48, tag));
    buf[10] ^= 1;
    TEST_CHECK(!ssh_open(key, 8, buf, 48, tag)); /* wrong sequence number */
}

/* ---------------------------------------------------------------- CLI modes */

static void print_hex(const uint8_t *p, size_t n)
{
    if (n == 0) { putchar('-'); }
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}

/* Reads lines from stdin, one operation per line, "-" for empty data:
 *   chacha <key32> <counter-decimal> <nonce8> <data>   -> data xor keystream
 *   poly <key32> <data>                                -> tag
 *   ssh <key64> <seqnr-decimal> <buf: len4||payload>   -> sealed buf || tag
 */
static int serve(void)
{
    static char line[16384];
    static uint8_t data[4096];
    uint8_t key[64], nonce[8], tag[16];
    char op[16], a[200], b[64], c[64], d[8200];
    while (fgets(line, sizeof(line), stdin)) {
        if (sscanf(line, "%15s", op) != 1) continue;
        if (strcmp(op, "chacha") == 0 && sscanf(line, "%*s %199s %63s %63s %8199s", a, b, c, d) == 4) {
            test_unhex(a, key, 32); test_unhex(c, nonce, 8);
            const unsigned long long ctr = strtoull(b, NULL, 10);
            const size_t n = test_unhex(d, data, sizeof(data));
            sshc_chacha20_xor(key, ctr, nonce, data, data, n);
            print_hex(data, n);
        } else if (strcmp(op, "poly") == 0 && sscanf(line, "%*s %199s %8199s", a, d) == 2) {
            sshc_poly1305_t ctx;
            test_unhex(a, key, 32);
            const size_t n = test_unhex(d, data, sizeof(data));
            sshc_poly1305_init(&ctx, key); sshc_poly1305_update(&ctx, data, n); sshc_poly1305_final(&ctx, tag);
            print_hex(tag, 16);
        } else if (strcmp(op, "ssh") == 0 && sscanf(line, "%*s %199s %63s %8199s", a, b, d) == 3) {
            test_unhex(a, key, 64);
            const size_t n = test_unhex(d, data, sizeof(data));
            if (n < 4) return 2;
            ssh_seal(key, (uint32_t)strtoul(b, NULL, 10), data, n - 4, tag);
            print_hex(data, n); print_hex(tag, 16);
        } else {
            fprintf(stderr, "bad line: %s", line);
            return 2;
        }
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

static int bench(void)
{
    static uint8_t buf[1 << 20];
    uint8_t key[32] = {1}, nonce[8] = {2}, tag[16];
    const int reps = 64;
    double t = seconds();
    for (int i = 0; i < reps; i++) sshc_chacha20_xor(key, (uint64_t)i << 14, nonce, buf, buf, sizeof(buf));
    t = seconds() - t;
    printf("chacha20: %.1f MB/s\n", reps * (sizeof(buf) / 1048576.0) / t);
    t = seconds();
    for (int i = 0; i < reps; i++) {
        sshc_poly1305_t ctx;
        sshc_poly1305_init(&ctx, key); sshc_poly1305_update(&ctx, buf, sizeof(buf)); sshc_poly1305_final(&ctx, tag);
        key[0] ^= tag[0];
    }
    t = seconds() - t;
    printf("poly1305: %.1f MB/s\n", reps * (sizeof(buf) / 1048576.0) / t);
    return buf[7] == 0x5a && key[0] == 0x77; /* keep results live */
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "serve") == 0) return serve();
    if (argc > 1 && strcmp(argv[1], "bench") == 0) { bench(); return 0; }
    chacha_vectors();
    chacha_properties();
    poly_vectors();
    ssh_packet();
    return test_result("chachapoly");
}
