#include "test_util.h"
#include "sshc_sha2.h"

static void sha_vectors(void)
{
    uint8_t d256[32], d512[64];
    sshc_sha256("abc", 3, d256);
    test_check_hex("sha256 abc", d256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 32);
    sshc_sha256("", 0, d256);
    test_check_hex("sha256 empty", d256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 32);
    const char *m448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    sshc_sha256(m448, strlen(m448), d256);
    test_check_hex("sha256 448", d256, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", 32);

    sshc_sha512("abc", 3, d512);
    test_check_hex("sha512 abc", d512,
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", 64);
    sshc_sha512("", 0, d512);
    test_check_hex("sha512 empty", d512,
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e", 64);
    const char *m896 = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
                       "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    sshc_sha512(m896, strlen(m896), d512);
    test_check_hex("sha512 896", d512,
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
        "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909", 64);

    /* One million 'a', fed in uneven pieces to exercise buffering. */
    sshc_sha256_t c256; sshc_sha512_t c512;
    sshc_sha256_init(&c256); sshc_sha512_init(&c512);
    uint8_t chunk[977]; memset(chunk, 'a', sizeof(chunk));
    size_t left = 1000000, step = 1;
    while (left) {
        size_t take = step > left ? left : step;
        sshc_sha256_update(&c256, chunk, take); sshc_sha512_update(&c512, chunk, take);
        left -= take; step = step * 3 % 977 + 1;
    }
    sshc_sha256_final(&c256, d256); sshc_sha512_final(&c512, d512);
    test_check_hex("sha256 million", d256, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", 32);
    test_check_hex("sha512 million", d512,
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
        "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b", 64);
}

static void hmac_vectors(void)
{
    /* RFC 4231 test cases 1, 2, 6 (key longer than the block). */
    uint8_t key[131], mac256[32], mac512[64];
    sshc_hmac_sha256_t h256; sshc_hmac_sha512_t h512;

    memset(key, 0x0b, 20);
    sshc_hmac_sha256_init(&h256, key, 20); sshc_hmac_sha256_update(&h256, "Hi There", 8);
    sshc_hmac_sha256_final(&h256, mac256);
    test_check_hex("hmac256 tc1", mac256, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", 32);
    sshc_hmac_sha512_init(&h512, key, 20); sshc_hmac_sha512_update(&h512, "Hi There", 8);
    sshc_hmac_sha512_final(&h512, mac512);
    test_check_hex("hmac512 tc1", mac512,
        "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
        "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854", 64);

    const char *msg2 = "what do ya want for nothing?";
    sshc_hmac_sha256_init(&h256, "Jefe", 4);
    /* Reuse of one keyed context across messages. */
    sshc_hmac_sha256_update(&h256, "discard", 7); sshc_hmac_sha256_final(&h256, mac256);
    sshc_hmac_sha256_start(&h256);
    sshc_hmac_sha256_update(&h256, msg2, strlen(msg2)); sshc_hmac_sha256_final(&h256, mac256);
    test_check_hex("hmac256 tc2", mac256, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 32);
    sshc_hmac_sha512_init(&h512, "Jefe", 4);
    sshc_hmac_sha512_update(&h512, msg2, strlen(msg2)); sshc_hmac_sha512_final(&h512, mac512);
    test_check_hex("hmac512 tc2", mac512,
        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
        "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737", 64);

    memset(key, 0xaa, 131);
    const char *msg6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    sshc_hmac_sha256_init(&h256, key, 131); sshc_hmac_sha256_update(&h256, msg6, strlen(msg6));
    sshc_hmac_sha256_final(&h256, mac256);
    test_check_hex("hmac256 tc6", mac256, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", 32);
    sshc_hmac_sha512_init(&h512, key, 131); sshc_hmac_sha512_update(&h512, msg6, strlen(msg6));
    sshc_hmac_sha512_final(&h512, mac512);
    test_check_hex("hmac512 tc6", mac512,
        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352"
        "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598", 64);
}

int main(void)
{
    sha_vectors();
    hmac_vectors();
    return test_result("sha2");
}
