/* sshc.h on OpenSSL's libcrypto, so the SSH engine can be tested on a host
 * against real clients. Test use only. */
#include "sshc.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>

void sshc_wipe(void *data, size_t size)
{
    OPENSSL_cleanse(data, size);
}

bool sshc_random(uint8_t *out, size_t size)
{
    return RAND_bytes(out, (int)size) == 1;
}

/* ---- SHA-256 ---- */

void sshc_sha256(const void *data, size_t size, uint8_t out[32])
{
    (void)EVP_Digest(data, size, out, NULL, EVP_sha256(), NULL);
}

void sshc_sha256_close(sshc_sha256_t *hash)
{
    EVP_MD_CTX_free(hash->state);
    hash->state = NULL;
}

void sshc_sha256_init(sshc_sha256_t *hash)
{
    sshc_sha256_close(hash);
    hash->state = EVP_MD_CTX_new();
    (void)EVP_DigestInit_ex(hash->state, EVP_sha256(), NULL);
}

void sshc_sha256_copy(sshc_sha256_t *to, const sshc_sha256_t *from)
{
    sshc_sha256_close(to);
    to->state = EVP_MD_CTX_new();
    (void)EVP_MD_CTX_copy_ex(to->state, from->state);
}

void sshc_sha256_update(sshc_sha256_t *hash, const void *data, size_t size)
{
    if (hash->state) (void)EVP_DigestUpdate(hash->state, data, size);
}

void sshc_sha256_final(sshc_sha256_t *hash, uint8_t out[32])
{
    if (hash->state) (void)EVP_DigestFinal_ex(hash->state, out, NULL);
    sshc_sha256_close(hash);
}

/* ---- HMAC ---- */

void sshc_hmac_close(sshc_hmac_t *hmac)
{
    EVP_MAC_CTX_free(hmac->state);
    EVP_MAC_CTX_free(hmac->fresh);
    hmac->state = hmac->fresh = NULL;
}

bool sshc_hmac_open(sshc_hmac_t *hmac, size_t size, const uint8_t *key)
{
    sshc_hmac_close(hmac);
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    const OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, size == 32U ? "SHA256" : "SHA512", 0),
        OSSL_PARAM_construct_end(),
    };
    hmac->fresh = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    if (!hmac->fresh || EVP_MAC_init(hmac->fresh, key, size, params) != 1) {
        sshc_hmac_close(hmac);
        return false;
    }
    hmac->state = EVP_MAC_CTX_dup(hmac->fresh);
    return hmac->state != NULL;
}

void sshc_hmac_update(sshc_hmac_t *hmac, const void *data, size_t size)
{
    if (hmac->state) (void)EVP_MAC_update(hmac->state, data, size);
}

void sshc_hmac_finish(sshc_hmac_t *hmac, uint8_t *mac)
{
    size_t size = 0;
    if (!hmac->state) return;
    (void)EVP_MAC_final(hmac->state, mac, &size, 64);
    EVP_MAC_CTX_free(hmac->state);
    hmac->state = EVP_MAC_CTX_dup(hmac->fresh);
}

/* ---- AES-CTR ---- */

void sshc_aes_ctr_close(sshc_aes_ctr_t *aes)
{
    EVP_CIPHER_CTX_free(aes->state);
    aes->state = NULL;
}

bool sshc_aes_ctr_open(sshc_aes_ctr_t *aes, const uint8_t *key, size_t key_size, const uint8_t counter[16])
{
    sshc_aes_ctr_close(aes);
    aes->state = EVP_CIPHER_CTX_new();
    if (aes->state &&
        EVP_EncryptInit_ex(aes->state, key_size == 16U ? EVP_aes_128_ctr() : EVP_aes_256_ctr(), NULL, key, counter) == 1) {
        return true;
    }
    sshc_aes_ctr_close(aes);
    return false;
}

void sshc_aes_ctr_xor(sshc_aes_ctr_t *aes, const uint8_t *in, uint8_t *out, size_t size)
{
    int written = 0;
    if (aes->state && size) (void)EVP_EncryptUpdate(aes->state, out, &written, in, (int)size);
}

/* ---- ChaCha20 and Poly1305 ---- */

void sshc_chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[8],
                       const uint8_t *in, uint8_t *out, size_t size)
{
    /* OpenSSL takes a little-endian 32-bit counter followed by a 96-bit
     * nonce; OpenSSH's 64-bit nonce fills its last eight bytes. */
    uint8_t iv[16] = {(uint8_t)counter, (uint8_t)(counter >> 8), (uint8_t)(counter >> 16), (uint8_t)(counter >> 24)};
    int written = 0;
    memcpy(iv + 8, nonce, 8);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx && EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL, key, iv) == 1 && size) {
        (void)EVP_EncryptUpdate(ctx, out, &written, in, (int)size);
    }
    EVP_CIPHER_CTX_free(ctx);
}

void sshc_poly1305(const uint8_t key[32], const void *data, size_t size, uint8_t tag[16])
{
    size_t written = 0;
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "POLY1305", NULL);
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    if (ctx && EVP_MAC_init(ctx, key, 32, NULL) == 1 && EVP_MAC_update(ctx, data, size) == 1) {
        (void)EVP_MAC_final(ctx, tag, &written, 16);
    }
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
}

/* ---- keys ---- */

static EVP_PKEY *p256_key(const uint8_t *secret, const uint8_t *point)
{
    EVP_PKEY *key = NULL;
    OSSL_PARAM_BLD *build = OSSL_PARAM_BLD_new();
    BIGNUM *scalar = secret ? BN_bin2bn(secret, 32, NULL) : NULL;
    uint8_t derived[SSHC_P256_POINT_SIZE];
    if (secret && !point) {
        /* The public point belongs to a complete private key. */
        EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
        EC_POINT *product = EC_POINT_new(group);
        if (!BN_is_zero(scalar) && BN_cmp(scalar, EC_GROUP_get0_order(group)) < 0 &&
            EC_POINT_mul(group, product, scalar, NULL, NULL, NULL) == 1 &&
            EC_POINT_point2oct(group, product, POINT_CONVERSION_UNCOMPRESSED, derived, sizeof(derived), NULL) ==
                sizeof(derived)) {
            point = derived;
        }
        EC_POINT_free(product);
        EC_GROUP_free(group);
    }
    if (point) {
        OSSL_PARAM_BLD_push_utf8_string(build, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0);
        OSSL_PARAM_BLD_push_octet_string(build, OSSL_PKEY_PARAM_PUB_KEY, point, SSHC_P256_POINT_SIZE);
        if (scalar) OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_PRIV_KEY, scalar);
        OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(build);
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        if (EVP_PKEY_fromdata_init(ctx) != 1 ||
            EVP_PKEY_fromdata(ctx, &key, scalar ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params) != 1) {
            key = NULL;
        }
        EVP_PKEY_CTX_free(ctx);
        OSSL_PARAM_free(params);
    }
    BN_clear_free(scalar);
    OSSL_PARAM_BLD_free(build);
    return key;
}

bool sshc_key_public(sshc_key_t type, const uint8_t secret[32], uint8_t *public_key, size_t capacity)
{
    size_t size = capacity;
    bool ok = false;
    if (type == SSHC_KEY_P256) {
        EVP_PKEY *key = p256_key(secret, NULL);
        ok = key && capacity >= SSHC_P256_POINT_SIZE &&
             EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, public_key, capacity, &size) == 1 &&
             size == SSHC_P256_POINT_SIZE;
        EVP_PKEY_free(key);
        return ok;
    }
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(type == SSHC_KEY_X25519 ? EVP_PKEY_X25519 : EVP_PKEY_ED25519, NULL,
                                                 secret, 32);
    ok = key && EVP_PKEY_get_raw_public_key(key, public_key, &size) == 1 && size == 32;
    EVP_PKEY_free(key);
    return ok;
}

bool sshc_key_agree(sshc_key_t type, const uint8_t secret[32], const uint8_t *peer, size_t peer_size,
                    uint8_t shared[32])
{
    EVP_PKEY *ours = NULL, *theirs = NULL;
    if (type == SSHC_KEY_X25519 && peer_size == 32) {
        ours = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, secret, 32);
        theirs = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer, 32);
    } else if (type == SSHC_KEY_P256 && peer_size == SSHC_P256_POINT_SIZE) {
        ours = p256_key(secret, NULL);
        theirs = p256_key(NULL, peer);
    }
    size_t size = 32;
    EVP_PKEY_CTX *ctx = ours && theirs ? EVP_PKEY_CTX_new(ours, NULL) : NULL;
    const bool ok = ctx && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, theirs) == 1 &&
                    EVP_PKEY_derive(ctx, shared, &size) == 1 && size == 32;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(ours);
    EVP_PKEY_free(theirs);
    return ok;
}

bool sshc_sign(sshc_key_t type, const uint8_t secret[32], const void *data, size_t size, uint8_t signature[64])
{
    EVP_PKEY *key = type == SSHC_KEY_ED25519 ? EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, secret, 32)
                                             : type == SSHC_KEY_P256 ? p256_key(secret, NULL) : NULL;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    uint8_t der[80];
    size_t written = type == SSHC_KEY_ED25519 ? 64 : sizeof(der);
    bool ok = key && ctx && EVP_DigestSignInit(ctx, NULL, type == SSHC_KEY_ED25519 ? NULL : EVP_sha256(), NULL, key) == 1 &&
              EVP_DigestSign(ctx, type == SSHC_KEY_ED25519 ? signature : der, &written, data, size) == 1;
    if (ok && type == SSHC_KEY_P256) {
        const uint8_t *cursor = der;
        ECDSA_SIG *parsed = d2i_ECDSA_SIG(NULL, &cursor, (long)written);
        ok = parsed && BN_bn2binpad(ECDSA_SIG_get0_r(parsed), signature, 32) == 32 &&
             BN_bn2binpad(ECDSA_SIG_get0_s(parsed), signature + 32, 32) == 32;
        ECDSA_SIG_free(parsed);
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}

bool sshc_verify(sshc_key_t type, const uint8_t *public_key, size_t public_size, const void *data, size_t size,
                 const uint8_t signature[64])
{
    EVP_PKEY *key = NULL;
    uint8_t der[80];
    const uint8_t *checked = signature;
    size_t checked_size = 64;
    if (type == SSHC_KEY_ED25519 && public_size == 32) {
        key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, public_key, 32);
    } else if (type == SSHC_KEY_P256 && public_size == SSHC_P256_POINT_SIZE) {
        key = p256_key(NULL, public_key);
        ECDSA_SIG *packed = ECDSA_SIG_new();
        uint8_t *cursor = der;
        (void)ECDSA_SIG_set0(packed, BN_bin2bn(signature, 32, NULL), BN_bin2bn(signature + 32, 32, NULL));
        checked_size = (size_t)i2d_ECDSA_SIG(packed, &cursor);
        checked = der;
        ECDSA_SIG_free(packed);
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    const bool ok = key && ctx &&
                    EVP_DigestVerifyInit(ctx, NULL, type == SSHC_KEY_ED25519 ? NULL : EVP_sha256(), NULL, key) == 1 &&
                    EVP_DigestVerify(ctx, checked, checked_size, data, size) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}

bool sshc_verify_rsa(size_t digest_size, const uint8_t *modulus, size_t modulus_size, const uint8_t *exponent,
                     size_t exponent_size, const void *data, size_t size, const uint8_t *signature,
                     size_t signature_size)
{
    EVP_PKEY *key = NULL;
    OSSL_PARAM_BLD *build = OSSL_PARAM_BLD_new();
    BIGNUM *n = BN_bin2bn(modulus, (int)modulus_size, NULL), *e = BN_bin2bn(exponent, (int)exponent_size, NULL);
    OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_RSA_N, n);
    OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_RSA_E, e);
    OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(build);
    EVP_PKEY_CTX *import = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    const bool ok = EVP_PKEY_fromdata_init(import) == 1 && EVP_PKEY_fromdata(import, &key, EVP_PKEY_PUBLIC_KEY, params) == 1 &&
                    EVP_DigestVerifyInit(ctx, NULL, digest_size == 32U ? EVP_sha256() : EVP_sha512(), NULL, key) == 1 &&
                    EVP_DigestVerify(ctx, signature, signature_size, data, size) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_CTX_free(import);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(build);
    BN_free(n);
    BN_free(e);
    EVP_PKEY_free(key);
    return ok;
}
