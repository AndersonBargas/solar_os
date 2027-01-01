/* sshc.h on the SolarOS firmware: SHA-256 from the crypto service, AES from
 * the SoC's accelerator where the SDK enables it, HMAC from mbedTLS, and
 * ChaCha20, Poly1305, key agreement and signatures from the functions the
 * native "crypto" service also offers to modules. */
#include "sshc.h"

#include "solar_os_config.h"
#include "solar_os_native_crypto_ops.h"
#include "solar_os_secure_wipe.h"

#define OK(call) ((call) == SOLAR_OS_NATIVE_OK)

void sshc_wipe(void *data, size_t size)
{
    solar_os_secure_wipe(data, size);
}

bool sshc_random(uint8_t *out, size_t size)
{
    return OK(solar_os_native_crypto_secure_random(out, size));
}

/* ---- SHA-256 ---- */

void sshc_sha256(const void *data, size_t size, uint8_t out[32])
{
    (void)solar_os_crypto_sha256_once(data, size, out);
}

void sshc_sha256_init(sshc_sha256_t *hash)
{
    solar_os_crypto_sha256_free(&hash->state);
    (void)solar_os_crypto_sha256_start(&hash->state);
}

void sshc_sha256_copy(sshc_sha256_t *to, const sshc_sha256_t *from)
{
    solar_os_crypto_sha256_free(&to->state);
    (void)solar_os_crypto_sha256_clone(&to->state, &from->state);
}

void sshc_sha256_update(sshc_sha256_t *hash, const void *data, size_t size)
{
    (void)solar_os_crypto_sha256_update(&hash->state, data, size);
}

void sshc_sha256_final(sshc_sha256_t *hash, uint8_t out[32])
{
    (void)solar_os_crypto_sha256_finish(&hash->state, out);
    solar_os_crypto_sha256_free(&hash->state);
}

void sshc_sha256_close(sshc_sha256_t *hash)
{
    solar_os_crypto_sha256_free(&hash->state);
}

/* ---- HMAC ---- */

bool sshc_hmac_open(sshc_hmac_t *hmac, size_t size, const uint8_t *key)
{
    sshc_hmac_close(hmac);
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(size == 32U ? MBEDTLS_MD_SHA256 : MBEDTLS_MD_SHA512);
    if (!info) return false;
    mbedtls_md_init(&hmac->md);
    hmac->open = true;
#if defined(SOLAR_OS_SDK_PSA_CRYPTO)
    int result = mbedtls_md_setup(&hmac->md, info, 0);
    if (!result) result = mbedtls_md_hmac_setup(&hmac->md, info);
#else
    int result = mbedtls_md_setup(&hmac->md, info, 1);
#endif
    if (!result) result = mbedtls_md_hmac_starts(&hmac->md, key, size);
    if (result) sshc_hmac_close(hmac);
    return !result;
}

void sshc_hmac_update(sshc_hmac_t *hmac, const void *data, size_t size)
{
    if (hmac->open) (void)mbedtls_md_hmac_update(&hmac->md, data, size);
}

void sshc_hmac_finish(sshc_hmac_t *hmac, uint8_t *mac)
{
    if (!hmac->open) return;
    (void)mbedtls_md_hmac_finish(&hmac->md, mac);
    (void)mbedtls_md_hmac_reset(&hmac->md);
}

void sshc_hmac_close(sshc_hmac_t *hmac)
{
    if (hmac->open) mbedtls_md_free(&hmac->md);
    hmac->open = false;
}

/* ---- AES-CTR ---- */

bool sshc_aes_ctr_open(sshc_aes_ctr_t *aes, const uint8_t *key, size_t key_size, const uint8_t counter[16])
{
    sshc_aes_ctr_close(aes);
    esp_aes_init(&aes->aes);
    aes->open = true;
    aes->offset = 0;
    memcpy(aes->counter, counter, sizeof(aes->counter));
    if (esp_aes_setkey(&aes->aes, key, (unsigned)key_size * 8U)) sshc_aes_ctr_close(aes);
    return aes->open;
}

void sshc_aes_ctr_xor(sshc_aes_ctr_t *aes, const uint8_t *in, uint8_t *out, size_t size)
{
    if (aes->open && size) {
        (void)esp_aes_crypt_ctr(&aes->aes, size, &aes->offset, aes->counter, aes->block, in, out);
    }
}

void sshc_aes_ctr_close(sshc_aes_ctr_t *aes)
{
    if (aes->open) esp_aes_free(&aes->aes);
    solar_os_secure_wipe(aes, sizeof(*aes));
}

/* ---- ChaCha20 and Poly1305 ---- */

void sshc_chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[8],
                       const uint8_t *in, uint8_t *out, size_t size)
{
    uint8_t wide[12] = {0};
    memcpy(wide + 4, nonce, 8);
    (void)solar_os_native_crypto_chacha20(key, counter, wide, in, size, out);
}

void sshc_poly1305(const uint8_t key[32], const void *data, size_t size, uint8_t tag[16])
{
    (void)solar_os_native_crypto_poly1305(key, data, size, tag);
}

/* ---- keys ---- */

static uint32_t key_type(sshc_key_t type)
{
    return type == SSHC_KEY_X25519 ? SOLAR_OS_NATIVE_CRYPTO_KEY_X25519 :
           type == SSHC_KEY_ED25519 ? SOLAR_OS_NATIVE_CRYPTO_KEY_ED25519 : SOLAR_OS_NATIVE_CRYPTO_KEY_P256;
}

bool sshc_key_public(sshc_key_t type, const uint8_t secret[32], uint8_t *public_key, size_t capacity)
{
    return OK(solar_os_native_crypto_key_public(key_type(type), secret, public_key, capacity));
}

bool sshc_key_agree(sshc_key_t type, const uint8_t secret[32], const uint8_t *peer, size_t peer_size,
                    uint8_t shared[32])
{
    return OK(solar_os_native_crypto_key_agree(key_type(type), secret, peer, peer_size, shared));
}

bool sshc_sign(sshc_key_t type, const uint8_t secret[32], const void *data, size_t size, uint8_t signature[64])
{
    return OK(solar_os_native_crypto_sign(key_type(type), secret, data, size, signature));
}

bool sshc_verify(sshc_key_t type, const uint8_t *public_key, size_t public_size, const void *data, size_t size,
                 const uint8_t signature[64])
{
    return OK(solar_os_native_crypto_verify(key_type(type), public_key, public_size, data, size, signature));
}

bool sshc_verify_rsa(size_t digest_size, const uint8_t *modulus, size_t modulus_size, const uint8_t *exponent,
                     size_t exponent_size, const void *data, size_t size, const uint8_t *signature,
                     size_t signature_size)
{
    return OK(solar_os_native_crypto_verify_rsa(
        digest_size == 32U ? SOLAR_OS_NATIVE_CRYPTO_SHA256 : SOLAR_OS_NATIVE_CRYPTO_SHA512, modulus, modulus_size,
        exponent, exponent_size, data, size, signature, signature_size));
}
