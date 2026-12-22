#include "ssh_cipher.h"

#include "sshc_chachapoly.h"

const ssh_cipher_suite_t ssh_cipher_suites[] = {
    {"chacha20-poly1305@openssh.com", SSH_CIPHER_CHACHA20_POLY1305, 64, 0, 8},
    {"aes128-ctr", SSH_CIPHER_AES_CTR, 16, 16, 16},
    {"aes256-ctr", SSH_CIPHER_AES_CTR, 32, 16, 16},
};
const size_t ssh_cipher_suite_count = sizeof(ssh_cipher_suites) / sizeof(ssh_cipher_suites[0]);

const ssh_mac_suite_t ssh_mac_suites[] = {
    {"hmac-sha2-256-etm@openssh.com", 32, true},
    {"hmac-sha2-512-etm@openssh.com", 64, true},
    {"hmac-sha2-256", 32, false},
    {"hmac-sha2-512", 64, false},
};
const size_t ssh_mac_suite_count = sizeof(ssh_mac_suites) / sizeof(ssh_mac_suites[0]);

void ssh_cipher_clear(ssh_cipher_t *cipher)
{
    sshc_wipe(cipher, sizeof(*cipher));
    cipher->block = 8;
    cipher->head = 4;
}

void ssh_cipher_setup(ssh_cipher_t *cipher, const ssh_cipher_suite_t *suite, const ssh_mac_suite_t *mac,
                      const uint8_t *key, const uint8_t *iv, const uint8_t *mac_key)
{
    ssh_cipher_clear(cipher);
    cipher->kind = suite->kind;
    cipher->block = suite->block;
    if (suite->kind == SSH_CIPHER_CHACHA20_POLY1305) {
        /* PROTOCOL.chacha20poly1305: the first half keys the payload, the
         * second half keys the packet length. */
        memcpy(cipher->u.chacha.main_key, key, 32);
        memcpy(cipher->u.chacha.header_key, key + 32, 32);
        cipher->aead = true;
        cipher->mac_size = 16;
        return;
    }
    (void)sshc_aes_init(&cipher->u.ctr.aes, key, suite->key_size);
    memcpy(cipher->u.ctr.counter, iv, 16);
    cipher->mac_size = mac->size;
    cipher->etm = mac->etm;
    cipher->head = mac->etm ? 4 : 16;
    if (mac->size == 32) sshc_hmac_sha256_init(&cipher->u.ctr.mac.sha256, mac_key, 32);
    else sshc_hmac_sha512_init(&cipher->u.ctr.mac.sha512, mac_key, 64);
}

static void chacha_nonce(uint32_t sequence, uint8_t nonce[8])
{
    memset(nonce, 0, 4);
    ssh_store_u32(nonce + 4, sequence);
}

/* Poly1305 over the encrypted length and payload, keyed by block zero. */
static void chacha_tag(const ssh_cipher_t *cipher, const uint8_t nonce[8],
                       const uint8_t *packet, size_t size, uint8_t tag[16])
{
    uint8_t poly_key[32];
    sshc_poly1305_t poly;
    memset(poly_key, 0, sizeof(poly_key));
    sshc_chacha20_xor(cipher->u.chacha.main_key, 0, nonce, poly_key, poly_key, sizeof(poly_key));
    sshc_poly1305_init(&poly, poly_key);
    sshc_poly1305_update(&poly, packet, size);
    sshc_poly1305_final(&poly, tag);
    sshc_wipe(poly_key, sizeof(poly_key));
}

/* HMAC over sequence || data. */
static void ctr_mac(ssh_cipher_t *cipher, uint32_t sequence, const uint8_t *data, size_t size, uint8_t *mac)
{
    uint8_t prefix[4];
    ssh_store_u32(prefix, sequence);
    if (cipher->mac_size == 32) {
        sshc_hmac_sha256_start(&cipher->u.ctr.mac.sha256);
        sshc_hmac_sha256_update(&cipher->u.ctr.mac.sha256, prefix, 4);
        sshc_hmac_sha256_update(&cipher->u.ctr.mac.sha256, data, size);
        sshc_hmac_sha256_final(&cipher->u.ctr.mac.sha256, mac);
    } else {
        sshc_hmac_sha512_start(&cipher->u.ctr.mac.sha512);
        sshc_hmac_sha512_update(&cipher->u.ctr.mac.sha512, prefix, 4);
        sshc_hmac_sha512_update(&cipher->u.ctr.mac.sha512, data, size);
        sshc_hmac_sha512_final(&cipher->u.ctr.mac.sha512, mac);
    }
}

size_t ssh_cipher_seal(ssh_cipher_t *cipher, uint32_t sequence, uint8_t *packet, size_t size)
{
    switch (cipher->kind) {
    case SSH_CIPHER_CHACHA20_POLY1305: {
        uint8_t nonce[8];
        chacha_nonce(sequence, nonce);
        sshc_chacha20_xor(cipher->u.chacha.header_key, 0, nonce, packet, packet, 4);
        sshc_chacha20_xor(cipher->u.chacha.main_key, 1, nonce, packet + 4, packet + 4, size - 4);
        chacha_tag(cipher, nonce, packet, size, packet + size);
        break;
    }
    case SSH_CIPHER_AES_CTR:
        if (cipher->etm) {
            sshc_aes_ctr_xor(&cipher->u.ctr.aes, cipher->u.ctr.counter, packet + 4, packet + 4, size - 4);
            ctr_mac(cipher, sequence, packet, size, packet + size);
        } else {
            ctr_mac(cipher, sequence, packet, size, packet + size);
            sshc_aes_ctr_xor(&cipher->u.ctr.aes, cipher->u.ctr.counter, packet, packet, size);
        }
        break;
    default:
        break;
    }
    return size + cipher->mac_size;
}

uint32_t ssh_cipher_length(ssh_cipher_t *cipher, uint32_t sequence, uint8_t *packet)
{
    if (cipher->kind == SSH_CIPHER_CHACHA20_POLY1305) {
        uint8_t nonce[8], length[4];
        chacha_nonce(sequence, nonce);
        sshc_chacha20_xor(cipher->u.chacha.header_key, 0, nonce, packet, length, 4);
        return ssh_load_u32(length);
    }
    if (cipher->kind == SSH_CIPHER_AES_CTR && !cipher->etm) {
        sshc_aes_ctr_xor(&cipher->u.ctr.aes, cipher->u.ctr.counter, packet, packet, 16);
    }
    return ssh_load_u32(packet);
}

bool ssh_cipher_open(ssh_cipher_t *cipher, uint32_t sequence, uint8_t *packet, uint32_t packet_length)
{
    const size_t size = 4U + (size_t)packet_length;
    uint8_t mac[SSH_CIPHER_MAC_MAX];
    switch (cipher->kind) {
    case SSH_CIPHER_CHACHA20_POLY1305: {
        uint8_t nonce[8];
        chacha_nonce(sequence, nonce);
        chacha_tag(cipher, nonce, packet, size, mac);
        if (!sshc_ct_equal(mac, packet + size, 16)) return false;
        sshc_chacha20_xor(cipher->u.chacha.main_key, 1, nonce, packet + 4, packet + 4, size - 4);
        ssh_store_u32(packet, packet_length);
        return true;
    }
    case SSH_CIPHER_AES_CTR:
        if (cipher->etm) {
            ctr_mac(cipher, sequence, packet, size, mac);
            if (!sshc_ct_equal(mac, packet + size, cipher->mac_size)) return false;
            sshc_aes_ctr_xor(&cipher->u.ctr.aes, cipher->u.ctr.counter, packet + 4, packet + 4, size - 4);
            return true;
        }
        /* The first block was decrypted to learn the length. */
        sshc_aes_ctr_xor(&cipher->u.ctr.aes, cipher->u.ctr.counter, packet + 16, packet + 16, size - 16);
        ctr_mac(cipher, sequence, packet, size, mac);
        return sshc_ct_equal(mac, packet + size, cipher->mac_size);
    default:
        return true;
    }
}
