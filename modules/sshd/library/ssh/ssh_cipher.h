/* SSH binary packet protection (RFC 4253 section 6).
 *
 * One ssh_cipher_t protects one direction. A packet in memory is
 *     uint32 packet_length | byte padding_length | payload | padding | mac
 * and is sealed or opened in place. Three constructions are supported:
 *   - chacha20-poly1305@openssh.com (AEAD, encrypted length)
 *   - aes128-ctr / aes256-ctr with hmac-sha2-256 / hmac-sha2-512, either
 *     encrypt-and-MAC (RFC 4253) or encrypt-then-MAC (*-etm@openssh.com)
 *   - none, used until the first key exchange completes */
#pragma once

#include "ssh_wire.h"
#include "sshc_aes.h"
#include "sshc_sha2.h"

#define SSH_CIPHER_KEY_MAX 64U  /* Longest derived key: chacha20-poly1305, hmac-sha2-512. */
#define SSH_CIPHER_IV_MAX 16U
#define SSH_CIPHER_MAC_MAX 64U

typedef enum {
    SSH_CIPHER_NONE = 0,
    SSH_CIPHER_CHACHA20_POLY1305,
    SSH_CIPHER_AES_CTR,
} ssh_cipher_kind_t;

typedef struct {
    const char *name;
    uint8_t kind;      /* ssh_cipher_kind_t */
    uint8_t key_size;  /* Bytes of derived key material. */
    uint8_t iv_size;
    uint8_t block;     /* Padding granularity. */
} ssh_cipher_suite_t;

typedef struct {
    const char *name;
    uint8_t size;      /* MAC and key bytes: 32 or 64. */
    bool etm;
} ssh_mac_suite_t;

extern const ssh_cipher_suite_t ssh_cipher_suites[];
extern const size_t ssh_cipher_suite_count;
extern const ssh_mac_suite_t ssh_mac_suites[];
extern const size_t ssh_mac_suite_count;

typedef struct {
    uint8_t kind;      /* ssh_cipher_kind_t */
    uint8_t block;     /* Padding granularity. */
    uint8_t mac_size;  /* Trailer bytes after the packet. */
    uint8_t head;      /* Bytes needed before the packet length is known. */
    bool etm;          /* The length is clear and outside the padded region. */
    bool aead;         /* The length is outside the padded region. */
    union {
        struct {
            uint8_t main_key[32], header_key[32];
        } chacha;
        struct {
            sshc_aes_t aes;
            uint8_t counter[16];
            union {
                sshc_hmac_sha256_t sha256;
                sshc_hmac_sha512_t sha512;
            } mac;
        } ctr;
    } u;
} ssh_cipher_t;

/* Install keys. mac is NULL for an AEAD cipher. Key material is copied. */
void ssh_cipher_setup(ssh_cipher_t *cipher, const ssh_cipher_suite_t *suite, const ssh_mac_suite_t *mac,
                      const uint8_t *key, const uint8_t *iv, const uint8_t *mac_key);
void ssh_cipher_clear(ssh_cipher_t *cipher);

/* True when the length field is not part of the block-aligned region. */
static inline bool ssh_cipher_length_outside(const ssh_cipher_t *cipher)
{
    return cipher->aead || cipher->etm;
}

/* Protect a complete plaintext packet of `size` bytes (length field
 * included) in place and append the MAC. Returns the wire size. The buffer
 * needs mac_size spare bytes. */
size_t ssh_cipher_seal(ssh_cipher_t *cipher, uint32_t sequence, uint8_t *packet, size_t size);

/* Recover packet_length from the first `head` bytes. For encrypt-and-MAC
 * CTR this decrypts the first block in place, so call it exactly once per
 * packet. */
uint32_t ssh_cipher_length(ssh_cipher_t *cipher, uint32_t sequence, uint8_t *packet);

/* Authenticate and decrypt a whole packet (4 + packet_length + mac_size
 * bytes) in place, after ssh_cipher_length. Returns false on a bad MAC. */
bool ssh_cipher_open(ssh_cipher_t *cipher, uint32_t sequence, uint8_t *packet, uint32_t packet_length);
