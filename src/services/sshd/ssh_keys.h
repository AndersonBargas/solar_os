/* Public key formats (RFC 4253 section 6.6, RFC 5656, RFC 8332, RFC 8709):
 * host key blobs and signatures, client signature verification, and
 * authorized_keys matching. */
#pragma once

#include "ssh.h"

typedef enum {
    SSH_HOSTKEY_ED25519 = 0,
    SSH_HOSTKEY_ECDSA_P256,
    SSH_HOSTKEY_COUNT,
} ssh_hostkey_algorithm_t;

extern const char *const ssh_hostkey_names[SSH_HOSTKEY_COUNT];

/* Signature algorithms accepted from clients, for server-sig-algs. */
#define SSH_CLIENT_SIGNATURE_ALGORITHMS "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256"

/* Write the public host key blob (without an outer length). */
void ssh_hostkey_put_blob(const ssh_host_keys_t *keys, unsigned algorithm, ssh_writer_t *writer);
/* Write the signature blob over the exchange hash. Returns false on failure. */
bool ssh_hostkey_put_signature(const ssh_host_keys_t *keys, unsigned algorithm,
                               const uint8_t exchange_hash[32], ssh_writer_t *writer);

/* Verify a client signature. algorithm is the public key algorithm name of
 * the request (which, for RSA, selects the hash), blob the public key, and
 * signature the signature blob. Unsupported or mismatched inputs fail. */
bool ssh_key_verify(ssh_view_t algorithm, ssh_view_t blob, ssh_view_t signature,
                    const uint8_t *data, size_t size);
/* Could ssh_key_verify succeed for this algorithm and key? Used to answer
 * a public key query before the client signs. */
bool ssh_key_usable(ssh_view_t algorithm, ssh_view_t blob);

/* Does the authorized_keys text list this public key blob? Lines are
 * "keytype base64 [comment]"; blank lines, comments and lines that begin
 * with options are skipped (options are not supported, so such keys are
 * never granted more than they asked for). No allocation. */
bool ssh_authorized_keys_match(const char *text, size_t size, ssh_view_t blob);

/* Format the SHA-256 fingerprint of a key blob as "SHA256:<base64>".
 * capacity must be at least 51. */
void ssh_key_fingerprint(const uint8_t *blob, size_t size, char *out, size_t capacity);
