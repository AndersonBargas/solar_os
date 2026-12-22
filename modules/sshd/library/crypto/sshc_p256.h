/* NIST P-256 (secp256r1): ECDH and ECDSA with deterministic nonces
 * (RFC 6979, HMAC-SHA-256). Points use the uncompressed SEC1 encoding
 * 0x04 || X || Y (65 bytes); scalars and coordinates are 32-byte big endian. */
#pragma once

#include "sshc_util.h"

#define SSHC_P256_POINT_SIZE 65U
#define SSHC_P256_SCALAR_SIZE 32U

/* Returns false when the secret is zero or not below the group order. */
bool sshc_p256_public(uint8_t public_point[SSHC_P256_POINT_SIZE], const uint8_t secret[32]);

/* ECDH: writes the X coordinate of secret * peer. Returns false, with the
 * output zeroed, when the peer point is malformed, not on the curve or the
 * point at infinity, or when the secret is invalid. Constant time in the
 * secret. */
bool sshc_p256_shared(uint8_t shared_x[32], const uint8_t secret[32],
                      const uint8_t peer_point[SSHC_P256_POINT_SIZE]);

/* ECDSA over a message digest (leftmost 32 bytes are used when longer).
 * Deterministic per RFC 6979. Constant time in the secret and the nonce. */
bool sshc_p256_sign(uint8_t r[32], uint8_t s[32], const uint8_t secret[32],
                    const uint8_t *digest, size_t digest_size);

/* Verify r, s against the public point. Rejects r or s outside [1, n-1] and
 * invalid points. May be variable time: all inputs are public. */
bool sshc_p256_verify(const uint8_t r[32], const uint8_t s[32],
                      const uint8_t public_point[SSHC_P256_POINT_SIZE],
                      const uint8_t *digest, size_t digest_size);
