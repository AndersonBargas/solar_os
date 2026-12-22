/* X25519 (RFC 7748) and Ed25519 (RFC 8032, pure Ed25519). */
#pragma once

#include "sshc_util.h"

/* Derive the X25519 public key for a 32-byte secret (clamped internally). */
void sshc_x25519_public(uint8_t public_key[32], const uint8_t secret[32]);

/* Compute the shared secret. Returns false, with shared zeroed, when the
 * result is all zero (peer sent a small-order point). Constant time in the
 * secret. */
bool sshc_x25519_shared(uint8_t shared[32], const uint8_t secret[32], const uint8_t peer_public[32]);

/* Derive the Ed25519 public key from its 32-byte seed. */
void sshc_ed25519_public(uint8_t public_key[32], const uint8_t seed[32]);

/* Deterministic signature over message. public_key must be the key derived
 * from seed. Constant time in the seed. */
void sshc_ed25519_sign(uint8_t signature[64], const uint8_t seed[32], const uint8_t public_key[32],
                       const void *message, size_t size);

/* Verify a signature. Rejects non-canonical S (S >= L) and public keys or R
 * values that fail to decode. May be variable time: all inputs are public. */
bool sshc_ed25519_verify(const uint8_t signature[64], const uint8_t public_key[32],
                         const void *message, size_t size);
