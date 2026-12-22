/* Private to sshc_p256.c and its host test: the fixed-base comb table.
 *
 * Entry t - 1, for t in 1..63, is the affine point
 *     sum over j in 0..5 of bit_j(t) * 2^(SSHC_P256_COMB_SPACING * j) * G
 * as 8 little-endian 32-bit limbs of X followed by 8 of Y. The host test
 * recomputes every entry through sshc_p256_public. */
#pragma once

#include "sshc_util.h"

#define SSHC_P256_COMB_TEETH 6U
#define SSHC_P256_COMB_SPACING 43U
#define SSHC_P256_COMB_ENTRIES 63U

extern const uint32_t sshc_p256_comb_table[SSHC_P256_COMB_ENTRIES][16];
