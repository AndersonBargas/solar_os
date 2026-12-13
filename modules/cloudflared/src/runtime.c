#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

/* The ESP32-S3 Xtensa toolchain emits libgcc helpers for 64-bit arithmetic.
 * External ELF jobs do not link libgcc, so provide the subset used by BearSSL
 * and this module. The implementations use 32-bit limbs so they do not
 * recursively call the helpers they provide. */

typedef struct {
    uint32_t lo;
    uint32_t hi;
} u64_limbs;

static u64_limbs u64_split(uint64_t value)
{
    union {
        uint64_t value;
        u64_limbs limbs;
    } bits;
    bits.value = value;
    return bits.limbs;
}

static uint64_t u64_join(u64_limbs limbs)
{
    union {
        uint64_t value;
        u64_limbs limbs;
    } bits;
    bits.limbs = limbs;
    return bits.value;
}

static u64_limbs u64_shl1(u64_limbs value)
{
    value.hi = (value.hi << 1) | (value.lo >> 31);
    value.lo <<= 1;
    return value;
}

static bool u64_ge(u64_limbs left, u64_limbs right)
{
    return left.hi > right.hi || (left.hi == right.hi && left.lo >= right.lo);
}

static u64_limbs u64_sub(u64_limbs left, u64_limbs right)
{
    const uint32_t borrow = left.lo < right.lo;
    left.lo -= right.lo;
    left.hi = left.hi - right.hi - borrow;
    return left;
}

static u64_limbs u64_add_bit(u64_limbs value, uint32_t bit)
{
    value.lo |= bit;
    return value;
}

static u64_limbs u64_or_bit(u64_limbs value, int bit)
{
    if (bit >= 32) value.hi |= (uint32_t)1U << (bit - 32);
    else value.lo |= (uint32_t)1U << bit;
    return value;
}

static uint64_t u64_negate(uint64_t value)
{
    u64_limbs limbs = u64_split(value);
    limbs.lo = ~limbs.lo + 1U;
    limbs.hi = ~limbs.hi + (limbs.lo == 0U ? 1U : 0U);
    return u64_join(limbs);
}

static uint64_t unsigned_divmod(uint64_t numerator, uint64_t denominator,
                                uint64_t *remainder)
{
    u64_limbs n = u64_split(numerator);
    const u64_limbs d = u64_split(denominator);
    u64_limbs quotient = {0, 0};
    u64_limbs rest = {0, 0};
    if (denominator == 0) {
        if (remainder) *remainder = 0;
        return 0;
    }
    for (int bit = 63; bit >= 0; bit--) {
        rest = u64_shl1(rest);
        const uint32_t value_bit = bit >= 32 ?
            (n.hi >> (bit - 32)) & 1U : (n.lo >> bit) & 1U;
        rest = u64_add_bit(rest, value_bit);
        if (u64_ge(rest, d)) {
            rest = u64_sub(rest, d);
            quotient = u64_or_bit(quotient, bit);
        }
    }
    if (remainder) *remainder = u64_join(rest);
    return u64_join(quotient);
}

uint64_t __ashldi3(uint64_t value, int shift)
{
    u64_limbs limbs = u64_split(value);
    if (shift <= 0) return value;
    if (shift >= 64) return 0;
    if (shift >= 32) {
        limbs.hi = limbs.lo << (shift - 32);
        limbs.lo = 0;
    } else {
        limbs.hi = (limbs.hi << shift) | (limbs.lo >> (32 - shift));
        limbs.lo <<= shift;
    }
    return u64_join(limbs);
}

uint64_t __lshrdi3(uint64_t value, int shift)
{
    u64_limbs limbs = u64_split(value);
    if (shift <= 0) return value;
    if (shift >= 64) return 0;
    if (shift >= 32) {
        limbs.lo = limbs.hi >> (shift - 32);
        limbs.hi = 0;
    } else {
        limbs.lo = (limbs.lo >> shift) | (limbs.hi << (32 - shift));
        limbs.hi >>= shift;
    }
    return u64_join(limbs);
}

uint32_t __bswapsi2(uint32_t value)
{
    volatile uint32_t input = value;
    uint32_t output = 0;
    for (unsigned i = 0; i < 4; i++) {
        output = (output << 8) | (input & 0xffU);
        input >>= 8;
    }
    return output;
}

uint64_t __bswapdi2(uint64_t value)
{
    u64_limbs limbs = u64_split(value);
    const uint32_t low = __bswapsi2(limbs.hi);
    const uint32_t high = __bswapsi2(limbs.lo);
    limbs.lo = low;
    limbs.hi = high;
    return u64_join(limbs);
}

uint64_t __udivdi3(uint64_t numerator, uint64_t denominator)
{
    return unsigned_divmod(numerator, denominator, NULL);
}

uint64_t __umoddi3(uint64_t numerator, uint64_t denominator)
{
    uint64_t remainder = 0;
    (void)unsigned_divmod(numerator, denominator, &remainder);
    return remainder;
}

int64_t __divdi3(int64_t numerator, int64_t denominator)
{
    const bool negative = (numerator < 0) != (denominator < 0);
    const uint64_t n = numerator < 0 ? u64_negate((uint64_t)numerator) : (uint64_t)numerator;
    const uint64_t d = denominator < 0 ? u64_negate((uint64_t)denominator) : (uint64_t)denominator;
    const uint64_t quotient = unsigned_divmod(n, d, NULL);
    return negative ? (int64_t)u64_negate(quotient) : (int64_t)quotient;
}

int64_t __moddi3(int64_t numerator, int64_t denominator)
{
    const bool negative = numerator < 0;
    const uint64_t n = numerator < 0 ? u64_negate((uint64_t)numerator) : (uint64_t)numerator;
    const uint64_t d = denominator < 0 ? u64_negate((uint64_t)denominator) : (uint64_t)denominator;
    uint64_t rest = 0;
    (void)unsigned_divmod(n, d, &rest);
    return negative ? (int64_t)u64_negate(rest) : (int64_t)rest;
}
