/* Shared helpers for the self-contained SSH crypto primitives.
 *
 * Everything under crypto/ is freestanding C11: it may use only <stdint.h>,
 * <stddef.h>, <stdbool.h> and memcpy/memmove/memset/memcmp from <string.h>.
 * No allocation, no mutable globals, no floating point, no VLAs, no __int128. */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Overwrite secret material with stores the optimizer must keep. */
static inline void sshc_wipe(void *buffer, size_t size)
{
    volatile uint8_t *bytes = (volatile uint8_t *)buffer;
    while (size--) *bytes++ = 0;
}

/* Constant-time comparison. Returns true when the buffers are equal. */
static inline bool sshc_ct_equal(const void *a, const void *b, size_t size)
{
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    uint32_t diff = 0;
    for (size_t i = 0; i < size; i++) diff |= (uint32_t)(x[i] ^ y[i]);
    return ((diff - 1U) >> 31) != 0U;
}

static inline uint32_t sshc_load32_be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static inline void sshc_store32_be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static inline uint64_t sshc_load64_be(const uint8_t *p)
{
    return ((uint64_t)sshc_load32_be(p) << 32) | sshc_load32_be(p + 4);
}

static inline void sshc_store64_be(uint8_t *p, uint64_t v)
{
    sshc_store32_be(p, (uint32_t)(v >> 32)); sshc_store32_be(p + 4, (uint32_t)v);
}

static inline uint32_t sshc_load32_le(const uint8_t *p)
{
    return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) | ((uint32_t)p[1] << 8) | p[0];
}

static inline void sshc_store32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
