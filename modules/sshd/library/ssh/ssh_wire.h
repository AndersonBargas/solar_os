/* SSH binary encoding (RFC 4251 section 5): bounded reader and writer.
 *
 * A reader never reads past its end: a short input sets the sticky `bad`
 * flag and yields zeros, so a parser can decode a whole message and test the
 * flag once. A writer never writes past its end and reports overflow the
 * same way. Strings are returned as views into the message; nothing is
 * copied. */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    const uint8_t *data;
    size_t size;
} ssh_view_t;

typedef struct {
    const uint8_t *at, *end;
    bool bad;
} ssh_reader_t;

typedef struct {
    uint8_t *start, *at, *end;
    bool bad;
} ssh_writer_t;

/* The module runtime offers only memcpy, memmove, memset, memcmp and
 * strlen, so the two other string helpers the server needs live here. */
static inline const uint8_t *ssh_find_byte(const uint8_t *data, size_t size, uint8_t byte)
{
    for (size_t i = 0; i < size; i++) {
        if (data[i] == byte) return data + i;
    }
    return NULL;
}

static inline bool ssh_text_equal(const char *a, const char *b)
{
    const size_t size = strlen(a);
    return strlen(b) == size && memcmp(a, b, size) == 0;
}

static inline ssh_reader_t ssh_reader(const uint8_t *data, size_t size)
{
    return (ssh_reader_t){data, data + size, false};
}

static inline size_t ssh_reader_left(const ssh_reader_t *r)
{
    return (size_t)(r->end - r->at);
}

static inline const uint8_t *ssh_get_raw(ssh_reader_t *r, size_t size)
{
    if (r->bad || ssh_reader_left(r) < size) {
        r->bad = true;
        return NULL;
    }
    const uint8_t *data = r->at;
    r->at += size;
    return data;
}

static inline uint8_t ssh_get_u8(ssh_reader_t *r)
{
    const uint8_t *p = ssh_get_raw(r, 1);
    return p ? p[0] : 0;
}

static inline bool ssh_get_bool(ssh_reader_t *r)
{
    return ssh_get_u8(r) != 0;
}

static inline uint32_t ssh_get_u32(ssh_reader_t *r)
{
    const uint8_t *p = ssh_get_raw(r, 4);
    return p ? ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3] : 0;
}

static inline uint64_t ssh_get_u64(ssh_reader_t *r)
{
    const uint64_t high = ssh_get_u32(r);
    return (high << 32) | ssh_get_u32(r);
}

static inline ssh_view_t ssh_get_string(ssh_reader_t *r)
{
    const uint32_t size = ssh_get_u32(r);
    const uint8_t *data = ssh_get_raw(r, size);
    return data ? (ssh_view_t){data, size} : (ssh_view_t){NULL, 0};
}

/* Unsigned big integer: the magnitude without sign padding. A negative
 * value marks the reader bad. */
static inline ssh_view_t ssh_get_mpint(ssh_reader_t *r)
{
    ssh_view_t v = ssh_get_string(r);
    if (v.size && (v.data[0] & 0x80)) r->bad = true;
    while (v.size && v.data[0] == 0) { v.data++; v.size--; }
    return v;
}

static inline bool ssh_view_is(ssh_view_t v, const char *text)
{
    const size_t size = strlen(text);
    return v.size == size && memcmp(v.data, text, size) == 0;
}

/* Copy a string view into a NUL-terminated buffer. Fails when it does not
 * fit or contains a NUL byte. */
static inline bool ssh_view_copy(ssh_view_t v, char *out, size_t capacity)
{
    if (v.size >= capacity || ssh_find_byte(v.data, v.size, 0)) return false;
    if (v.size) memcpy(out, v.data, v.size);
    out[v.size] = '\0';
    return true;
}

static inline ssh_writer_t ssh_writer(uint8_t *data, size_t capacity)
{
    return (ssh_writer_t){data, data, data + capacity, false};
}

static inline size_t ssh_writer_size(const ssh_writer_t *w)
{
    return (size_t)(w->at - w->start);
}

static inline uint8_t *ssh_put_space(ssh_writer_t *w, size_t size)
{
    if (w->bad || (size_t)(w->end - w->at) < size) {
        w->bad = true;
        return NULL;
    }
    uint8_t *data = w->at;
    w->at += size;
    return data;
}

static inline void ssh_put_raw(ssh_writer_t *w, const void *data, size_t size)
{
    uint8_t *p = ssh_put_space(w, size);
    if (p && size) memcpy(p, data, size);
}

static inline void ssh_put_u8(ssh_writer_t *w, uint8_t value)
{
    uint8_t *p = ssh_put_space(w, 1);
    if (p) p[0] = value;
}

static inline void ssh_store_u32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value >> 24); p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8); p[3] = (uint8_t)value;
}

static inline uint32_t ssh_load_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static inline void ssh_put_u32(ssh_writer_t *w, uint32_t value)
{
    uint8_t *p = ssh_put_space(w, 4);
    if (p) ssh_store_u32(p, value);
}

static inline void ssh_put_u64(ssh_writer_t *w, uint64_t value)
{
    ssh_put_u32(w, (uint32_t)(value >> 32));
    ssh_put_u32(w, (uint32_t)value);
}

static inline void ssh_put_string(ssh_writer_t *w, const void *data, size_t size)
{
    ssh_put_u32(w, (uint32_t)size);
    ssh_put_raw(w, data, size);
}

static inline void ssh_put_cstring(ssh_writer_t *w, const char *text)
{
    ssh_put_string(w, text, strlen(text));
}

/* Unsigned big-endian magnitude as an mpint: leading zeros are dropped and
 * one zero byte is prepended when the top bit is set. */
static inline void ssh_put_mpint(ssh_writer_t *w, const uint8_t *magnitude, size_t size)
{
    while (size && magnitude[0] == 0) { magnitude++; size--; }
    const bool pad = size && (magnitude[0] & 0x80);
    ssh_put_u32(w, (uint32_t)(size + (pad ? 1U : 0U)));
    if (pad) ssh_put_u8(w, 0);
    ssh_put_raw(w, magnitude, size);
}

/* Reserve a length prefix to be filled by ssh_put_string_end once the body
 * has been written. */
static inline uint8_t *ssh_put_string_begin(ssh_writer_t *w)
{
    return ssh_put_space(w, 4);
}

static inline void ssh_put_string_end(ssh_writer_t *w, uint8_t *mark)
{
    if (mark && !w->bad) ssh_store_u32(mark, (uint32_t)(w->at - mark - 4));
}
