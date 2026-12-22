/* Minimal helpers shared by the host tests. */
#pragma once
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int test_failures;

static inline size_t test_unhex(const char *hex, uint8_t *out, size_t capacity)
{
    size_t n = 0;
    while (hex[0] && hex[1]) {
        if (hex[0] == ' ' || hex[0] == '\n' || hex[0] == ':') { hex++; continue; }
        unsigned value;
        if (n >= capacity || sscanf(hex, "%2x", &value) != 1) { fprintf(stderr, "bad hex\n"); exit(2); }
        out[n++] = (uint8_t)value;
        hex += 2;
    }
    return n;
}

static inline void test_check_bytes(const char *name, const uint8_t *actual, const uint8_t *expected, size_t size)
{
    if (memcmp(actual, expected, size) == 0) return;
    test_failures++;
    fprintf(stderr, "FAIL %s\n  got: ", name);
    for (size_t i = 0; i < size; i++) fprintf(stderr, "%02x", actual[i]);
    fprintf(stderr, "\n  exp: ");
    for (size_t i = 0; i < size; i++) fprintf(stderr, "%02x", expected[i]);
    fprintf(stderr, "\n");
}

static inline void test_check_hex(const char *name, const uint8_t *actual, const char *expected_hex, size_t size)
{
    uint8_t expected[512];
    if (size > sizeof(expected) || test_unhex(expected_hex, expected, sizeof(expected)) != size) {
        test_failures++;
        fprintf(stderr, "FAIL %s: expected value has the wrong length\n", name);
        return;
    }
    test_check_bytes(name, actual, expected, size);
}

#define TEST_CHECK(condition) do { if (!(condition)) { test_failures++; \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); } } while (0)

static inline int test_result(const char *suite)
{
    if (test_failures) { fprintf(stderr, "%s: %d failure(s)\n", suite, test_failures); return 1; }
    printf("%s: ok\n", suite);
    return 0;
}
