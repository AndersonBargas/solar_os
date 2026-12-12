#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "hpack.h"

static void test_huffman_fixtures(void)
{
    hpack_context context;
    hpack_context_init(&context);
    hpack_list list;

    /* RFC 7541 C.4.1: GET http / www.example.com */
    const uint8_t encoded[] = {0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3,
                               0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab,
                               0x90, 0xf4, 0xff};
    assert(hpack_decode(&context, encoded, sizeof(encoded), &list, NULL, 0) == 0);
    assert(list.count == 4);
    assert(strcmp(list.fields[0].name, ":method") == 0);
    assert(strcmp(list.fields[0].value, "GET") == 0);
    assert(strcmp(list.fields[3].name, ":authority") == 0);
    assert(strcmp(list.fields[3].value, "www.example.com") == 0);

    hpack_context_reset(&context);
    /* Literal without indexing (0x00), name "x", huffman value "www.example.com". */
    const uint8_t custom[] = {0x00, 0x01, 'x', 0x8c, 0xf1, 0xe3, 0xc2, 0xe5,
                              0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff};
    assert(hpack_decode(&context, custom, sizeof(custom), &list, NULL, 0) == 0);
    assert(list.count == 1);
    assert(strcmp(list.fields[0].name, "x") == 0);
    assert(strcmp(list.fields[0].value, "www.example.com") == 0);
}

static void test_literal_roundtrip(void)
{
    hpack_context context;
    hpack_context_init(&context);
    uint8_t block[512];
    size_t length = 0;
    assert(hpack_encode_field(block, sizeof(block), &length, ":status", "201") == 0);
    size_t amount = 0;
    assert(hpack_encode_field(block + length, sizeof(block) - length, &amount,
                              "content-type", "text/plain") == 0);
    length += amount;
    hpack_list list;
    assert(hpack_decode(&context, block, length, &list, NULL, 0) == 0);
    assert(list.count == 2);
    assert(strcmp(list.fields[0].name, ":status") == 0);
    assert(strcmp(list.fields[0].value, "201") == 0);
    assert(strcmp(list.fields[1].name, "content-type") == 0);
    assert(strcmp(list.fields[1].value, "text/plain") == 0);
}

static void test_dynamic_table(void)
{
    hpack_context context;
    hpack_context_init(&context);
    /* Incremental indexing with literal name "custom-key", value "custom-value". */
    const uint8_t block[] = {
        0x40, 0x0a, 'c', 'u', 's', 't', 'o', 'm', '-', 'k', 'e', 'y',
        0x0c, 'c', 'u', 's', 't', 'o', 'm', '-', 'v', 'a', 'l', 'u', 'e',
        0xbe, /* indexed dynamic entry 62 */
    };
    hpack_list list;
    assert(hpack_decode(&context, block, sizeof(block), &list, NULL, 0) == 0);
    assert(list.count == 2);
    assert(strcmp(list.fields[0].name, "custom-key") == 0);
    assert(strcmp(list.fields[0].value, "custom-value") == 0);
    assert(strcmp(list.fields[1].name, "custom-key") == 0);
    assert(strcmp(list.fields[1].value, "custom-value") == 0);
    assert(context.entry_count == 1);
}

static void test_rejects_bad_input(void)
{
    hpack_context context;
    hpack_context_init(&context);
    hpack_list list;
    const uint8_t bad_index[] = {0xff, 0x00}; /* index 128 is beyond the table */
    assert(hpack_decode(&context, bad_index, sizeof(bad_index), &list, NULL, 0) != 0);
    const uint8_t truncated[] = {0x00, 0x05, 'a'};
    assert(hpack_decode(&context, truncated, sizeof(truncated), &list, NULL, 0) != 0);
}

int main(void)
{
    test_huffman_fixtures();
    test_literal_roundtrip();
    test_dynamic_table();
    test_rejects_bad_input();
    printf("hpack tests passed\n");
    return 0;
}
