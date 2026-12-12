#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "capnp.h"

static void test_struct_and_lists(void)
{
    uint8_t buffer[4096];
    cp_builder builder;
    cpb_init(&builder, buffer, sizeof(buffer));

    /* word 0: root pointer; word 1..2: root struct (1 data + 2 ptr). */
    assert(cpb_alloc(&builder, 1) == 0);
    assert(cpb_alloc(&builder, 3) == 1);
    cpb_struct(&builder, 0, 1, 1, 2);
    cpb_u32(&builder, 1, 0, 0x11223344U);

    const uint32_t child = cpb_alloc(&builder, 2);
    cpb_struct(&builder, 2, child, 0, 2);
    cpb_text(&builder, child, "hello");
    const uint8_t payload[] = {1, 2, 3, 4, 5};
    cpb_data(&builder, child + 1, payload, sizeof(payload));

    const uint32_t list = cpb_alloc(&builder, 2);
    cpb_list(&builder, 3, list, 6, 2);
    cpb_text(&builder, list, "one");
    cpb_text(&builder, list + 1, "two");

    assert(!builder.failed);
    const size_t total = 8U + builder.words * 8U;
    uint8_t framed[8192];
    const uint32_t segments = 0;
    memcpy(framed, &segments, 4);
    const uint32_t words = (uint32_t)builder.words;
    memcpy(framed + 4, &words, 4);
    memcpy(framed + 8, buffer, builder.words * 8U);

    cp_message message;
    assert(cpm_parse(&message, framed, total) == 0);
    cp_object root;
    assert(cpm_root(&message, &root) == 0);
    assert(root.kind == 0 && root.data_words == 1 && root.pointer_words == 2);
    assert(cpm_u32(&message, root, 0) == 0x11223344U);

    cp_object nested;
    assert(cpm_pointer(&message, root, 0, &nested) == 0);
    cp_object text;
    assert(cpm_pointer(&message, nested, 0, &text) == 0);
    const char *value = NULL;
    size_t length = 0;
    assert(cpm_text(&message, text, &value, &length) == 0);
    assert(length == 5 && memcmp(value, "hello", 5) == 0);

    cp_object data;
    assert(cpm_pointer(&message, nested, 1, &data) == 0);
    const uint8_t *bytes = NULL;
    size_t size = 0;
    assert(cpm_bytes(&message, data, &bytes, &size) == 0);
    assert(size == sizeof(payload) && memcmp(bytes, payload, size) == 0);

    cp_object texts;
    assert(cpm_pointer(&message, root, 1, &texts) == 0);
    assert(texts.kind == 1 && texts.element_size == 6 && texts.count == 2);
    cp_ref item = {texts.ref.segment, texts.ref.word + 1};
    cp_object second;
    assert(cpm_resolve(&message, item, &second) == 0);
    assert(cpm_text(&message, second, &value, &length) == 0);
    assert(length == 3 && memcmp(value, "two", 3) == 0);
}

static void test_composite_list(void)
{
    uint8_t buffer[2048];
    cp_builder builder;
    cpb_init(&builder, buffer, sizeof(buffer));

    assert(cpb_alloc(&builder, 1) == 0);
    assert(cpb_alloc(&builder, 1) == 1);
    cpb_struct(&builder, 0, 1, 0, 1);
    const uint32_t list = cpb_alloc(&builder, 3); /* tag + one 2-word element */
    cpb_list(&builder, 1, list, 7, 1);
    cpb_struct(&builder, list, list + 1, 1, 1);
    cpb_u16(&builder, list + 1, 0, 1);
    cpb_u32(&builder, list + 1, 4, 7);

    const uint32_t segments = 0;
    const uint32_t words = (uint32_t)builder.words;
    uint8_t framed[4096];
    memcpy(framed, &segments, 4);
    memcpy(framed + 4, &words, 4);
    memcpy(framed + 8, buffer, builder.words * 8U);

    cp_message message;
    assert(cpm_parse(&message, framed, 8U + builder.words * 8U) == 0);
    cp_object root;
    assert(cpm_root(&message, &root) == 0);
    cp_object list_object;
    assert(cpm_pointer(&message, root, 0, &list_object) == 0);
    assert(list_object.kind == 1 && list_object.element_size == 7 && list_object.count == 1);
    cp_object element;
    assert(cpm_composite_element(&message, list_object, 0, &element) == 0);
    assert(cpm_u16(&message, element, 0) == 1);
    assert(cpm_u32(&message, element, 4) == 7);
}

int main(void)
{
    test_struct_and_lists();
    test_composite_list();
    printf("capnp tests passed\n");
    return 0;
}
