#ifndef CLOUDFLARED_SPIKE_CAPNP_H
#define CLOUDFLARED_SPIKE_CAPNP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CP_MAX_SEGMENTS 16

typedef struct {
    uint8_t *buf;
    size_t capacity;
    size_t words;
    bool failed;
} cp_builder;

typedef struct {
    const uint8_t *data;
    size_t words;
} cp_segment;

typedef struct {
    const uint8_t *base;
    size_t length;
    cp_segment segments[CP_MAX_SEGMENTS];
    uint32_t segment_count;
} cp_message;

typedef struct {
    uint32_t segment;
    uint32_t word;
} cp_ref;

typedef struct {
    int kind; /* 0 struct, 1 list, 2 capability */
    cp_ref ref;
    uint32_t data_words;
    uint32_t pointer_words;
    uint32_t element_size;
    uint32_t count;
    uint32_t capability_index;
} cp_object;

void cpb_init(cp_builder *builder, void *buffer, size_t capacity);
uint32_t cpb_alloc(cp_builder *builder, size_t words);
uint64_t *cpb_word(cp_builder *builder, uint32_t word);
void cpb_struct(cp_builder *builder, uint32_t pointer_word, uint32_t target,
                uint32_t data_words, uint32_t pointer_words);
void cpb_list(cp_builder *builder, uint32_t pointer_word, uint32_t target,
              uint32_t element_size, uint32_t count);
void cpb_null(cp_builder *builder, uint32_t pointer_word);
uint32_t cpb_text(cp_builder *builder, uint32_t pointer_word, const char *text);
uint32_t cpb_data(cp_builder *builder, uint32_t pointer_word,
                  const void *data, size_t length);
void cpb_u8(cp_builder *builder, uint32_t word, uint32_t offset, uint8_t value);
void cpb_u16(cp_builder *builder, uint32_t word, uint32_t offset, uint16_t value);
void cpb_u32(cp_builder *builder, uint32_t word, uint32_t offset, uint32_t value);
void cpb_u64(cp_builder *builder, uint32_t word, uint32_t offset, uint64_t value);
void cpb_bit(cp_builder *builder, uint32_t word, uint32_t bit, bool value);

int cpm_parse(cp_message *message, const uint8_t *data, size_t length);
int cpm_root(const cp_message *message, cp_object *object);
int cpm_resolve(const cp_message *message, cp_ref location, cp_object *object);
int cpm_pointer(const cp_message *message, cp_object parent,
                uint32_t pointer_index, cp_object *child);
int cpm_bytes(const cp_message *message, cp_object list,
              const uint8_t **bytes, size_t *length);
int cpm_text(const cp_message *message, cp_object list,
             const char **text, size_t *length);
int cpm_composite_element(const cp_message *message, cp_object list,
                          uint32_t index, cp_object *element);
uint16_t cpm_u16(const cp_message *message, cp_object object, uint32_t offset);
uint32_t cpm_u32(const cp_message *message, cp_object object, uint32_t offset);
uint64_t cpm_u64(const cp_message *message, cp_object object, uint32_t offset);
bool cpm_bit(const cp_message *message, cp_object object, uint32_t bit);

#endif
