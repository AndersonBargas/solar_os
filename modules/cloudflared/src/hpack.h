#ifndef CLOUDFLARED_HPACK_H
#define CLOUDFLARED_HPACK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HPACK_MAX_FIELDS 64
#define HPACK_NAME_MAX 128
#define HPACK_VALUE_MAX 1024
#define HPACK_DYNAMIC_ENTRIES 32
#define HPACK_DYNAMIC_BYTES 4096

typedef struct {
    char name[HPACK_NAME_MAX];
    char value[HPACK_VALUE_MAX];
} hpack_field;

typedef struct {
    hpack_field fields[HPACK_MAX_FIELDS];
    size_t count;
} hpack_list;

typedef struct {
    hpack_field entries[HPACK_DYNAMIC_ENTRIES];
    size_t entry_count; /* newest first */
    size_t bytes;
    size_t max_bytes;
} hpack_context;

void hpack_context_init(hpack_context *context);
void hpack_context_reset(hpack_context *context);
int hpack_decode(hpack_context *context, const uint8_t *data, size_t length,
                 hpack_list *list, char *error, size_t error_capacity);
/* Appends one literal header field without indexing. */
int hpack_encode_field(uint8_t *output, size_t capacity, size_t *written,
                       const char *name, const char *value);
const char *hpack_static_name(size_t index);
const char *hpack_static_value(size_t index);

#endif
