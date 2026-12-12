#include "hpack.h"

#include <stdio.h>
#include <string.h>

#include "huffman_table.h"

typedef struct {
    int16_t child[2];
    int16_t symbol;
} huffman_node;

static huffman_node huffman_nodes[600];
static int huffman_node_count;
static bool huffman_ready;

typedef struct {
    const char *name;
    const char *value;
} static_field;

static const static_field static_table[61] = {
    {":authority", ""},
    {":method", "GET"},
    {":method", "POST"},
    {":path", "/"},
    {":path", "/index.html"},
    {":scheme", "http"},
    {":scheme", "https"},
    {":status", "200"},
    {":status", "204"},
    {":status", "206"},
    {":status", "304"},
    {":status", "400"},
    {":status", "404"},
    {":status", "500"},
    {"accept-charset", ""},
    {"accept-encoding", "gzip, deflate"},
    {"accept-language", ""},
    {"accept-ranges", ""},
    {"accept", ""},
    {"access-control-allow-origin", ""},
    {"age", ""},
    {"allow", ""},
    {"authorization", ""},
    {"cache-control", ""},
    {"content-disposition", ""},
    {"content-encoding", ""},
    {"content-language", ""},
    {"content-length", ""},
    {"content-location", ""},
    {"content-range", ""},
    {"content-type", ""},
    {"cookie", ""},
    {"date", ""},
    {"etag", ""},
    {"expect", ""},
    {"expires", ""},
    {"from", ""},
    {"host", ""},
    {"if-match", ""},
    {"if-modified-since", ""},
    {"if-none-match", ""},
    {"if-range", ""},
    {"if-unmodified-since", ""},
    {"last-modified", ""},
    {"link", ""},
    {"location", ""},
    {"max-forwards", ""},
    {"proxy-authenticate", ""},
    {"proxy-authorization", ""},
    {"range", ""},
    {"referer", ""},
    {"refresh", ""},
    {"retry-after", ""},
    {"server", ""},
    {"set-cookie", ""},
    {"strict-transport-security", ""},
    {"transfer-encoding", ""},
    {"user-agent", ""},
    {"vary", ""},
    {"via", ""},
    {"www-authenticate", ""},
};

const char *hpack_static_name(size_t index)
{
    return index >= 1U && index <= 61U ? static_table[index - 1U].name : NULL;
}

const char *hpack_static_value(size_t index)
{
    return index >= 1U && index <= 61U ? static_table[index - 1U].value : NULL;
}

static void huffman_reset_node(huffman_node *node)
{
    node->child[0] = -1;
    node->child[1] = -1;
    node->symbol = -1;
}

static int huffman_build(void)
{
    if (huffman_ready) return 0;
    huffman_node_count = 1;
    huffman_reset_node(&huffman_nodes[0]);
    for (int symbol = 0; symbol < 257; symbol++) {
        const unsigned bits = huffman_codes[symbol].bits;
        const unsigned code = huffman_codes[symbol].code;
        int node = 0;
        for (unsigned bit_index = 0; bit_index < bits; bit_index++) {
            const unsigned bit = (code >> (31U - bit_index)) & 1U;
            if (huffman_nodes[node].child[bit] < 0) {
                if (huffman_node_count >= (int)(sizeof(huffman_nodes) / sizeof(huffman_nodes[0]))) {
                    return -1;
                }
                const int next = huffman_node_count++;
                huffman_reset_node(&huffman_nodes[next]);
                huffman_nodes[node].child[bit] = (int16_t)next;
            }
            node = huffman_nodes[node].child[bit];
        }
        if (huffman_nodes[node].symbol >= 0) return -1;
        huffman_nodes[node].symbol = (int16_t)symbol;
    }
    huffman_ready = true;
    return 0;
}

static int huffman_decode(const uint8_t *data, size_t length,
                          char *output, size_t capacity, size_t *written)
{
    if (huffman_build() != 0) return -1;
    int node = 0;
    size_t produced = 0;
    unsigned pending = 0;
    bool pending_ones = true;
    for (size_t i = 0; i < length; i++) {
        for (unsigned bit_index = 0; bit_index < 8U; bit_index++) {
            const unsigned bit = (data[i] >> (7U - bit_index)) & 1U;
            const int next = huffman_nodes[node].child[bit];
            if (next < 0) return -1;
            node = next;
            pending++;
            if (bit == 0U) pending_ones = false;
            if (huffman_nodes[node].symbol >= 0) {
                const int symbol = huffman_nodes[node].symbol;
                if (symbol == 256) return -1; /* EOS is forbidden in strings. */
                if (produced + 1U >= capacity) return -1;
                output[produced++] = (char)symbol;
                node = 0;
                pending = 0;
                pending_ones = true;
            }
        }
    }
    if (node != 0) {
        if (pending > 7U || !pending_ones) return -1;
    }
    *written = produced;
    return 0;
}

static const char *dynamic_name(const hpack_context *context, size_t index)
{
    return index < context->entry_count ? context->entries[index].name : NULL;
}

static const char *dynamic_value(const hpack_context *context, size_t index)
{
    return index < context->entry_count ? context->entries[index].value : NULL;
}

static void hpack_evict_one(hpack_context *context)
{
    if (context->entry_count == 0U) return;
    const size_t last = context->entry_count - 1U;
    context->bytes -= strlen(context->entries[last].name) +
                      strlen(context->entries[last].value) + 32U;
    context->entry_count--;
}

static void hpack_add(hpack_context *context, const char *name, const char *value)
{
    const size_t name_length = strlen(name);
    const size_t value_length = strlen(value);
    const size_t entry_size = name_length + value_length + 32U;
    if (entry_size > context->max_bytes) {
        context->entry_count = 0;
        context->bytes = 0;
        return;
    }
    while (context->entry_count > 0U &&
           (context->bytes + entry_size > context->max_bytes ||
            context->entry_count >= HPACK_DYNAMIC_ENTRIES)) {
        hpack_evict_one(context);
    }
    if (name_length >= HPACK_NAME_MAX || value_length >= HPACK_VALUE_MAX) return;
    memmove(&context->entries[1], &context->entries[0],
            context->entry_count * sizeof(context->entries[0]));
    memcpy(context->entries[0].name, name, name_length + 1U);
    memcpy(context->entries[0].value, value, value_length + 1U);
    context->entry_count++;
    context->bytes += entry_size;
}

void hpack_context_init(hpack_context *context)
{
    if (!context) return;
    memset(context, 0, sizeof(*context));
    context->max_bytes = HPACK_DYNAMIC_BYTES;
}

void hpack_context_reset(hpack_context *context)
{
    if (!context) return;
    const size_t max_bytes = context->max_bytes;
    memset(context, 0, sizeof(*context));
    context->max_bytes = max_bytes;
}

static int decode_integer(const uint8_t *data, size_t length, size_t *position,
                          unsigned prefix, uint32_t *value)
{
    if (*position >= length) return -1;
    const uint32_t mask = (1U << prefix) - 1U;
    uint32_t result = data[*position] & mask;
    (*position)++;
    if (result < mask) {
        *value = result;
        return 0;
    }
    unsigned shift = 0;
    for (;;) {
        if (*position >= length || shift > 28U) return -1;
        const uint8_t byte = data[*position];
        (*position)++;
        if (shift == 28U && (byte & 0x7fU) > 0x0fU) return -1;
        result += (uint32_t)(byte & 0x7fU) << shift;
        if ((byte & 0x80U) == 0U) break;
        shift += 7U;
    }
    *value = result;
    return 0;
}

static int decode_string(const uint8_t *data, size_t length, size_t *position,
                         char *output, size_t capacity)
{
    if (*position >= length) return -1;
    const bool huffman = (data[*position] & 0x80U) != 0U;
    uint32_t string_length = 0;
    if (decode_integer(data, length, position, 7, &string_length) != 0) return -1;
    if ((size_t)string_length > length - *position) return -1;
    if (huffman) {
        size_t written = 0;
        if (huffman_decode(data + *position, string_length, output, capacity, &written) != 0) {
            return -1;
        }
        output[written] = 0;
        *position += string_length;
        return 0;
    }
    if ((size_t)string_length >= capacity) return -1;
    memcpy(output, data + *position, string_length);
    output[string_length] = 0;
    *position += string_length;
    return 0;
}

static int lookup(const hpack_context *context, uint32_t index,
                  char *name, size_t name_capacity,
                  char *value, size_t value_capacity)
{
    if (index == 0U) return 1;
    const char *source_name = NULL;
    const char *source_value = NULL;
    if (index <= 61U) {
        source_name = hpack_static_name(index);
        source_value = hpack_static_value(index);
    } else {
        const size_t dynamic_index = index - 62U;
        source_name = dynamic_name(context, dynamic_index);
        source_value = dynamic_value(context, dynamic_index);
    }
    if (!source_name || !source_value) return -1;
    if (strlen(source_name) >= name_capacity || strlen(source_value) >= value_capacity) return -1;
    strcpy(name, source_name);
    strcpy(value, source_value);
    return 0;
}

static int append_field(hpack_list *list, const char *name, const char *value)
{
    if (list->count >= HPACK_MAX_FIELDS) return -1;
    if (strlen(name) >= HPACK_NAME_MAX || strlen(value) >= HPACK_VALUE_MAX) return -1;
    strcpy(list->fields[list->count].name, name);
    strcpy(list->fields[list->count].value, value);
    list->count++;
    return 0;
}

int hpack_decode(hpack_context *context, const uint8_t *data, size_t length,
                 hpack_list *list, char *error, size_t error_capacity)
{
    if (!context || !data || !list) return -1;
    memset(list, 0, sizeof(*list));
    size_t position = 0;
    while (position < length) {
        const uint8_t first = data[position];
        if ((first & 0x80U) != 0U) {
            uint32_t index = 0;
            if (decode_integer(data, length, &position, 7, &index) != 0) goto malformed;
            char name[HPACK_NAME_MAX];
            char value[HPACK_VALUE_MAX];
            if (lookup(context, index, name, sizeof(name), value, sizeof(value)) != 0) goto malformed;
            if (append_field(list, name, value) != 0) goto malformed;
        } else if ((first & 0x60U) == 0x20U) {
            uint32_t size = 0;
            if (decode_integer(data, length, &position, 5, &size) != 0) goto malformed;
            if (size > HPACK_DYNAMIC_BYTES) goto malformed;
            context->max_bytes = size;
            while (context->bytes > context->max_bytes) hpack_evict_one(context);
        } else {
            const bool incremental = (first & 0x40U) != 0U;
            const unsigned prefix = incremental ? 6U : 4U;
            uint32_t index = 0;
            if (decode_integer(data, length, &position, prefix, &index) != 0) goto malformed;
            char name[HPACK_NAME_MAX];
            char value[HPACK_VALUE_MAX];
            if (index == 0U) {
                if (decode_string(data, length, &position, name, sizeof(name)) != 0) goto malformed;
            } else if (lookup(context, index, name, sizeof(name), value, sizeof(value)) != 0) {
                goto malformed;
            }
            if (decode_string(data, length, &position, value, sizeof(value)) != 0) goto malformed;
            if (append_field(list, name, value) != 0) goto malformed;
            if (incremental) hpack_add(context, name, value);
        }
    }
    return 0;

malformed:
    if (error && error_capacity > 0U) {
        snprintf(error, error_capacity, "malformed HPACK block at byte %zu", position);
    }
    list->count = 0;
    return -1;
}

static int encode_integer(uint8_t *output, size_t capacity, size_t *written,
                          unsigned prefix, uint32_t value)
{
    const uint32_t mask = (1U << prefix) - 1U;
    if (capacity < 1U) return -1;
    if (value < mask) {
        output[0] = (uint8_t)value;
        *written = 1U;
        return 0;
    }
    if (capacity < 2U) return -1;
    output[0] = (uint8_t)mask;
    value -= mask;
    size_t position = 1;
    while (value >= 0x80U) {
        if (position >= capacity) return -1;
        output[position++] = (uint8_t)((value & 0x7fU) | 0x80U);
        value >>= 7U;
    }
    if (position >= capacity) return -1;
    output[position++] = (uint8_t)value;
    *written = position;
    return 0;
}

static int encode_string(uint8_t *output, size_t capacity, size_t *written, const char *text)
{
    const size_t length = strlen(text);
    if (capacity < 1U) return -1;
    size_t prefix = 0;
    if (encode_integer(output, capacity, &prefix, 7, (uint32_t)length) != 0) return -1;
    if (prefix + length > capacity) return -1;
    memcpy(output + prefix, text, length);
    *written = prefix + length;
    return 0;
}

int hpack_encode_field(uint8_t *output, size_t capacity, size_t *written,
                       const char *name, const char *value)
{
    if (!output || !written || !name || !value) return -1;
    if (strcmp(name, ":status") == 0) {
        static const struct { const char *text; uint8_t code; } statuses[] = {
            {"200", 0x88}, {"204", 0x89}, {"206", 0x8a}, {"304", 0x8b},
            {"400", 0x8c}, {"404", 0x8d}, {"500", 0x8e},
        };
        for (size_t i = 0; i < sizeof(statuses) / sizeof(statuses[0]); i++) {
            if (strcmp(value, statuses[i].text) == 0) {
                if (capacity < 1U) return -1;
                output[0] = statuses[i].code;
                *written = 1U;
                return 0;
            }
        }
    }
    size_t position = 0;
    if (capacity < 1U) return -1;
    output[position++] = 0x00; /* literal without indexing, new name */
    size_t amount = 0;
    if (encode_string(output + position, capacity - position, &amount, name) != 0) return -1;
    position += amount;
    if (encode_string(output + position, capacity - position, &amount, value) != 0) return -1;
    position += amount;
    *written = position;
    return 0;
}
