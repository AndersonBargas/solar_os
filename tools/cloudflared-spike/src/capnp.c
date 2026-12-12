#include "capnp.h"

#include <string.h>

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p)
{
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static int32_t sign30(uint32_t value)
{
    return (int32_t)(value << 2) >> 2;
}

void cpb_init(cp_builder *builder, void *buffer, size_t capacity)
{
    if (!builder) return;
    builder->buf = (uint8_t *)buffer;
    builder->capacity = capacity;
    builder->words = 0;
    builder->failed = buffer == NULL || capacity < 8;
    if (!builder->failed) {
        memset(builder->buf, 0, capacity);
    }
}

uint32_t cpb_alloc(cp_builder *builder, size_t words)
{
    if (!builder || builder->failed) return UINT32_MAX;
    const size_t offset = builder->words;
    if (words > (SIZE_MAX - offset) || (offset + words) * 8U > builder->capacity) {
        builder->failed = true;
        return UINT32_MAX;
    }
    builder->words += words;
    return (uint32_t)offset;
}

uint64_t *cpb_word(cp_builder *builder, uint32_t word)
{
    if (!builder || builder->failed || (size_t)word + 1U > builder->words) return NULL;
    return (uint64_t *)(void *)(builder->buf + (size_t)word * 8U);
}

void cpb_struct(cp_builder *builder, uint32_t pointer_word, uint32_t target,
                uint32_t data_words, uint32_t pointer_words)
{
    uint64_t *slot = cpb_word(builder, pointer_word);
    if (!slot) return;
    const int64_t offset = (int64_t)target - ((int64_t)pointer_word + 1);
    if (offset < -(int64_t)(1 << 29) || offset >= (int64_t)(1 << 29) ||
        data_words > 0xffffU || pointer_words > 0xffffU) {
        builder->failed = true;
        return;
    }
    *slot = ((uint64_t)((uint32_t)offset & 0x3fffffffU) << 2) |
            ((uint64_t)data_words << 32) | ((uint64_t)pointer_words << 48);
}

void cpb_list(cp_builder *builder, uint32_t pointer_word, uint32_t target,
              uint32_t element_size, uint32_t count)
{
    uint64_t *slot = cpb_word(builder, pointer_word);
    if (!slot) return;
    const int64_t offset = (int64_t)target - ((int64_t)pointer_word + 1);
    if (offset < -(int64_t)(1 << 29) || offset >= (int64_t)(1 << 29) ||
        element_size > 7U || count > 0x1fffffffU) {
        builder->failed = true;
        return;
    }
    *slot = 1U | ((uint64_t)((uint32_t)offset & 0x3fffffffU) << 2) |
            ((uint64_t)element_size << 32) | ((uint64_t)count << 35);
}

void cpb_null(cp_builder *builder, uint32_t pointer_word)
{
    uint64_t *slot = cpb_word(builder, pointer_word);
    if (slot) *slot = 0;
}

uint32_t cpb_text(cp_builder *builder, uint32_t pointer_word, const char *text)
{
    if (!text) text = "";
    const size_t length = strlen(text);
    const uint32_t target = cpb_alloc(builder, (length + 8U) / 8U);
    if (target == UINT32_MAX) return UINT32_MAX;
    memcpy(builder->buf + (size_t)target * 8U, text, length);
    builder->buf[(size_t)target * 8U + length] = 0;
    cpb_list(builder, pointer_word, target, 2U, (uint32_t)length + 1U);
    return target;
}

uint32_t cpb_data(cp_builder *builder, uint32_t pointer_word,
                  const void *data, size_t length)
{
    if (length == 0) {
        cpb_null(builder, pointer_word);
        return UINT32_MAX;
    }
    const uint32_t target = cpb_alloc(builder, (length + 7U) / 8U);
    if (target == UINT32_MAX) return UINT32_MAX;
    memcpy(builder->buf + (size_t)target * 8U, data, length);
    cpb_list(builder, pointer_word, target, 2U, (uint32_t)length);
    return target;
}

void cpb_u8(cp_builder *builder, uint32_t word, uint32_t offset, uint8_t value)
{
    uint8_t *bytes = (uint8_t *)cpb_word(builder, word);
    if (bytes && offset < 8U) bytes[offset] = value;
}

void cpb_u16(cp_builder *builder, uint32_t word, uint32_t offset, uint16_t value)
{
    uint8_t *bytes = (uint8_t *)cpb_word(builder, word);
    if (bytes && offset + 2U <= 8U) {
        bytes[offset] = (uint8_t)value;
        bytes[offset + 1U] = (uint8_t)(value >> 8);
    }
}

void cpb_u32(cp_builder *builder, uint32_t word, uint32_t offset, uint32_t value)
{
    uint8_t *bytes = (uint8_t *)cpb_word(builder, word);
    if (bytes && offset + 4U <= 8U) {
        bytes[offset] = (uint8_t)value;
        bytes[offset + 1U] = (uint8_t)(value >> 8);
        bytes[offset + 2U] = (uint8_t)(value >> 16);
        bytes[offset + 3U] = (uint8_t)(value >> 24);
    }
}

void cpb_u64(cp_builder *builder, uint32_t word, uint32_t offset, uint64_t value)
{
    uint8_t *bytes = (uint8_t *)cpb_word(builder, word);
    if (bytes && offset == 0U) {
        for (unsigned i = 0; i < 8U; i++) bytes[i] = (uint8_t)(value >> (i * 8U));
    }
}

void cpb_bit(cp_builder *builder, uint32_t word, uint32_t bit, bool value)
{
    uint8_t *bytes = (uint8_t *)cpb_word(builder, word);
    if (!bytes || bit >= 64U) return;
    const uint32_t byte = bit / 8U;
    const uint8_t mask = (uint8_t)(1U << (bit % 8U));
    if (value) bytes[byte] |= mask;
    else bytes[byte] &= (uint8_t)~mask;
}

int cpm_parse(cp_message *message, const uint8_t *data, size_t length)
{
    if (!message || !data || length < 8U) return -1;
    memset(message, 0, sizeof(*message));
    message->base = data;
    message->length = length;
    const uint32_t count_minus_one = rd32(data);
    if (count_minus_one >= CP_MAX_SEGMENTS) return -1;
    const uint32_t count = count_minus_one + 1U;
    const size_t table = 4U * (1U + count);
    if (table > length) return -1;
    size_t offset = table;
    for (uint32_t i = 0; i < count; i++) {
        const uint32_t words = rd32(data + 4U + 4U * i);
        if ((uint64_t)offset + (uint64_t)words * 8U > length) return -1;
        message->segments[i].data = data + offset;
        message->segments[i].words = words;
        offset += (size_t)words * 8U;
    }
    message->segment_count = count;
    return 0;
}

static int resolve_pointer(const cp_message *message, cp_ref location,
                           cp_object *object, unsigned depth)
{
    if (!message || !object || depth > 8U) return -1;
    if (location.segment >= message->segment_count) return -1;
    const cp_segment *segment = &message->segments[location.segment];
    if ((size_t)location.word + 1U > segment->words) return -1;
    const uint64_t pointer = rd64(segment->data + (size_t)location.word * 8U);
    memset(object, 0, sizeof(*object));

    switch (pointer & 3U) {
    case 0: { /* struct */
        const int64_t target = (int64_t)location.word + 1 +
                               sign30((uint32_t)((pointer >> 2) & 0x3fffffffU));
        const uint32_t data_words = (uint32_t)((pointer >> 32) & 0xffffU);
        const uint32_t pointer_words = (uint32_t)((pointer >> 48) & 0xffffU);
        if (target < 0 || (uint64_t)target + data_words + pointer_words > segment->words) return -1;
        object->kind = 0;
        object->ref.segment = location.segment;
        object->ref.word = (uint32_t)target;
        object->data_words = data_words;
        object->pointer_words = pointer_words;
        return 0;
    }
    case 1: { /* list */
        const int64_t target = (int64_t)location.word + 1 +
                               sign30((uint32_t)((pointer >> 2) & 0x3fffffffU));
        const uint32_t element_size = (uint32_t)((pointer >> 32) & 7U);
        const uint32_t count = (uint32_t)(pointer >> 35);
        if (target < 0 || (uint64_t)target > segment->words) return -1;
        uint64_t words = 0;
        switch (element_size) {
        case 0: words = 0; break;
        case 1: words = ((uint64_t)count + 63U) / 64U; break;
        case 2: words = ((uint64_t)count + 7U) / 8U; break;
        case 3: words = ((uint64_t)count * 2U + 7U) / 8U; break;
        case 4: words = ((uint64_t)count * 4U + 7U) / 8U; break;
        case 5: words = (uint64_t)count; break;
        case 6: words = (uint64_t)count; break;
        case 7: words = 1U; /* tag; actual element count checked separately */ break;
        default: return -1;
        }
        if ((uint64_t)target + words > segment->words) return -1;
        object->kind = 1;
        object->ref.segment = location.segment;
        object->ref.word = (uint32_t)target;
        object->element_size = element_size;
        object->count = count;
        return 0;
    }
    case 2: { /* far */
        const uint32_t target_segment = (uint32_t)(pointer >> 32);
        const uint32_t target_word = (uint32_t)((pointer >> 3) & 0x1fffffffU);
        if (target_segment >= message->segment_count) return -1;
        const cp_segment *far_segment = &message->segments[target_segment];
        if ((size_t)target_word + 1U > far_segment->words) return -1;
        if ((pointer & 4U) == 0) {
            const cp_ref landing = {target_segment, target_word};
            return resolve_pointer(message, landing, object, depth + 1U);
        }
        /* Double-far: landing pad is a far pointer to the object, followed by
         * a tag describing its size. */
        if ((size_t)target_word + 2U > far_segment->words) return -1;
        const uint64_t far = rd64(far_segment->data + (size_t)target_word * 8U);
        const uint64_t tag = rd64(far_segment->data + ((size_t)target_word + 1U) * 8U);
        if ((far & 3U) != 2U || (far & 4U) != 0U) return -1;
        const uint32_t object_segment = (uint32_t)(far >> 32);
        const uint32_t object_word = (uint32_t)((far >> 3) & 0x1fffffffU);
        if (object_segment >= message->segment_count) return -1;
        const cp_segment *object_seg = &message->segments[object_segment];
        if ((tag & 3U) == 0U) {
            const uint32_t data_words = (uint32_t)((tag >> 32) & 0xffffU);
            const uint32_t pointer_words = (uint32_t)((tag >> 48) & 0xffffU);
            if ((uint64_t)object_word + data_words + pointer_words > object_seg->words) return -1;
            object->kind = 0;
            object->ref.segment = object_segment;
            object->ref.word = object_word;
            object->data_words = data_words;
            object->pointer_words = pointer_words;
            return 0;
        }
        if ((tag & 3U) == 1U) {
            const uint32_t element_size = (uint32_t)((tag >> 32) & 7U);
            const uint32_t count = (uint32_t)(tag >> 35);
            object->kind = 1;
            object->ref.segment = object_segment;
            object->ref.word = object_word;
            object->element_size = element_size;
            object->count = count;
            return 0;
        }
        return -1;
    }
    case 3: /* capability */
        object->kind = 2;
        object->capability_index = (uint32_t)(pointer >> 32);
        return 0;
    default:
        return -1;
    }
}

int cpm_resolve(const cp_message *message, cp_ref location, cp_object *object)
{
    return resolve_pointer(message, location, object, 0);
}

int cpm_root(const cp_message *message, cp_object *object)
{
    if (!message || message->segment_count == 0U) return -1;
    const cp_ref root = {0, 0};
    return cpm_resolve(message, root, object);
}

int cpm_pointer(const cp_message *message, cp_object parent,
                uint32_t pointer_index, cp_object *child)
{
    if (!message || !child || parent.kind != 0 || pointer_index >= parent.pointer_words) return -1;
    const cp_ref location = {
        parent.ref.segment,
        parent.ref.word + parent.data_words + pointer_index,
    };
    return cpm_resolve(message, location, child);
}

int cpm_bytes(const cp_message *message, cp_object list,
              const uint8_t **bytes, size_t *length)
{
    if (!message || !bytes || !length || list.kind != 1 || list.element_size != 2U) return -1;
    const cp_segment *segment = &message->segments[list.ref.segment];
    if ((uint64_t)list.ref.word + ((uint64_t)list.count + 7U) / 8U > segment->words) return -1;
    *bytes = segment->data + (size_t)list.ref.word * 8U;
    *length = list.count;
    return 0;
}

int cpm_text(const cp_message *message, cp_object list,
             const char **text, size_t *length)
{
    const uint8_t *bytes = NULL;
    size_t size = 0;
    if (cpm_bytes(message, list, &bytes, &size) != 0 || size == 0U) return -1;
    if (bytes[size - 1U] != 0U) return -1;
    *text = (const char *)bytes;
    *length = size - 1U;
    return 0;
}

int cpm_composite_element(const cp_message *message, cp_object list,
                          uint32_t index, cp_object *element)
{
    if (!message || !element || list.kind != 1 || list.element_size != 7U ||
        index >= list.count) return -1;
    const cp_segment *segment = &message->segments[list.ref.segment];
    if ((size_t)list.ref.word + 1U > segment->words) return -1;
    const uint64_t tag = rd64(segment->data + (size_t)list.ref.word * 8U);
    if ((tag & 3U) != 0U) return -1;
    const uint32_t data_words = (uint32_t)((tag >> 32) & 0xffffU);
    const uint32_t pointer_words = (uint32_t)((tag >> 48) & 0xffffU);
    const uint64_t element_words = (uint64_t)data_words + pointer_words;
    if ((uint64_t)list.ref.word + 1U + ((uint64_t)index + 1U) * element_words > segment->words) return -1;
    element->kind = 0;
    element->ref.segment = list.ref.segment;
    element->ref.word = list.ref.word + 1U + index * (uint32_t)element_words;
    element->data_words = data_words;
    element->pointer_words = pointer_words;
    return 0;
}

uint16_t cpm_u16(const cp_message *message, cp_object object, uint32_t offset)
{
    if (!message || object.kind != 0 || offset + 2U > object.data_words * 8U) return 0;
    const cp_segment *segment = &message->segments[object.ref.segment];
    return rd16(segment->data + (size_t)object.ref.word * 8U + offset);
}

uint32_t cpm_u32(const cp_message *message, cp_object object, uint32_t offset)
{
    if (!message || object.kind != 0 || offset + 4U > object.data_words * 8U) return 0;
    const cp_segment *segment = &message->segments[object.ref.segment];
    return rd32(segment->data + (size_t)object.ref.word * 8U + offset);
}

uint64_t cpm_u64(const cp_message *message, cp_object object, uint32_t offset)
{
    if (!message || object.kind != 0 || offset + 8U > object.data_words * 8U) return 0;
    const cp_segment *segment = &message->segments[object.ref.segment];
    return rd64(segment->data + (size_t)object.ref.word * 8U + offset);
}

bool cpm_bit(const cp_message *message, cp_object object, uint32_t bit)
{
    if (!message || object.kind != 0 || bit >= object.data_words * 64U) return false;
    const cp_segment *segment = &message->segments[object.ref.segment];
    const uint8_t byte = segment->data[(size_t)object.ref.word * 8U + bit / 8U];
    return (byte & (1U << (bit % 8U))) != 0U;
}
