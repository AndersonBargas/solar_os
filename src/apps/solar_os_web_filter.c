#include "solar_os_web_filter.h"

#include <ctype.h>
#include <string.h>
#include <strings.h>

enum {
    STATE_TEXT,
    STATE_TAG_OPEN,
    STATE_NAME,
    STATE_ATTR_GAP,
    STATE_ATTR_NAME,
    STATE_ATTR_EQUALS,
    STATE_VALUE_START,
    STATE_VALUE,
    STATE_MARKUP,
    STATE_MARKUP_DASH,
    STATE_COMMENT,
    STATE_DECLARATION,
    STATE_SKIP,
    STATE_SKIP_NAME,
    STATE_SKIP_END,
};

typedef struct {
    const char *tag;
    /* Output attribute names; NULL entries are unused. */
    const char *attrs[WEB_FILTER_ATTR_COUNT];
} filter_tag_t;

/* Tags kept with attributes. The first attribute of a, img, form and base is
 * an address: a shortened one would lead elsewhere, so it is kept whole or
 * not at all. */
static const filter_tag_t filter_attr_tags[] = {
    {"a", {"href"}},
    {"base", {"href"}},
    {"form", {"action", "method"}},
    {"img", {"src", "alt"}},
    {"input", {"type", "name", "value", "placeholder", "checked"}},
};

/* Image addresses, best first. */
static const char *const filter_image_attrs[] = {
    "src", "data-src", "data-original", "data-lazy-src", "srcset",
};

static const char *const filter_block_tags[] = {
    "p", "div", "section", "article", "header", "footer", "tr", "table", "blockquote",
};

static bool filter_is_space(char ch)
{
    return isspace((unsigned char)ch) != 0;
}

static bool filter_in_list(const char *name, const char *const *list, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (strcmp(name, list[i]) == 0) {
            return true;
        }
    }
    return false;
}

static const filter_tag_t *filter_find_tag(const char *name)
{
    for (size_t i = 0; i < sizeof(filter_attr_tags) / sizeof(filter_attr_tags[0]); i++) {
        if (strcmp(name, filter_attr_tags[i].tag) == 0) {
            return &filter_attr_tags[i];
        }
    }
    return NULL;
}

static bool filter_is_heading(const char *name)
{
    return strcmp(name, "title") == 0 ||
        (name[0] == 'h' && name[1] >= '1' && name[1] <= '6' && name[2] == '\0');
}

static bool filter_is_skipped(const char *name)
{
    return strcmp(name, "script") == 0 || strcmp(name, "style") == 0 ||
        strcmp(name, "svg") == 0;
}

/* Bytes are stored all or nothing, so a full buffer never ends inside a tag. */
static bool filter_reserve(web_filter_t *filter, size_t len)
{
    if (filter->truncated || len > filter->capacity - filter->len) {
        filter->truncated = true;
        return false;
    }
    return true;
}

static void filter_put(web_filter_t *filter, const char *text, size_t len)
{
    memcpy(filter->out + filter->len, text, len);
    filter->len += len;
}

static void filter_emit(web_filter_t *filter, const char *text)
{
    const size_t len = strlen(text);
    if (filter_reserve(filter, len)) {
        filter_put(filter, text, len);
    }
}

static void filter_text(web_filter_t *filter, char ch)
{
    if (ch == '\0') {
        return;
    }
    if (filter_is_space(ch)) {
        if (!filter->at_break && !filter->after_space) {
            filter_emit(filter, " ");
            filter->after_space = true;
        }
        return;
    }
    if (filter_reserve(filter, 1U)) {
        filter->out[filter->len++] = (uint8_t)ch;
    }
    filter->at_break = false;
    filter->after_space = false;
}

static void filter_literal_less_than(web_filter_t *filter)
{
    filter_emit(filter, "&lt;");
    filter->at_break = false;
    filter->after_space = false;
}

/* Several line breaks in a row show as one. */
static void filter_break(web_filter_t *filter, const char *tag)
{
    if (!filter->at_break) {
        filter_emit(filter, tag);
        filter->at_break = true;
        filter->after_space = false;
    }
}

static void filter_emit_attrs(web_filter_t *filter, const filter_tag_t *tag)
{
    size_t len = strlen(tag->tag) + 2U;
    char quotes[WEB_FILTER_ATTR_COUNT] = {0};
    for (size_t i = 0; i < WEB_FILTER_ATTR_COUNT; i++) {
        if (!filter->present[i]) {
            continue;
        }
        const char *value = filter->values[i];
        quotes[i] = strchr(value, '"') == NULL ? '"' : '\'';
        if (quotes[i] == '\'' && strchr(value, '\'') != NULL) {
            filter->present[i] = false;
            continue;
        }
        len += 1U + strlen(tag->attrs[i]) + 1U + 2U + strlen(value);
    }
    if (!filter_reserve(filter, len)) {
        return;
    }

    filter_put(filter, "<", 1U);
    filter_put(filter, tag->tag, strlen(tag->tag));
    for (size_t i = 0; i < WEB_FILTER_ATTR_COUNT; i++) {
        if (!filter->present[i]) {
            continue;
        }
        filter_put(filter, " ", 1U);
        filter_put(filter, tag->attrs[i], strlen(tag->attrs[i]));
        filter_put(filter, "=", 1U);
        filter_put(filter, &quotes[i], 1U);
        filter_put(filter, filter->values[i], strlen(filter->values[i]));
        filter_put(filter, &quotes[i], 1U);
    }
    filter_put(filter, ">", 1U);
}

static void filter_close_tag(web_filter_t *filter)
{
    const char *name = filter->name;
    if (strcmp(name, "a") == 0) {
        filter_emit(filter, "</a>");
        filter->at_break = false;
    } else if (strcmp(name, "form") == 0) {
        filter_emit(filter, "</form>");
        filter->at_break = true;
    } else if (strcmp(name, "title") == 0) {
        filter_emit(filter, "</title>");
        filter->at_break = true;
    } else if (filter_is_heading(name)) {
        filter_emit(filter, "</h1>");
        filter->at_break = true;
    } else if (strcmp(name, "li") == 0 ||
               filter_in_list(name, filter_block_tags,
                              sizeof(filter_block_tags) / sizeof(filter_block_tags[0]))) {
        filter_break(filter, "<p>");
    }
}

static void filter_open_tag(web_filter_t *filter)
{
    const char *name = filter->name;
    const filter_tag_t *tag = filter_find_tag(name);
    if (tag != NULL) {
        if (strcmp(name, "img") == 0) {
            if (filter->present[0] && filter->images_left == 0U) {
                filter->present[0] = false;
            } else if (filter->present[0]) {
                filter->images_left--;
            }
        } else if ((strcmp(name, "a") == 0 || strcmp(name, "base") == 0) &&
                   !filter->present[0]) {
            return;
        }
        filter_emit_attrs(filter, tag);
        filter->at_break = strcmp(name, "form") == 0;
        filter->after_space = false;
    } else if (strcmp(name, "br") == 0) {
        filter_break(filter, "<br>");
    } else if (strcmp(name, "li") == 0) {
        filter_emit(filter, "<li>");
        filter->at_break = false;
        filter->after_space = false;
    } else if (strcmp(name, "title") == 0) {
        filter_emit(filter, "<title>");
        filter->at_break = true;
    } else if (filter_is_heading(name)) {
        filter_emit(filter, "<h1>");
        filter->at_break = true;
    } else if (filter_in_list(name, filter_block_tags,
                              sizeof(filter_block_tags) / sizeof(filter_block_tags[0]))) {
        filter_break(filter, "<p>");
    }
}

static void filter_begin_tag(web_filter_t *filter)
{
    filter->closing = false;
    filter->name_len = 0;
    filter->name[0] = '\0';
    filter->url_rank = UINT8_MAX;
    memset(filter->present, 0, sizeof(filter->present));
}

static void filter_begin_attr(web_filter_t *filter)
{
    filter->attr_len = 0;
    filter->attr[0] = '\0';
    filter->value_len = 0;
    filter->value[0] = '\0';
    filter->value_overflow = false;
    filter->slot = -1;
}

/* Finds where the current attribute is stored, if the app uses it. */
static void filter_select_slot(web_filter_t *filter)
{
    filter->slot = -1;
    const filter_tag_t *tag = filter->closing ? NULL : filter_find_tag(filter->name);
    if (tag == NULL || filter->attr_len == 0U) {
        return;
    }
    if (strcmp(filter->name, "img") == 0 &&
        filter_in_list(filter->attr, filter_image_attrs,
                       sizeof(filter_image_attrs) / sizeof(filter_image_attrs[0]))) {
        filter->slot = 0;
        return;
    }
    for (size_t i = 0; i < WEB_FILTER_ATTR_COUNT && tag->attrs[i] != NULL; i++) {
        if (strcmp(filter->attr, tag->attrs[i]) == 0) {
            filter->slot = (int8_t)i;
            return;
        }
    }
}

static void filter_decode_ampersands(char *text)
{
    char *write = text;
    for (const char *read = text; *read != '\0'; write++) {
        if (strncasecmp(read, "&amp;", 5) == 0) {
            *write = '&';
            read += 5;
        } else {
            *write = *read++;
        }
    }
    *write = '\0';
}

/* Ends the current attribute and keeps its value when the app uses it. */
static void filter_commit_attr(web_filter_t *filter)
{
    if (filter->slot < 0) {
        return;
    }
    const size_t slot = (size_t)filter->slot;
    filter->slot = -1;
    char *value = filter->value;
    value[filter->value_len] = '\0';

    if (slot == 0U && strcmp(filter->name, "input") != 0) {
        const size_t leading = strspn(value, " \t\r\n\f");
        memmove(value, value + leading, strlen(value + leading) + 1U);
        if (strcmp(filter->name, "img") == 0) {
            uint8_t rank = 0;
            while (strcmp(filter->attr, filter_image_attrs[rank]) != 0) {
                rank++;
            }
            if (strcmp(filter->attr, "srcset") == 0) {
                const size_t first = strcspn(value, ", \t\r\n\f");
                if (value[first] != '\0') {
                    value[first] = '\0';
                    filter->value_overflow = false;
                }
            }
            /* Inline data is usually a placeholder for a lazy image. */
            if (rank >= filter->url_rank || strncasecmp(value, "data:", 5) == 0) {
                return;
            }
            if (value[0] != '\0' && !filter->value_overflow) {
                filter->url_rank = rank;
            }
        } else if (filter->present[0]) {
            return;
        }
        if (value[0] == '\0' || filter->value_overflow) {
            return;
        }
        filter_decode_ampersands(value);
    } else if (filter->present[slot]) {
        return;
    }
    strcpy(filter->values[slot], value);
    filter->present[slot] = true;
}

static void filter_end_tag(web_filter_t *filter)
{
    filter->state = STATE_TEXT;
    if (filter->closing) {
        filter_close_tag(filter);
    } else if (filter_is_skipped(filter->name)) {
        strcpy(filter->skip, filter->name);
        filter->state = STATE_SKIP;
    } else {
        filter_open_tag(filter);
    }
}

static void filter_step(web_filter_t *filter, char ch)
{
    switch (filter->state) {
    case STATE_TEXT:
        if (ch == '<') {
            filter_begin_tag(filter);
            filter->state = STATE_TAG_OPEN;
        } else {
            filter_text(filter, ch);
        }
        break;
    case STATE_TAG_OPEN:
        if (ch == '/' && !filter->closing) {
            filter->closing = true;
        } else if (isalpha((unsigned char)ch)) {
            filter->state = STATE_NAME;
            filter_step(filter, ch);
        } else if (filter->closing) {
            filter->state = STATE_DECLARATION;
            filter_step(filter, ch);
        } else if (ch == '!') {
            filter->state = STATE_MARKUP;
        } else if (ch == '?') {
            filter->state = STATE_DECLARATION;
        } else {
            filter_literal_less_than(filter);
            filter->state = STATE_TEXT;
            filter_step(filter, ch);
        }
        break;
    case STATE_NAME:
        if (ch == '>') {
            filter_end_tag(filter);
        } else if (filter_is_space(ch) || ch == '/') {
            filter->slot = -1;
            filter->attr_len = 0;
            filter->state = STATE_ATTR_GAP;
        } else if (filter->name_len + 1U < sizeof(filter->name)) {
            filter->name[filter->name_len++] = (char)tolower((unsigned char)ch);
            filter->name[filter->name_len] = '\0';
        }
        break;
    case STATE_ATTR_GAP:
        if (ch == '>') {
            filter_end_tag(filter);
        } else if (!filter_is_space(ch) && ch != '/') {
            filter_begin_attr(filter);
            filter->state = STATE_ATTR_NAME;
            filter_step(filter, ch);
        }
        break;
    case STATE_ATTR_NAME:
        if (ch == '=' || ch == '>' || ch == '/' || filter_is_space(ch)) {
            filter_select_slot(filter);
            filter->state = STATE_ATTR_EQUALS;
            filter_step(filter, ch);
        } else if (filter->attr_len + 1U < sizeof(filter->attr)) {
            filter->attr[filter->attr_len++] = (char)tolower((unsigned char)ch);
            filter->attr[filter->attr_len] = '\0';
        } else {
            /* Longer than any name the app uses. */
            filter->attr[0] = '\0';
        }
        break;
    case STATE_ATTR_EQUALS:
        if (ch == '=') {
            filter->state = STATE_VALUE_START;
        } else if (!filter_is_space(ch)) {
            filter_commit_attr(filter);
            filter->state = STATE_ATTR_GAP;
            filter_step(filter, ch);
        }
        break;
    case STATE_VALUE_START:
        if (filter_is_space(ch)) {
            break;
        }
        filter->state = STATE_VALUE;
        filter->quote = ch == '"' || ch == '\'' ? ch : '\0';
        if (filter->quote == '\0') {
            filter_step(filter, ch);
        }
        break;
    case STATE_VALUE:
        if (filter->quote != '\0' ? ch == filter->quote :
                                    ch == '>' || filter_is_space(ch)) {
            filter_commit_attr(filter);
            filter->state = STATE_ATTR_GAP;
            if (ch == '>' && filter->quote == '\0') {
                filter_step(filter, ch);
            }
        } else if (filter->slot >= 0 && ch != '\0') {
            if (filter->value_len + 1U < sizeof(filter->value)) {
                filter->value[filter->value_len++] = ch;
            } else {
                filter->value_overflow = true;
            }
        }
        break;
    case STATE_MARKUP:
        filter->state = ch == '-' ? STATE_MARKUP_DASH : STATE_DECLARATION;
        if (ch != '-') {
            filter_step(filter, ch);
        }
        break;
    case STATE_MARKUP_DASH:
        if (ch == '-') {
            filter->state = STATE_COMMENT;
            filter->dashes = 2;
        } else {
            filter->state = STATE_DECLARATION;
            filter_step(filter, ch);
        }
        break;
    case STATE_COMMENT:
        if (ch == '-') {
            if (filter->dashes < 2U) {
                filter->dashes++;
            }
        } else if (ch == '>' && filter->dashes >= 2U) {
            filter->state = STATE_TEXT;
        } else {
            filter->dashes = 0;
        }
        break;
    case STATE_DECLARATION:
        if (ch == '>') {
            filter->state = STATE_TEXT;
        }
        break;
    case STATE_SKIP:
        if (ch == '<') {
            filter->name_len = 0;
            filter->name[0] = '\0';
            filter->closing = false;
            filter->state = STATE_SKIP_NAME;
        }
        break;
    case STATE_SKIP_NAME:
        if (ch == '/' && !filter->closing && filter->name_len == 0U) {
            filter->closing = true;
        } else if (filter->closing && isalpha((unsigned char)ch) &&
                   filter->name_len + 1U < sizeof(filter->name)) {
            filter->name[filter->name_len++] = (char)tolower((unsigned char)ch);
            filter->name[filter->name_len] = '\0';
        } else {
            filter->state = filter->closing && strcmp(filter->name, filter->skip) == 0 ?
                STATE_SKIP_END : STATE_SKIP;
            filter_step(filter, ch);
        }
        break;
    case STATE_SKIP_END:
    default:
        if (ch == '>') {
            filter->state = STATE_TEXT;
        }
        break;
    }
}

void web_filter_init(web_filter_t *filter,
                     uint8_t *out,
                     size_t capacity,
                     size_t max_images)
{
    memset(filter, 0, sizeof(*filter));
    filter->out = out;
    filter->capacity = capacity;
    filter->images_left = max_images;
    filter->slot = -1;
    filter->at_break = true;
    out[0] = '\0';
}

void web_filter_feed(web_filter_t *filter, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len && !filter->truncated; i++) {
        if (filter->state == STATE_SKIP) {
            const uint8_t *next = memchr(data + i, '<', len - i);
            if (next == NULL) {
                break;
            }
            i = (size_t)(next - data);
        }
        filter_step(filter, (char)data[i]);
    }
    filter->out[filter->len] = '\0';
}

void web_filter_finish(web_filter_t *filter)
{
    if (filter->state == STATE_TAG_OPEN && !filter->closing) {
        filter_literal_less_than(filter);
    }
    filter->state = STATE_TEXT;
    filter->out[filter->len] = '\0';
}
