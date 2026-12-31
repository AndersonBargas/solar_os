#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Streaming HTML reducer for the web app.
 *
 * Most of a modern page is scripts, style sheets, inline drawings, comments
 * and attributes that the app never shows. The filter removes them while the
 * page downloads, so the bounded page buffer only holds the text and the tags
 * web_parse_html understands. Input may be split at any byte.
 */

/* Longest kept attribute value, including the terminator. */
#define WEB_FILTER_VALUE_MAX 256U
#define WEB_FILTER_ATTR_COUNT 5U
#define WEB_FILTER_NAME_MAX 24U

typedef struct {
    uint8_t *out;
    size_t capacity;
    size_t len;
    bool truncated;

    uint8_t state;
    char quote;
    uint8_t dashes;
    bool closing;
    bool at_break;
    bool after_space;
    bool value_overflow;
    size_t images_left;
    int8_t slot;
    uint8_t url_rank;
    size_t name_len;
    size_t attr_len;
    size_t value_len;
    char name[WEB_FILTER_NAME_MAX];
    char attr[WEB_FILTER_NAME_MAX];
    char skip[WEB_FILTER_NAME_MAX];
    char value[WEB_FILTER_VALUE_MAX];
    bool present[WEB_FILTER_ATTR_COUNT];
    char values[WEB_FILTER_ATTR_COUNT][WEB_FILTER_VALUE_MAX];
} web_filter_t;

/*
 * Output goes to out, which must hold capacity + 1 bytes and stays
 * NUL-terminated. Only the first max_images images keep their address; the
 * others keep their description.
 */
void web_filter_init(web_filter_t *filter,
                     uint8_t *out,
                     size_t capacity,
                     size_t max_images);
void web_filter_feed(web_filter_t *filter, const uint8_t *data, size_t len);
void web_filter_finish(web_filter_t *filter);
