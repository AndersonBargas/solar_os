#include "compat.h"

#ifdef CLOUDFLARED_DEVICE

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>

static const solar_os_native_libc_api_v1_t *libc_api;

void cloudflared_set_libc(const solar_os_native_libc_api_v1_t *libc)
{
    libc_api = libc;
}

int cf_vsnprintf(char *buffer, size_t size, const char *format, va_list arguments)
{
    if (!libc_api || !libc_api->format || !buffer || size == 0U) return -1;
    return libc_api->format(buffer, size, format, arguments);
}

int cf_snprintf(char *buffer, size_t size, const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    const int result = cf_vsnprintf(buffer, size, format, arguments);
    va_end(arguments);
    return result;
}

int cf_strcmp(const char *left, const char *right)
{
    while (*left && *left == *right) {
        left++;
        right++;
    }
    return (unsigned char)*left - (unsigned char)*right;
}

int cf_strncmp(const char *left, const char *right, size_t length)
{
    while (length > 0U && *left && *left == *right) {
        left++;
        right++;
        length--;
    }
    if (length == 0U) return 0;
    return (unsigned char)*left - (unsigned char)*right;
}

static int lower(int character)
{
    return character >= 'A' && character <= 'Z' ? character + 32 : character;
}

int cf_strcasecmp(const char *left, const char *right)
{
    for (;;) {
        const int a = lower((unsigned char)*left++);
        const int b = lower((unsigned char)*right++);
        if (a != b || a == 0) return a - b;
    }
}

int cf_strncasecmp(const char *left, const char *right, size_t length)
{
    while (length > 0U) {
        const int a = lower((unsigned char)*left++);
        const int b = lower((unsigned char)*right++);
        if (a != b || a == 0) return a - b;
        length--;
    }
    return 0;
}

char *cf_strcpy(char *destination, const char *source)
{
    char *result = destination;
    while ((*destination++ = *source++) != 0) {}
    return result;
}

char *cf_strncpy(char *destination, const char *source, size_t length)
{
    size_t index = 0;
    while (index < length && source[index]) {
        destination[index] = source[index];
        index++;
    }
    while (index < length) destination[index++] = 0;
    return destination;
}

char *cf_strchr(const char *text, int character)
{
    for (;;) {
        if (*text == (char)character) return (char *)text;
        if (*text == 0) return NULL;
        text++;
    }
}

char *cf_strrchr(const char *text, int character)
{
    const char *last = NULL;
    for (;;) {
        if (*text == (char)character) last = text;
        if (*text == 0) return (char *)last;
        text++;
    }
}

char *cf_strstr(const char *text, const char *needle)
{
    if (!*needle) return (char *)text;
    const size_t length = strlen(needle);
    for (; *text; text++) {
        if (*text == *needle && cf_strncmp(text, needle, length) == 0) {
            return (char *)text;
        }
    }
    return NULL;
}

char *cf_strtok_r(char *text, const char *delimiters, char **save)
{
    if (!text) text = *save;
    if (!text) return NULL;
    while (*text && cf_strchr(delimiters, *text)) text++;
    if (!*text) {
        *save = text;
        return NULL;
    }
    char *start = text;
    while (*text && !cf_strchr(delimiters, *text)) text++;
    if (*text) *text++ = 0;
    *save = text;
    return start;
}

void *cf_memchr(const void *data, int character, size_t length)
{
    const unsigned char *bytes = data;
    for (size_t i = 0; i < length; i++) {
        if (bytes[i] == (unsigned char)character) return (void *)(bytes + i);
    }
    return NULL;
}

int cf_atoi(const char *text)
{
    while (*text == ' ' || *text == '\t') text++;
    int sign = 1;
    if (*text == '-' || *text == '+') sign = *text++ == '-' ? -1 : 1;
    int value = 0;
    while (*text >= '0' && *text <= '9') {
        value = value * 10 + (*text++ - '0');
    }
    return sign * value;
}

unsigned long cf_strtoul(const char *text, char **end, int base)
{
    while (*text == ' ' || *text == '\t') text++;
    unsigned long value = 0;
    bool negative = false;
    if (*text == '-') {
        negative = true;
        text++;
    } else if (*text == '+') {
        text++;
    }
    if (base == 0) {
        if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
            base = 16;
            text += 2;
        } else if (text[0] == '0') {
            base = 8;
        } else {
            base = 10;
        }
    }
    for (;;) {
        int digit = -1;
        if (*text >= '0' && *text <= '9') digit = *text - '0';
        else if (*text >= 'a' && *text <= 'z') digit = *text - 'a' + 10;
        else if (*text >= 'A' && *text <= 'Z') digit = *text - 'A' + 10;
        if (digit < 0 || digit >= base) break;
        value = value * (unsigned long)base + (unsigned long)digit;
        text++;
    }
    if (end) *end = (char *)text;
    return negative ? (unsigned long)(-(long)value) : value;
}

#endif
