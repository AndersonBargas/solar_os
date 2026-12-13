#include "util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef CLOUDFLARED_DEVICE
#include <fcntl.h>
#include <unistd.h>
#endif

static int b64_value(unsigned char ch, bool url_safe)
{
    if (ch >= 'A' && ch <= 'Z') return ch - 'A';
    if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
    if (ch >= '0' && ch <= '9') return ch - '0' + 52;
    if (ch == '+') return 62;
    if (ch == '-') return url_safe ? 62 : -1;
    if (ch == '/') return 63;
    if (ch == '_') return url_safe ? 63 : -1;
    return -1;
}

int util_base64_decode(const char *text, size_t length, uint8_t *out,
                       size_t capacity, size_t *out_length, bool url_safe)
{
    if (!text || !out || !out_length) return -1;
    size_t produced = 0;
    uint32_t accumulator = 0;
    unsigned bits = 0;
    for (size_t i = 0; i < length; i++) {
        const unsigned char ch = (unsigned char)text[i];
        if (ch == '=' || ch == '\r' || ch == '\n' || ch == ' ' || ch == '\t') continue;
        const int value = b64_value(ch, url_safe);
        if (value < 0) return -1;
        accumulator = (accumulator << 6) | (uint32_t)value;
        bits += 6U;
        if (bits >= 8U) {
            bits -= 8U;
            if (produced >= capacity) return -1;
            out[produced++] = (uint8_t)(accumulator >> bits);
        }
    }
    *out_length = produced;
    return 0;
}

char *util_base64_encode_nopad(const uint8_t *data, size_t length,
                               char *out, size_t capacity)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!out || capacity == 0U) return NULL;
    size_t written = 0;
    for (size_t i = 0; i < length; i += 3U) {
        const uint32_t value = (uint32_t)data[i] << 16 |
                               (i + 1U < length ? (uint32_t)data[i + 1U] << 8 : 0U) |
                               (i + 2U < length ? (uint32_t)data[i + 2U] : 0U);
        const unsigned count = i + 2U < length ? 4U : (i + 1U < length ? 3U : 2U);
        for (unsigned j = 0; j < count; j++) {
            if (written + 1U >= capacity) return NULL;
            out[written++] = alphabet[(value >> (18U - 6U * j)) & 0x3fU];
        }
    }
    out[written] = 0;
    return out;
}

static int hex_value(int ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

int util_uuid_parse(const char *text, uint8_t out[16])
{
    if (!text || !out) return -1;
    size_t index = 0;
    for (size_t i = 0; i < 16; i++) {
        while (text[index] == '-') index++;
        const int hi = hex_value((unsigned char)text[index]);
        const int lo = hex_value((unsigned char)text[index + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
        index += 2;
    }
    return 0;
}

int util_json_string(const char *json, const char *key, char *out, size_t capacity)
{
    if (!json || !key || !out || capacity == 0U) return -1;
    char pattern[128];
    const int pattern_length = snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    if (pattern_length < 0 || (size_t)pattern_length >= sizeof(pattern)) return -1;
    const char *cursor = strstr(json, pattern);
    if (!cursor) return -1;
    cursor += pattern_length;
    while (*cursor == ' ' || *cursor == '\t' || *cursor == '\r' || *cursor == '\n') cursor++;
    if (*cursor != ':') return -1;
    cursor++;
    while (*cursor == ' ' || *cursor == '\t' || *cursor == '\r' || *cursor == '\n') cursor++;
    if (*cursor != '"') return -1;
    cursor++;
    size_t length = 0;
    while (*cursor && *cursor != '"') {
        char ch = *cursor++;
        if (ch == '\\') {
            const char escaped = *cursor++;
            switch (escaped) {
            case 'n': ch = '\n'; break;
            case 'r': ch = '\r'; break;
            case 't': ch = '\t'; break;
            case '\\': ch = '\\'; break;
            case '"': ch = '"'; break;
            case '/': ch = '/'; break;
            default: return -1;
            }
        }
        if (length + 1U >= capacity) return -1;
        out[length++] = ch;
    }
    out[length] = 0;
    return 0;
}

static util_random_fn random_source;

void util_set_random_source(util_random_fn source)
{
    random_source = source;
}

void util_random_bytes(uint8_t *out, size_t length)
{
    if (!out || length == 0U) return;
    if (random_source && random_source(out, length) == 0) return;
#ifdef CLOUDFLARED_DEVICE
    memset(out, 0, length);
#else
    const int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t offset = 0;
        while (offset < length) {
            const ssize_t got = read(fd, out + offset, length - offset);
            if (got <= 0) break;
            offset += (size_t)got;
        }
        close(fd);
        if (offset == length) return;
    }
    for (size_t i = 0; i < length; i++) {
        out[i] = (uint8_t)(rand() & 0xff);
    }
#endif
}

int util_json_uint32(const char *json, const char *key, uint32_t *out)
{
    if (!json || !key || !out) return -1;
    char pattern[48];
    const int length = snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    if (length < 0 || (size_t)length >= sizeof(pattern)) return -1;
    const char *cursor = strstr(json, pattern);
    if (!cursor) return -1;
    cursor += (size_t)length;
    while (*cursor == ' ' || *cursor == '\t') cursor++;
    if (*cursor != ':') return -1;
    cursor++;
    while (*cursor == ' ' || *cursor == '\t') cursor++;
    if (*cursor < '0' || *cursor > '9') return -1;
    uint32_t value = 0;
    while (*cursor >= '0' && *cursor <= '9') {
        value = value * 10U + (uint32_t)(*cursor - '0');
        cursor++;
    }
    *out = value;
    return 0;
}

static bool local_service_host(const char *host, size_t length)
{
    return (length == 9U && strncmp(host, "localhost", 9U) == 0) ||
           (length == 9U && strncmp(host, "127.0.0.1", 9U) == 0) ||
           (length == 5U && strncmp(host, "[::1]", 5U) == 0);
}

int util_json_local_service_port(const char *json, uint16_t *port)
{
    if (!json || !port) return -1;
    const char *cursor = json;
    while ((cursor = strstr(cursor, "\"service\"")) != NULL) {
        char service[160];
        if (util_json_string(cursor, "service", service, sizeof(service)) == 0) {
            const char *scheme = strstr(service, "http://");
            if (scheme) {
                const char *host = scheme + 7;
                const char *host_end = host;
                if (*host == '[') {
                    host_end = strchr(host, ']');
                    if (!host_end) { cursor += 9; continue; }
                    host_end++;
                } else {
                    while (*host_end && *host_end != ':' && *host_end != '/') host_end++;
                }
                if (local_service_host(host, (size_t)(host_end - host))) {
                    unsigned value = 0;
                    if (*host_end == ':') {
                        const char *digits = host_end + 1;
                        while (*digits >= '0' && *digits <= '9') {
                            value = value * 10U + (unsigned)(*digits - '0');
                            digits++;
                        }
                        if (value > 0U && value <= 65535U) {
                            *port = (uint16_t)value;
                            return 0;
                        }
                    } else if (*host_end == '/' || *host_end == '\0') {
                        *port = 80;
                        return 0;
                    }
                }
            }
        }
        cursor += 9;
    }
    return -1;
}

int util_parse_tunnel_token(const char *token, rpc_credentials *credentials)
{
    if (!token || !credentials) return -1;
    uint8_t decoded[1024];
    size_t length = 0;
    if (util_base64_decode(token, strlen(token), decoded, sizeof(decoded) - 1U,
                           &length, true) != 0 || length == 0U) {
        return -1;
    }
    decoded[length] = 0;
    char account[64];
    char secret[128];
    char id[64];
    const int fields = util_json_string((const char *)decoded, "a", account,
                                        sizeof(account)) == 0 &&
                       util_json_string((const char *)decoded, "s", secret,
                                        sizeof(secret)) == 0 &&
                       util_json_string((const char *)decoded, "t", id,
                                        sizeof(id)) == 0
                           ? 0 : -1;
    memset(decoded, 0, sizeof(decoded));
    if (fields != 0) return -1;
    if (util_uuid_parse(id, credentials->tunnel_id) != 0) return -1;
    size_t secret_length = 0;
    if (util_base64_decode(secret, strlen(secret), credentials->tunnel_secret,
                           sizeof(credentials->tunnel_secret), &secret_length,
                           false) != 0 || secret_length == 0U) {
        return -1;
    }
    credentials->tunnel_secret_len = secret_length;
    snprintf(credentials->account_tag, sizeof(credentials->account_tag), "%s", account);
    return 0;
}

void util_hex(const uint8_t *data, size_t length, char *out, size_t capacity)
{
    static const char digits[] = "0123456789abcdef";
    if (!out || capacity == 0U) return;
    size_t written = 0;
    for (size_t i = 0; i < length && written + 2U < capacity; i++) {
        out[written++] = digits[data[i] >> 4];
        out[written++] = digits[data[i] & 0x0fU];
    }
    out[written] = 0;
}
