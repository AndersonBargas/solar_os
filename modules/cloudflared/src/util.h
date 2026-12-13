#ifndef CLOUDFLARED_SPIKE_UTIL_H
#define CLOUDFLARED_SPIKE_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "rpc.h"

int util_base64_decode(const char *text, size_t length, uint8_t *out,
                       size_t capacity, size_t *out_length, bool url_safe);
char *util_base64_encode_nopad(const uint8_t *data, size_t length,
                               char *out, size_t capacity);
int util_uuid_parse(const char *text, uint8_t out[16]);
int util_json_string(const char *json, const char *key, char *out, size_t capacity);
int util_json_uint32(const char *json, const char *key, uint32_t *out);
int util_json_local_service_port(const char *json, uint16_t *port);
int util_parse_tunnel_token(const char *token, rpc_credentials *credentials);
typedef int (*util_random_fn)(uint8_t *out, size_t length);
void util_set_random_source(util_random_fn source);
void util_random_bytes(uint8_t *out, size_t length);
void util_hex(const uint8_t *data, size_t length, char *out, size_t capacity);

#endif
