#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "util.h"

int main(void)
{
    uint8_t secret[32];
    for (size_t i = 0; i < sizeof(secret); i++) secret[i] = (uint8_t)(0x40U + i);
    char secret_text[128];
    assert(util_base64_encode_nopad(secret, sizeof(secret), secret_text,
                                    sizeof(secret_text)) != NULL);

    char json[512];
    const int json_length = snprintf(json, sizeof(json),
        "{\"a\":\"account-tag\",\"s\":\"%s\",\"t\":\"01234567-89ab-cdef-0123-456789abcdef\"}",
        secret_text);
    assert(json_length > 0 && (size_t)json_length < sizeof(json));
    char token[768];
    assert(util_base64_encode_nopad((const uint8_t *)json, (size_t)json_length,
                                    token, sizeof(token)) != NULL);

    rpc_credentials credentials;
    memset(&credentials, 0, sizeof(credentials));
    assert(util_parse_tunnel_token(token, &credentials) == 0);
    assert(strcmp(credentials.account_tag, "account-tag") == 0);
    assert(credentials.tunnel_secret_len == sizeof(secret));
    assert(memcmp(credentials.tunnel_secret, secret, sizeof(secret)) == 0);
    assert(credentials.tunnel_id[0] == 0x01 && credentials.tunnel_id[1] == 0x23 &&
           credentials.tunnel_id[15] == 0xef);

    assert(util_parse_tunnel_token("not-base64!", &credentials) != 0);
    assert(util_parse_tunnel_token("e30=", &credentials) != 0); /* {} */
    uint16_t port = 0;
    assert(util_json_local_service_port(
        "{\"version\":1,\"config\":{\"ingress\":["
        "{\"service\":\"http_status:404\"},"
        "{\"hostname\":\"sol.example\",\"service\":\"http://localhost:80\"}]}}",
        &port) == 0 && port == 80);
    assert(util_json_local_service_port(
        "{\"ingress\":[{\"service\":\"http://127.0.0.1:8080\"}]}",
        &port) == 0 && port == 8080);
    assert(util_json_local_service_port(
        "{\"ingress\":[{\"service\":\"http://[::1]:8081\"}]}",
        &port) == 0 && port == 8081);
    assert(util_json_local_service_port(
        "{\"ingress\":[{\"service\":\"http://example.com:80\"}]}",
        &port) != 0);
    printf("token and ingress tests passed\n");
    return 0;
}
