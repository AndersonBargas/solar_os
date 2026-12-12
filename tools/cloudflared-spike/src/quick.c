#include "quick.h"

#include <stdio.h>
#include <string.h>

#include "util.h"

void quick_clear(quick_tunnel *tunnel)
{
    if (!tunnel) return;
    memset(tunnel, 0, sizeof(*tunnel));
}

static int parse_payload(const char *json, quick_tunnel *tunnel,
                         char *error, size_t error_capacity)
{
    if (strstr(json, "\"success\":true") == NULL) {
        snprintf(error, error_capacity, "quick tunnel API rejected the request: %.180s", json);
        return -1;
    }
    char id[64];
    char account[64];
    char secret[128];
    if (util_json_string(json, "hostname", tunnel->hostname,
                         sizeof(tunnel->hostname)) != 0 ||
        util_json_string(json, "id", id, sizeof(id)) != 0 ||
        util_json_string(json, "account_tag", account, sizeof(account)) != 0 ||
        util_json_string(json, "secret", secret, sizeof(secret)) != 0) {
        snprintf(error, error_capacity, "quick tunnel response is missing fields");
        return -1;
    }
    if (util_uuid_parse(id, tunnel->credentials.tunnel_id) != 0) {
        snprintf(error, error_capacity, "quick tunnel id is not a UUID");
        return -1;
    }
    size_t secret_length = 0;
    if (util_base64_decode(secret, strlen(secret),
                           tunnel->credentials.tunnel_secret,
                           sizeof(tunnel->credentials.tunnel_secret),
                           &secret_length, false) != 0 ||
        secret_length == 0U) {
        snprintf(error, error_capacity, "quick tunnel secret is invalid");
        return -1;
    }
    tunnel->credentials.tunnel_secret_len = secret_length;
    snprintf(tunnel->credentials.account_tag,
             sizeof(tunnel->credentials.account_tag), "%s", account);
    return 0;
}

int quick_create(quick_tunnel *tunnel, char *error, size_t error_capacity)
{
    if (!tunnel) return -1;
    quick_clear(tunnel);
    if (error && error_capacity) error[0] = 0;

    FILE *pipe = popen(
        "curl -sS --max-time 20 -X POST -H 'Content-Type: application/json' "
        "-d '{}' https://api.trycloudflare.com/tunnel",
        "r");
    if (!pipe) {
        snprintf(error, error_capacity, "could not run curl");
        return -1;
    }
    char response[8192];
    size_t length = 0;
    while (length + 1U < sizeof(response)) {
        const size_t got = fread(response + length, 1, sizeof(response) - 1U - length, pipe);
        if (got == 0U) break;
        length += got;
    }
    response[length] = 0;
    const int status = pclose(pipe);
    if (status != 0) {
        snprintf(error, error_capacity, "curl failed with status %d", status);
        return -1;
    }
    return parse_payload(response, tunnel, error, error_capacity);
}

int quick_parse_token(const char *token, quick_tunnel *tunnel,
                      char *error, size_t error_capacity)
{
    if (!tunnel || !token) return -1;
    quick_clear(tunnel);
    uint8_t decoded[2048];
    size_t length = 0;
    if (util_base64_decode(token, strlen(token), decoded, sizeof(decoded) - 1U,
                           &length, true) != 0 || length == 0U) {
        snprintf(error, error_capacity, "tunnel token is not valid base64");
        return -1;
    }
    decoded[length] = 0;
    char account[64];
    char secret[128];
    char id[64];
    if (util_json_string((const char *)decoded, "a", account, sizeof(account)) != 0 ||
        util_json_string((const char *)decoded, "s", secret, sizeof(secret)) != 0 ||
        util_json_string((const char *)decoded, "t", id, sizeof(id)) != 0) {
        snprintf(error, error_capacity, "tunnel token is missing a, s or t");
        return -1;
    }
    if (util_uuid_parse(id, tunnel->credentials.tunnel_id) != 0) {
        snprintf(error, error_capacity, "tunnel id is not a UUID");
        return -1;
    }
    size_t secret_length = 0;
    if (util_base64_decode(secret, strlen(secret),
                           tunnel->credentials.tunnel_secret,
                           sizeof(tunnel->credentials.tunnel_secret),
                           &secret_length, false) != 0 ||
        secret_length == 0U) {
        snprintf(error, error_capacity, "tunnel secret is invalid");
        return -1;
    }
    tunnel->credentials.tunnel_secret_len = secret_length;
    snprintf(tunnel->credentials.account_tag,
             sizeof(tunnel->credentials.account_tag), "%s", account);
    tunnel->hostname[0] = 0;
    return 0;
}
