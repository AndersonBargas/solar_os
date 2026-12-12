#include "device.h"

#include <stdio.h>
#include <string.h>

#include "cloudflare_ca.h"
#include "http1.h"
#include "util.h"

#define QUICK_RESPONSE_MAX 8192U
#define QUICK_REQUEST_MAX 512U

typedef struct {
    const cloudflared_services *services;
    uint16_t port;
    uint32_t tunnel_channel;
    uint32_t origin_channel;
} device_context;

static char quick_response[QUICK_RESPONSE_MAX];

static void device_log(const cloudflared_services *services, const char *text)
{
    if (services && services->log && services->log->text) {
        services->log->text(SOLAR_OS_NATIVE_LOG_INFO, "cloudflared", text);
    }
}

static void device_tunnel_log(void *user, const char *message)
{
    device_context *context = user;
    device_log(context->services, message);
}

static int quick_tunnel(const cloudflared_services *services,
                        rpc_credentials *credentials, char *hostname,
                        size_t hostname_capacity, char *error, size_t error_capacity)
{
    uint32_t channel = 0;
    int result = services->net->tls_connect(services->net_context,
                                            "api.trycloudflare.com", 443,
                                            15000, &channel);
    if (result != SOLAR_OS_NATIVE_OK) {
        snprintf(error, error_capacity, "quick tunnel API TLS failed");
        return -1;
    }
    char request[QUICK_REQUEST_MAX];
    const int request_length = snprintf(request, sizeof(request),
        "POST /tunnel HTTP/1.1\r\n"
        "Host: api.trycloudflare.com\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 2\r\n"
        "User-Agent: solaros-cloudflared/0.1\r\n"
        "Connection: close\r\n\r\n{}");
    if (request_length <= 0 || (size_t)request_length >= sizeof(request) ||
        services->net->send(services->net_context, channel,
                            SOLAR_OS_NATIVE_NET_TLS, NULL, 0,
                            request, (size_t)request_length, false,
                            10000) != SOLAR_OS_NATIVE_OK) {
        services->net->channel_close(services->net_context, channel);
        snprintf(error, error_capacity, "quick tunnel API request failed");
        return -1;
    }
    size_t length = 0;
    for (;;) {
        solar_os_native_net_receive_v1_t received;
        memset(&received, 0, sizeof(received));
        result = services->net->receive(services->net_context, channel,
                                        SOLAR_OS_NATIVE_NET_TLS,
                                        quick_response + length,
                                        sizeof(quick_response) - 1U - length,
                                        5000, &received);
        if (result != SOLAR_OS_NATIVE_OK) {
            snprintf(error, error_capacity, "quick tunnel API read failed");
            services->net->channel_close(services->net_context, channel);
            return -1;
        }
        if (received.bytes > 0U) length += received.bytes;
        if ((received.flags & (SOLAR_OS_NATIVE_NET_CLOSED | SOLAR_OS_NATIVE_NET_TIMED_OUT)) != 0U) break;
        if (length + 1U >= sizeof(quick_response)) break;
    }
    services->net->channel_close(services->net_context, channel);
    quick_response[length] = 0;

    char *body = strstr(quick_response, "\r\n\r\n");
    if (!body) {
        snprintf(error, error_capacity, "quick tunnel API response is invalid");
        return -1;
    }
    body += 4;
    if (!strstr(body, "\"success\":true")) {
        snprintf(error, error_capacity, "quick tunnel API rejected the request");
        return -1;
    }
    char id[64];
    char account[64];
    char secret[128];
    if (util_json_string(body, "hostname", hostname, hostname_capacity) != 0 ||
        util_json_string(body, "id", id, sizeof(id)) != 0 ||
        util_json_string(body, "account_tag", account, sizeof(account)) != 0 ||
        util_json_string(body, "secret", secret, sizeof(secret)) != 0) {
        snprintf(error, error_capacity, "quick tunnel API fields are missing");
        return -1;
    }
    if (util_uuid_parse(id, credentials->tunnel_id) != 0) {
        snprintf(error, error_capacity, "quick tunnel id is invalid");
        return -1;
    }
    size_t secret_length = 0;
    if (util_base64_decode(secret, strlen(secret),
                           credentials->tunnel_secret,
                           sizeof(credentials->tunnel_secret),
                           &secret_length, false) != 0 || secret_length == 0U) {
        snprintf(error, error_capacity, "quick tunnel secret is invalid");
        return -1;
    }
    credentials->tunnel_secret_len = secret_length;
    snprintf(credentials->account_tag, sizeof(credentials->account_tag), "%s", account);
    return 0;
}

static int device_read(void *user, void *buffer, size_t capacity)
{
    device_context *context = user;
    const cloudflared_services *services = context->services;
    for (;;) {
        solar_os_native_net_receive_v1_t received;
        memset(&received, 0, sizeof(received));
        const int result = services->net->receive(services->net_context,
                                                  context->tunnel_channel,
                                                  SOLAR_OS_NATIVE_NET_TLS,
                                                  buffer, capacity, 1000,
                                                  &received);
        if (result != SOLAR_OS_NATIVE_OK) return -1;
        if (received.bytes > 0U) return (int)received.bytes;
        if ((received.flags & SOLAR_OS_NATIVE_NET_CLOSED) != 0U) return -1;
        if ((received.flags & SOLAR_OS_NATIVE_NET_TIMED_OUT) != 0U) continue;
    }
}

static int device_write(void *user, const void *buffer, size_t length)
{
    device_context *context = user;
    const cloudflared_services *services = context->services;
    const int result = services->net->send(services->net_context,
                                           context->tunnel_channel,
                                           SOLAR_OS_NATIVE_NET_TLS,
                                           NULL, 0, buffer, length, false,
                                           10000);
    return result == SOLAR_OS_NATIVE_OK ? (int)length : -1;
}

static int origin_connect(void *user, const char *host, uint16_t port, uint32_t *handle)
{
    (void)host;
    device_context *context = user;
    const int result = context->services->net->tcp_connect(
        context->services->net_context, "127.0.0.1", port, 5000,
        &context->origin_channel);
    if (result != SOLAR_OS_NATIVE_OK) return -1;
    *handle = context->origin_channel;
    return 0;
}

static int origin_send(void *user, uint32_t handle, const void *data, size_t length)
{
    device_context *context = user;
    (void)handle;
    return context->services->net->send(context->services->net_context,
                                        context->origin_channel,
                                        SOLAR_OS_NATIVE_NET_TCP,
                                        NULL, 0, data, length, false, 10000) ==
                   SOLAR_OS_NATIVE_OK
               ? 0
               : -1;
}

static int origin_receive(void *user, uint32_t handle, void *data, size_t capacity)
{
    device_context *context = user;
    (void)handle;
    solar_os_native_net_receive_v1_t received;
    memset(&received, 0, sizeof(received));
    const int result = context->services->net->receive(
        context->services->net_context, context->origin_channel,
        SOLAR_OS_NATIVE_NET_TCP, data, capacity, 10000, &received);
    if (result != SOLAR_OS_NATIVE_OK) return -1;
    if ((received.flags & (SOLAR_OS_NATIVE_NET_CLOSED | SOLAR_OS_NATIVE_NET_TIMED_OUT)) != 0U) return 0;
    return (int)received.bytes;
}

static void origin_close(void *user, uint32_t handle)
{
    device_context *context = user;
    (void)handle;
    context->services->net->channel_close(context->services->net_context,
                                          context->origin_channel);
    context->origin_channel = 0;
}

static void *origin_alloc(void *user, size_t size)
{
    device_context *context = user;
    return context->services->memory->alloc(size);
}

static void origin_free(void *user, void *pointer)
{
    device_context *context = user;
    context->services->memory->free(pointer);
}

static int device_origin(void *user, const h2_request *request,
                         const uint8_t *body, size_t body_length,
                         tunnel_origin_response *response)
{
    device_context *context = user;
    http1_io io = {
        .user = context,
        .connect = origin_connect,
        .send = origin_send,
        .receive = origin_receive,
        .close = origin_close,
        .alloc = origin_alloc,
        .free = origin_free,
    };
    return http1_fetch(&io, context->port, request, body, body_length, response);
}

static void device_free_response(void *user, uint8_t *body)
{
    device_context *context = user;
    context->services->memory->free(body);
}

static int connect_edge(const cloudflared_services *services, uint32_t *channel,
                        char *error, size_t error_capacity)
{
    static const char *const edges[] = {
        "region1.v2.argotunnel.com",
        "region2.v2.argotunnel.com",
    };
    for (size_t i = 0; i < sizeof(edges) / sizeof(edges[0]); i++) {
        const int result = services->net->tls_connect_ca(
            services->net_context, edges[i], 7844, "h2.cftunnel.com",
            k_cloudflare_origin_ca_pem, 20000, channel);
        if (result == SOLAR_OS_NATIVE_OK) return 0;
    }
    snprintf(error, error_capacity, "edge TLS connection failed");
    return -1;
}

int cloudflared_device_run(tunnel *tunnel, uint16_t port,
                           const cloudflared_services *services,
                           char *error, size_t error_capacity)
{
    if (!tunnel || !services || !services->net || !services->memory ||
        !services->crypto || port == 0U) {
        snprintf(error, error_capacity, "service unavailable");
        return -1;
    }
    rpc_credentials credentials;
    memset(&credentials, 0, sizeof(credentials));
    char hostname[256];
    memset(hostname, 0, sizeof(hostname));
    if (quick_tunnel(services, &credentials, hostname, sizeof(hostname),
                     error, error_capacity) != 0) {
        return -1;
    }
    char message[320];
    snprintf(message, sizeof(message), "tunnel https://%s -> http://127.0.0.1:%u",
             hostname, (unsigned)port);
    device_log(services, message);

    device_context context;
    memset(&context, 0, sizeof(context));
    context.services = services;
    context.port = port;

    tunnel_platform platform;
    memset(&platform, 0, sizeof(platform));
    platform.user = &context;
    platform.read = device_read;
    platform.write = device_write;
    platform.origin_request = device_origin;
    platform.free_response = device_free_response;
    platform.log = device_tunnel_log;
    platform.stopped = NULL;

    if (tunnel_init(tunnel, &platform, &credentials) != 0) {
        snprintf(error, error_capacity, "tunnel init failed");
        return -1;
    }
    if (connect_edge(services, &context.tunnel_channel, error, error_capacity) != 0) {
        return -1;
    }
    const int result = tunnel_run(tunnel);
    services->net->channel_close(services->net_context, context.tunnel_channel);
    context.tunnel_channel = 0;
    if (result != 0) {
        snprintf(error, error_capacity, "tunnel loop failed");
        return -1;
    }
    return 0;
}
