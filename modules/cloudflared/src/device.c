#include "device.h"

#include <stdio.h>
#include <string.h>

#include "cloudflare_ca.h"
#include "http1.h"
#include "tls_client.h"
#include "util.h"
#include "ws.h"

#define QUICK_RESPONSE_MAX 8192U
#define QUICK_REQUEST_MAX 512U

typedef struct {
    const cloudflared_services *services;
    uint16_t port;
    uint32_t tunnel_channel;
    tls_client *tls;
    tunnel *tunnel;
} device_context;

static char quick_response[QUICK_RESPONSE_MAX];

static void device_log(const cloudflared_services *services, const char *text)
{
    if (services && services->log && services->log->text) {
        services->log->text(SOLAR_OS_NATIVE_LOG_INFO, "cloudflared", text);
    }
    if (services && services->files && services->files->replace && text) {
        char line[320];
        const int length = snprintf(line, sizeof(line), "%s\n", text);
        if (length > 0) {
            static const char *const paths[] = {
                "/flash/cf-diag.log", "/cf-diag.log", "/sdcard/cf-diag.log", "/modules/cf-diag.log",
            };
            for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
                if (services->files->replace(paths[i], line, (size_t)length) ==
                    SOLAR_OS_NATIVE_OK) break;
            }
        }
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

static int read_token_file(const cloudflared_services *services, const char *path,
                           char *token, size_t capacity, char *error,
                           size_t error_capacity)
{
    if (!services->files || !services->files->open || !services->files->read ||
        !services->files->close) {
        snprintf(error, error_capacity, "token storage service unavailable");
        return -1;
    }
    solar_os_native_file_t *file = NULL;
    uint32_t size = 0;
    if (services->files->open(path, &file, &size) != SOLAR_OS_NATIVE_OK ||
        !file || size == 0U || size + 1U > capacity) {
        snprintf(error, error_capacity, "token file is missing or too large");
        if (file) services->files->close(file);
        return -1;
    }
    size_t read = 0;
    const int result = services->files->read(file, token, size, &read);
    services->files->close(file);
    if (result != SOLAR_OS_NATIVE_OK || read == 0U) {
        snprintf(error, error_capacity, "token file read failed");
        return -1;
    }
    token[read] = 0;
    while (read > 0U && (token[read - 1U] == '\n' || token[read - 1U] == '\r' ||
                         token[read - 1U] == ' ' || token[read - 1U] == '\t')) {
        token[--read] = 0;
    }
    return 0;
}

static int obtain_credentials(const cloudflared_services *services, const char *token_argument,
                              rpc_credentials *credentials, char *hostname,
                              size_t hostname_capacity, char *error,
                              size_t error_capacity)
{
    if (!token_argument || !*token_argument) {
        return quick_tunnel(services, credentials, hostname, hostname_capacity,
                            error, error_capacity);
    }
    char token[512];
    if (token_argument[0] == '/') {
        if (read_token_file(services, token_argument, token, sizeof(token), error,
                            error_capacity) != 0) {
            return -1;
        }
    } else {
        if (strlen(token_argument) + 1U > sizeof(token)) {
            snprintf(error, error_capacity, "tunnel token is too long");
            return -1;
        }
        strcpy(token, token_argument);
        if (services->crypto && services->crypto->wipe) {
            services->crypto->wipe((void *)token_argument, strlen(token_argument));
        }
    }
    const int result = util_parse_tunnel_token(token, credentials);
    if (services->crypto && services->crypto->wipe) {
        services->crypto->wipe(token, sizeof(token));
    }
    if (result != 0) {
        snprintf(error, error_capacity, "tunnel token fields are missing or invalid");
        return -1;
    }
    hostname[0] = 0;
    return 0;
}

static void device_sleep(const cloudflared_services *services, uint32_t milliseconds)
{
    if (!services->time || !services->time->sleep_ms) {
        return;
    }
    while (milliseconds > 0U &&
           !(services->cancelled && services->cancelled(services->cancel_user))) {
        const uint32_t slice = milliseconds > 500U ? 500U : milliseconds;
        services->time->sleep_ms(slice);
        milliseconds -= slice;
    }
}

static uint16_t origin_port(const device_context *context)
{
    if (context->port != 0U) return context->port;
    if (context->tunnel && context->tunnel->shared_origin_port &&
        *context->tunnel->shared_origin_port != 0U) {
        return *context->tunnel->shared_origin_port;
    }
    return context->tunnel ? context->tunnel->origin_port : 0U;
}

static int ws_connect(void *user, const char *host, uint16_t port, uint32_t *handle)
{
    (void)host;
    device_context *context = user;
    return context->services->net->tcp_connect(context->services->net_context,
                                               "127.0.0.1", port, 5000,
                                               handle) == SOLAR_OS_NATIVE_OK
               ? 0 : -1;
}

static int ws_send(void *user, uint32_t handle, const void *data, size_t length)
{
    device_context *context = user;
    return context->services->net->send(context->services->net_context, handle,
                                        SOLAR_OS_NATIVE_NET_TCP, NULL, 0,
                                        data, length, false, 10000) ==
                   SOLAR_OS_NATIVE_OK
               ? 0 : -1;
}

static int ws_receive(void *user, uint32_t handle, void *data, size_t capacity,
                      uint32_t timeout_ms)
{
    device_context *context = user;
    solar_os_native_net_receive_v1_t received;
    memset(&received, 0, sizeof(received));
    const int result = context->services->net->receive(
        context->services->net_context, handle, SOLAR_OS_NATIVE_NET_TCP,
        data, capacity, timeout_ms, &received);
    if (result != SOLAR_OS_NATIVE_OK) return -1;
    if ((received.flags & SOLAR_OS_NATIVE_NET_CLOSED) != 0U) return -1;
    if ((received.flags & SOLAR_OS_NATIVE_NET_TIMED_OUT) != 0U) return 0;
    return (int)received.bytes;
}

static void ws_close(void *user, uint32_t handle)
{
    device_context *context = user;
    context->services->net->channel_close(context->services->net_context, handle);
}

static int device_websocket_open(void *user, int32_t stream_id,
                                 const h2_request *request,
                                 ws_open_result *result)
{
    (void)stream_id;
    device_context *context = user;
    const ws_io io = {
        .user = context,
        .connect = ws_connect,
        .send = ws_send,
        .receive = ws_receive,
        .close = ws_close,
    };
    return ws_open(&io, origin_port(context), request, result);
}

static int device_websocket_send(void *user, uint32_t handle,
                                 const uint8_t *data, size_t length)
{
    return ws_send(user, handle, data, length);
}

static int device_websocket_receive(void *user, uint32_t handle, void *data,
                                    size_t capacity, uint32_t timeout_ms)
{
    return ws_receive(user, handle, data, capacity, timeout_ms);
}

static void device_websocket_close(void *user, uint32_t handle)
{
    ws_close(user, handle);
}

static int device_read(void *user, void *buffer, size_t capacity)
{
    device_context *context = user;
    if (context->tunnel) tunnel_poll(context->tunnel);
    size_t length = 0;
    const int result = tls_client_read(context->tls, buffer, capacity, 10, &length,
                                       context->services->cancelled,
                                       context->services->cancel_user);
    if (result < 0) return -1;
    return (int)length;
}

static int device_write(void *user, const void *buffer, size_t length)
{
    device_context *context = user;
    const int result = tls_client_write(context->tls, buffer, length, 10000,
                                        context->services->cancelled,
                                        context->services->cancel_user);
    return result == 0 ? (int)length : -1;
}

static int origin_connect(void *user, const char *host, uint16_t port, uint32_t *handle)
{
    (void)host;
    device_context *context = user;
    uint32_t channel = 0;
    int result = context->services->net->tcp_connect(
        context->services->net_context, "127.0.0.1", port, 5000, &channel);
    if (result != SOLAR_OS_NATIVE_OK && context->services->log) {
        char address[46];
        if (context->services->net->resolve &&
            context->services->net->resolve("sol", address, sizeof(address)) ==
                SOLAR_OS_NATIVE_OK) {
            char detail[96];
            snprintf(detail, sizeof(detail), "loopback failed; trying %s", address);
            device_log(context->services, detail);
            result = context->services->net->tcp_connect(
                context->services->net_context, address, port, 5000, &channel);
        }
    }
    if (result != SOLAR_OS_NATIVE_OK) return -1;
    *handle = channel;
    return 0;
}

static int origin_send(void *user, uint32_t handle, const void *data, size_t length)
{
    device_context *context = user;
    return context->services->net->send(context->services->net_context,
                                        handle,
                                        SOLAR_OS_NATIVE_NET_TCP,
                                        NULL, 0, data, length, false, 10000) ==
                   SOLAR_OS_NATIVE_OK
               ? 0
               : -1;
}

static int origin_receive(void *user, uint32_t handle, void *data, size_t capacity)
{
    device_context *context = user;
    if (capacity > 65536U) capacity = 65536U;
    solar_os_native_net_receive_v1_t received;
    memset(&received, 0, sizeof(received));
    const int result = context->services->net->receive(
        context->services->net_context, handle,
        SOLAR_OS_NATIVE_NET_TCP, data, capacity, 500, &received);
    if (result != SOLAR_OS_NATIVE_OK) return -1;
    if ((received.flags & (SOLAR_OS_NATIVE_NET_CLOSED | SOLAR_OS_NATIVE_NET_TIMED_OUT)) != 0U) return 0;
    return (int)received.bytes;
}

static void origin_close(void *user, uint32_t handle)
{
    device_context *context = user;
    context->services->net->channel_close(context->services->net_context, handle);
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
    const int result = http1_fetch(&io, origin_port(context), request, body, body_length, response);
    if (result != 0) {
        char detail[96];
        snprintf(detail, sizeof(detail), "origin fetch failed: %s", http1_last_error());
        device_log(context->services, detail);
    }
    return result;
}

static void device_free_response(void *user, uint8_t *body)
{
    device_context *context = user;
    context->services->memory->free(body);
}

static http1_io device_stream_io = {
    .connect = origin_connect,
    .send = origin_send,
    .receive = origin_receive,
    .close = origin_close,
    .alloc = origin_alloc,
    .free = origin_free,
};

static int device_origin_stream_open(void *user, const h2_request *request,
                                     const uint8_t *body, size_t body_length,
                                     tunnel_origin_response *response, void **handle)
{
    device_context *context = user;
    device_stream_io.user = context;
    http1_stream *stream = http1_stream_open(&device_stream_io, origin_port(context),
                                             request, body, body_length, response);
    if (!stream) {
        char detail[96];
        snprintf(detail, sizeof(detail), "origin stream open failed: %s",
                 http1_last_error());
        device_log(context->services, detail);
        return -1;
    }
    *handle = stream;
    return 0;
}

static int device_origin_stream_open_upload(void *user, const h2_request *request,
                                           void **handle)
{
    device_context *context = user;
    device_stream_io.user = context;
    http1_stream *stream = http1_stream_open_upload(&device_stream_io,
                                                   origin_port(context), request);
    if (!stream) {
        char detail[96];
        snprintf(detail, sizeof(detail), "origin upload open failed: %s",
                 http1_last_error());
        device_log(context->services, detail);
        return -1;
    }
    *handle = stream;
    return 0;
}

static int device_origin_stream_write(void *user, void *handle,
                                      const uint8_t *data, size_t length)
{
    (void)user;
    return http1_stream_write((http1_stream *)handle, data, length);
}

static int device_origin_stream_finish(void *user, void *handle,
                                       tunnel_origin_response *response)
{
    (void)user;
    return http1_stream_finish((http1_stream *)handle, response);
}

static int device_origin_stream_read(void *user, void *handle, uint8_t *data,
                                     size_t capacity, size_t *length, bool *done)
{
    (void)user;
    return http1_stream_read((http1_stream *)handle, data, capacity, length, done);
}

static void device_origin_stream_close(void *user, void *handle)
{
    (void)user;
    http1_stream_close((http1_stream *)handle);
}

static int connect_edge(const cloudflared_services *services, unsigned index,
                        tls_client **client, char *error, size_t error_capacity)
{
    static const char *const edges[] = {
        "region1.v2.argotunnel.com",
        "region2.v2.argotunnel.com",
    };
    for (size_t i = 0; i < sizeof(edges) / sizeof(edges[0]); i++) {
        if (tls_client_connect(client, services->net, services->net_context,
                               services->memory, services->crypto,
                               services->time, services->clock,
                               edges[(index + (unsigned)i) % 2U], 7844, "h2.cftunnel.com",
                               k_cloudflare_origin_ca_pem, 20000,
                               services->cancelled, services->cancel_user,
                               error, error_capacity) == 0) {
            return 0;
        }
    }
    if (error && error_capacity && error[0] == '\0') {
        snprintf(error, error_capacity, "edge TLS connection failed");
    }
    return -1;
}

int cloudflared_device_run(tunnel *tunnels, uint16_t port, const char *token_argument,
                           const cloudflared_services *services,
                           char *error, size_t error_capacity)
{
    if (!tunnels || !services || !services->net || !services->memory ||
        !services->crypto || !services->time) {
        snprintf(error, error_capacity, "service unavailable");
        return -1;
    }
    rpc_credentials credentials;
    memset(&credentials, 0, sizeof(credentials));
    char hostname[256];
    memset(hostname, 0, sizeof(hostname));
    if (obtain_credentials(services, token_argument, &credentials, hostname,
                           sizeof(hostname), error, error_capacity) != 0) {
        device_log(services, error);
        return -1;
    }
    char message[320];
    if (hostname[0]) {
        if (port) {
            snprintf(message, sizeof(message), "tunnel https://%s -> http://127.0.0.1:%u",
                     hostname, (unsigned)port);
        } else {
            snprintf(message, sizeof(message), "tunnel https://%s -> ingress-configured origin",
                     hostname);
        }
    } else {
        if (port) {
            snprintf(message, sizeof(message), "named tunnel -> http://127.0.0.1:%u",
                     (unsigned)port);
        } else {
            snprintf(message, sizeof(message), "named tunnel -> ingress-configured origin");
        }
    }
    device_log(services, message);

    typedef struct {
        device_context context;
        tunnel_platform platform;
        uint32_t backoff_ms;
        int64_t retry_at_us;
        bool connected;
        bool registered;
    } edge_state;
    edge_state edges[CLOUDFLARED_EDGE_CONNECTIONS];
    memset(edges, 0, sizeof(edges));
    uint16_t shared_origin_port = port;
    uint8_t connector_id[16];
    util_random_bytes(connector_id, sizeof(connector_id));

    for (unsigned i = 0; i < CLOUDFLARED_EDGE_CONNECTIONS; i++) {
        edges[i].context.services = services;
        edges[i].context.port = port;
        edges[i].context.tunnel = &tunnels[i];
        edges[i].backoff_ms = 2000U;
        tunnel_platform *platform = &edges[i].platform;
        platform->user = &edges[i].context;
        platform->read = device_read;
        platform->write = device_write;
        platform->origin_request = device_origin;
        platform->free_response = device_free_response;
        platform->origin_stream_open = device_origin_stream_open;
        platform->origin_stream_read = device_origin_stream_read;
        platform->origin_stream_close = device_origin_stream_close;
        platform->origin_stream_open_upload = device_origin_stream_open_upload;
        platform->origin_stream_write = device_origin_stream_write;
        platform->origin_stream_finish = device_origin_stream_finish;
        platform->websocket_open = device_websocket_open;
        platform->websocket_send = device_websocket_send;
        platform->websocket_receive = device_websocket_receive;
        platform->websocket_close = device_websocket_close;
        platform->log = device_tunnel_log;
        platform->stopped = NULL;
        if (tunnel_init_connection(&tunnels[i], platform, &credentials,
                                   (uint8_t)i, connector_id) != 0) {
            snprintf(error, error_capacity, "tunnel init failed");
            return -1;
        }
        tunnels[i].shared_origin_port = &shared_origin_port;
        if (port != 0U) tunnels[i].origin_port = port;
    }

    int final_result = 0;
    while (!(services->cancelled && services->cancelled(services->cancel_user))) {
        bool active = false;
        int64_t now = services->time->now_us();
        for (unsigned i = 0; i < CLOUDFLARED_EDGE_CONNECTIONS; i++) {
            edge_state *edge = &edges[i];
            if (!edge->connected) {
                if (now < edge->retry_at_us) continue;
                char edge_error[128] = {0};
                if (connect_edge(services, i, &edge->context.tls,
                                 edge_error, sizeof(edge_error)) != 0) {
                    if (services->cancelled && services->cancelled(services->cancel_user)) break;
                    char detail[160];
                    snprintf(detail, sizeof(detail), "edge %u connect failed: %s", i,
                             edge_error[0] ? edge_error : "unknown");
                    device_log(services, detail);
                    edge->backoff_ms = edge->backoff_ms < 30000U ?
                        edge->backoff_ms * 2U : 30000U;
                    edge->retry_at_us = now + (int64_t)edge->backoff_ms * 1000;
                    continue;
                }
                if (tunnel_init_connection(&tunnels[i], &edge->platform, &credentials,
                                           (uint8_t)i, connector_id) != 0) {
                    tls_client_close(edge->context.tls);
                    edge->context.tls = NULL;
                    snprintf(error, error_capacity, "tunnel init failed");
                    final_result = -1;
                    break;
                }
                tunnels[i].shared_origin_port = &shared_origin_port;
                if (port != 0U) tunnels[i].origin_port = port;
                edge->connected = true;
                char detail[64];
                snprintf(detail, sizeof(detail), "edge %u connected", i);
                device_log(services, detail);
            }
            const int polled = h2_poll(&tunnels[i].h2);
            if (polled == 0 && tunnels[i].registered) {
                edge->backoff_ms = 2000U;
                if (!edge->registered) {
                    edge->registered = true;
                    char detail[64];
                    snprintf(detail, sizeof(detail), "edge %u registered", i);
                    device_log(services, detail);
                }
            }
            if (polled != 0) {
                char detail[64];
                snprintf(detail, sizeof(detail), "edge %u disconnected", i);
                device_log(services, detail);
                const bool was_registered = tunnels[i].registered;
                tls_client_close(edge->context.tls);
                edge->context.tls = NULL;
                tunnel_reset(&tunnels[i]);
                edge->connected = false;
                edge->registered = false;
                edge->backoff_ms = was_registered ? 2000U :
                    (edge->backoff_ms < 30000U ? edge->backoff_ms * 2U : 30000U);
                edge->retry_at_us = now + (int64_t)edge->backoff_ms * 1000;
                continue;
            }
            active = true;
        }
        if (final_result != 0) break;
        if (!active) device_sleep(services, 50);
    }
    for (unsigned i = 0; i < CLOUDFLARED_EDGE_CONNECTIONS; i++) {
        if (edges[i].context.tls) tls_client_close(edges[i].context.tls);
        tunnel_reset(&tunnels[i]);
    }
    return final_result;
}
