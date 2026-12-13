#include "tunnel.h"

#include <stdio.h>
#include <string.h>

#include "util.h"

/* Keep the forwarded request inside the 16 KiB HTTP/1 buffer, leaving room
 * for the request line and the filtered headers. */
#define TUNNEL_MAX_FORWARD_BODY (14U * 1024U)

static const char *const k_meta = "{\"src\":\"origin\"}";

void tunnel_log(tunnel *tunnel, const char *message)
{
    if (tunnel && tunnel->platform.log) tunnel->platform.log(tunnel->platform.user, message);
}

static tunnel_response_slot *find_slot(tunnel *tunnel, int32_t stream_id, bool create)
{
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        if (tunnel->responses[i].stream_id == stream_id && tunnel->responses[i].body) {
            return &tunnel->responses[i];
        }
    }
    if (!create) return NULL;
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        if (tunnel->responses[i].stream_id == 0) {
            tunnel->responses[i].stream_id = stream_id;
            return &tunnel->responses[i];
        }
    }
    return NULL;
}

static int tunnel_read_callback(void *user, void *buffer, size_t capacity)
{
    tunnel *tunnel = user;
    return tunnel->platform.read ? tunnel->platform.read(tunnel->platform.user,
                                                         buffer, capacity) : -1;
}

static int tunnel_write_callback(void *user, const void *buffer, size_t length)
{
    tunnel *tunnel = user;
    return tunnel->platform.write ? tunnel->platform.write(tunnel->platform.user,
                                                           buffer, length) : -1;
}

static tunnel_websocket_slot *find_websocket(tunnel *tunnel, int32_t stream_id)
{
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        if (tunnel->websockets[i].active &&
            tunnel->websockets[i].stream_id == stream_id) {
            return &tunnel->websockets[i];
        }
    }
    return NULL;
}

static tunnel_websocket_slot *allocate_websocket(tunnel *tunnel, int32_t stream_id)
{
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        if (!tunnel->websockets[i].active) {
            tunnel->websockets[i].stream_id = stream_id;
            tunnel->websockets[i].handle = 0;
            tunnel->websockets[i].active = true;
            return &tunnel->websockets[i];
        }
    }
    return NULL;
}

static void release_websocket(tunnel *tunnel, tunnel_websocket_slot *slot)
{
    if (!slot || !slot->active) return;
    if (tunnel->platform.websocket_close && slot->handle) {
        tunnel->platform.websocket_close(tunnel->platform.user, slot->handle);
    }
    slot->active = false;
    slot->stream_id = 0;
    slot->handle = 0;
}

static int websocket_open_callback(void *user, int32_t stream_id,
                                   const h2_request *request)
{
    tunnel *tunnel = user;
    if (!tunnel->platform.websocket_open) return -1;
    ws_open_result result;
    memset(&result, 0, sizeof(result));
    const int opened = tunnel->platform.websocket_open(tunnel->platform.user,
                                                       stream_id, request, &result);
    if (opened != 0 || result.status != 101 || result.serialized_length == 0U) {
        const h2_header headers[] = {{"content-type", "text/plain"}};
        (void)h2_submit_websocket_response(&tunnel->h2, stream_id, 502,
                                           headers, 1);
        (void)h2_close_websocket(&tunnel->h2, stream_id);
        return -1;
    }
    tunnel_websocket_slot *slot = allocate_websocket(tunnel, stream_id);
    if (!slot) {
        if (tunnel->platform.websocket_close && result.handle) {
            tunnel->platform.websocket_close(tunnel->platform.user, result.handle);
        }
        return -1;
    }
    slot->handle = result.handle;
    const h2_header headers[2] = {
        {"cf-cloudflared-response-headers", result.serialized_headers},
        {"cf-cloudflared-response-meta", k_meta},
    };
    if (h2_submit_websocket_response(&tunnel->h2, stream_id, 200, headers, 2) != 0) {
        release_websocket(tunnel, slot);
        return -1;
    }
    if (result.pending_length > 0U &&
        h2_send_websocket(&tunnel->h2, stream_id, result.pending,
                          result.pending_length) != 0) {
        release_websocket(tunnel, slot);
        return -1;
    }
    return 0;
}

static void h2_configuration_callback(void *user, int32_t stream_id,
                                      const uint8_t *data, size_t length)
{
    tunnel *tunnel = user;
    uint32_t version = 0;
    if (data && length > 0U) {
        const size_t copy = length < sizeof(tunnel->config_request) - 1U ?
            length : sizeof(tunnel->config_request) - 1U;
        memcpy(tunnel->config_request, data, copy);
        tunnel->config_request[copy] = 0;
        (void)util_json_uint32(tunnel->config_request, "version", &version);
        if (tunnel->origin_port == 0U) {
            uint16_t port = 0;
            if (util_json_local_service_port(tunnel->config_request, &port) == 0) {
                tunnel->origin_port = port;
                char message[64];
                snprintf(message, sizeof(message), "ingress origin port %u", (unsigned)port);
                tunnel_log(tunnel, message);
            }
        }
    }
    const int written = snprintf(tunnel->config_response,
                                 sizeof(tunnel->config_response),
                                 "{\"latestAppliedVersion\":%u}",
                                 (unsigned)version);
    if (written <= 0) return;
    const h2_header headers[] = {{"content-type", "application/json"}};
    if (h2_submit_response(&tunnel->h2, stream_id, 200, headers, 1,
                           (const uint8_t *)tunnel->config_response,
                           (size_t)written) != 0) {
        tunnel_log(tunnel, "configuration response failed");
    }
}

static void h2_websocket_start_callback(void *user, int32_t stream_id,
                                        const h2_request *request)
{
    tunnel *tunnel = user;
    if (websocket_open_callback(tunnel, stream_id, request) != 0) {
        tunnel_log(tunnel, "websocket origin handshake failed");
    }
}

static void h2_websocket_data_callback(void *user, int32_t stream_id,
                                       const uint8_t *data, size_t length)
{
    tunnel *tunnel = user;
    tunnel_websocket_slot *slot = find_websocket(tunnel, stream_id);
    if (!slot || !tunnel->platform.websocket_send ||
        tunnel->platform.websocket_send(tunnel->platform.user, slot->handle,
                                        data, length) != 0) {
        if (slot) release_websocket(tunnel, slot);
        (void)h2_close_websocket(&tunnel->h2, stream_id);
    }
}

static void h2_websocket_close_callback(void *user, int32_t stream_id)
{
    tunnel *tunnel = user;
    tunnel_websocket_slot *slot = find_websocket(tunnel, stream_id);
    if (slot) release_websocket(tunnel, slot);
}

static void h2_log_callback(void *user, const char *message)
{
    tunnel_log(user, message);
}

static tunnel_stream_slot *find_stream_slot(tunnel *tunnel, int32_t stream_id)
{
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        if (tunnel->streams[i].active && tunnel->streams[i].stream_id == stream_id) {
            return &tunnel->streams[i];
        }
    }
    return NULL;
}

static void release_stream_slot(tunnel *tunnel, tunnel_stream_slot *slot)
{
    if (!slot || !slot->active) return;
    if (tunnel->platform.origin_stream_close && slot->handle) {
        tunnel->platform.origin_stream_close(tunnel->platform.user, slot->handle);
    }
    memset(slot, 0, sizeof(*slot));
}

static int origin_stream_source(void *user, uint8_t *buffer, size_t capacity,
                                size_t *length, bool *done)
{
    tunnel_stream_slot *slot = user;
    if (!slot || !slot->active || !slot->owner ||
        !slot->owner->platform.origin_stream_read) {
        return -1;
    }
    return slot->owner->platform.origin_stream_read(
        slot->owner->platform.user, slot->handle, buffer, capacity, length, done);
}

static tunnel_stream_slot *find_free_stream_slot(tunnel *tunnel)
{
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        if (!tunnel->streams[i].active) return &tunnel->streams[i];
    }
    return NULL;
}

static void submit_stream_response(tunnel *tunnel, tunnel_stream_slot *slot,
                                   int32_t stream_id,
                                   const tunnel_origin_response *response)
{
    h2_header headers[3];
    size_t count = 0;
    if (response->serialized_length > 0U) {
        headers[count++] = (h2_header){
            "cf-cloudflared-response-headers", response->serialized_headers};
    }
    headers[count++] = (h2_header){"cf-cloudflared-response-meta", k_meta};
    if (response->content_length[0]) {
        headers[count++] = (h2_header){"content-length", response->content_length};
    }
    if (h2_submit_response_stream(&tunnel->h2, stream_id, response->status,
                                  headers, count, origin_stream_source, slot) != 0) {
        release_stream_slot(tunnel, slot);
        const uint8_t *text = (const uint8_t *)"origin response failed\n";
        const h2_header simple[] = {{"content-type", "text/plain"}};
        (void)h2_submit_response(&tunnel->h2, stream_id, 502, simple, 1,
                                 text, strlen((const char *)text));
    }
}

static void h2_request_start_callback(void *user, int32_t stream_id,
                                      const h2_request *request)
{
    tunnel *tunnel = user;
    char detail[160];
    snprintf(detail, sizeof(detail), "request %s %s", request->method, request->path);
    tunnel_log(tunnel, detail);
    tunnel_stream_slot *slot = find_free_stream_slot(tunnel);
    if (!slot) {
        const uint8_t *text = (const uint8_t *)"too many concurrent responses\n";
        const h2_header simple[] = {{"content-type", "text/plain"}};
        (void)h2_submit_response(&tunnel->h2, stream_id, 503, simple, 1,
                                 text, strlen((const char *)text));
        return;
    }
    void *handle = NULL;
    if (tunnel->platform.origin_stream_open_upload(tunnel->platform.user,
                                                   request, &handle) != 0) {
        tunnel_log(tunnel, "origin stream upload open failed");
        const uint8_t *text = (const uint8_t *)"origin unavailable\n";
        const h2_header simple[] = {{"content-type", "text/plain"}};
        (void)h2_submit_response(&tunnel->h2, stream_id, 502, simple, 1,
                                 text, strlen((const char *)text));
        return;
    }
    slot->stream_id = stream_id;
    slot->handle = handle;
    slot->owner = tunnel;
    slot->active = true;
    slot->upload = true;
}

static void h2_request_data_callback(void *user, int32_t stream_id,
                                     const uint8_t *data, size_t length)
{
    tunnel *tunnel = user;
    tunnel_stream_slot *slot = find_stream_slot(tunnel, stream_id);
    if (!slot || !slot->upload || slot->failed) return;
    if (length > 0U &&
        tunnel->platform.origin_stream_write(tunnel->platform.user, slot->handle,
                                             data, length) != 0) {
        slot->failed = true;
        if (tunnel->platform.origin_stream_close && slot->handle) {
            tunnel->platform.origin_stream_close(tunnel->platform.user, slot->handle);
            slot->handle = NULL;
        }
    }
}

static void h2_request_end_callback(void *user, int32_t stream_id)
{
    tunnel *tunnel = user;
    tunnel_stream_slot *slot = find_stream_slot(tunnel, stream_id);
    if (!slot) return;
    if (slot->failed) {
        const uint8_t *text = (const uint8_t *)"origin upload failed\n";
        const h2_header simple[] = {{"content-type", "text/plain"}};
        (void)h2_submit_response(&tunnel->h2, stream_id, 502, simple, 1,
                                 text, strlen((const char *)text));
        release_stream_slot(tunnel, slot);
        return;
    }
    tunnel_origin_response response;
    memset(&response, 0, sizeof(response));
    if (tunnel->platform.origin_stream_finish(tunnel->platform.user, slot->handle,
                                              &response) != 0) {
        const uint8_t *text = (const uint8_t *)"origin response failed\n";
        const h2_header simple[] = {{"content-type", "text/plain"}};
        (void)h2_submit_response(&tunnel->h2, stream_id, 502, simple, 1,
                                 text, strlen((const char *)text));
        release_stream_slot(tunnel, slot);
        return;
    }
    slot->upload = false;
    submit_stream_response(tunnel, slot, stream_id, &response);
}

static void h2_request_callback(void *user, int32_t stream_id, const h2_request *request,
                                const uint8_t *body, size_t body_length)
{
    tunnel *tunnel = user;
    char detail[160];
    snprintf(detail, sizeof(detail), "request %s %s", request->method, request->path);
    tunnel_log(tunnel, detail);

    if (request->body_overflow || body_length > TUNNEL_MAX_FORWARD_BODY) {
        const uint8_t *text = (const uint8_t *)"request body too large\n";
        const h2_header headers[] = {{"content-type", "text/plain"}};
        (void)h2_submit_response(&tunnel->h2, stream_id, 413, headers, 1,
                                 text, strlen((const char *)text));
        return;
    }

    if (tunnel->platform.origin_stream_open) {
        tunnel_origin_response stream_response;
        memset(&stream_response, 0, sizeof(stream_response));
        void *origin_handle = NULL;
        if (tunnel->platform.origin_stream_open(tunnel->platform.user, request,
                                                body, body_length,
                                                &stream_response, &origin_handle) != 0) {
            tunnel_log(tunnel, "origin stream open failed");
            const uint8_t *text = (const uint8_t *)"origin unavailable\n";
            const h2_header simple[] = {{"content-type", "text/plain"}};
            (void)h2_submit_response(&tunnel->h2, stream_id, 502, simple, 1,
                                     text, strlen((const char *)text));
            return;
        }
        tunnel_stream_slot *slot = NULL;
        for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
            if (!tunnel->streams[i].active) {
                slot = &tunnel->streams[i];
                break;
            }
        }
        if (!slot) {
            tunnel->platform.origin_stream_close(tunnel->platform.user, origin_handle);
            const uint8_t *text = (const uint8_t *)"too many concurrent responses\n";
            const h2_header simple[] = {{"content-type", "text/plain"}};
            (void)h2_submit_response(&tunnel->h2, stream_id, 503, simple, 1,
                                     text, strlen((const char *)text));
            return;
        }
        slot->stream_id = stream_id;
        slot->handle = origin_handle;
        slot->owner = tunnel;
        slot->active = true;
        submit_stream_response(tunnel, slot, stream_id, &stream_response);
        return;
    }

    tunnel_origin_response response;
    memset(&response, 0, sizeof(response));
    if (!tunnel->platform.origin_request ||
        tunnel->platform.origin_request(tunnel->platform.user, request, body, body_length,
                                        &response) != 0) {
        tunnel_log(tunnel, "origin request failed");
        const uint8_t *text = (const uint8_t *)"origin unavailable\n";
        const h2_header headers[] = {{"content-type", "text/plain"}};
        (void)h2_submit_response(&tunnel->h2, stream_id, 502, headers, 1,
                                 text, strlen((const char *)text));
        return;
    }

    char content_length[32];
    if (response.content_length[0]) {
        snprintf(content_length, sizeof(content_length), "%s", response.content_length);
    } else {
        snprintf(content_length, sizeof(content_length), "%zu", response.body_length);
    }
    h2_header headers[3] = {
        {"cf-cloudflared-response-headers", response.serialized_headers},
        {"cf-cloudflared-response-meta", k_meta},
        {"content-length", content_length},
    };
    if (response.serialized_length == 0U) {
        headers[0].value = "";
    }
    if (response.body && response.body_length > 0U) {
        tunnel_response_slot *slot = find_slot(tunnel, stream_id, true);
        if (!slot) {
            if (tunnel->platform.free_response) {
                tunnel->platform.free_response(tunnel->platform.user, response.body);
            }
            const uint8_t *text = (const uint8_t *)"too many concurrent responses\n";
            const h2_header simple[] = {{"content-type", "text/plain"}};
            (void)h2_submit_response(&tunnel->h2, stream_id, 503, simple, 1,
                                     text, strlen((const char *)text));
            return;
        }
        slot->body = response.body;
        if (h2_submit_response(&tunnel->h2, stream_id, response.status,
                               headers, 3, response.body, response.body_length) != 0) {
            tunnel_log(tunnel, "submit response failed");
            tunnel->platform.free_response(tunnel->platform.user, response.body);
            slot->body = NULL;
            slot->stream_id = 0;
        }
    } else {
        if (h2_submit_response(&tunnel->h2, stream_id, response.status,
                               headers, 3, NULL, 0) != 0) {
            tunnel_log(tunnel, "could not submit response");
        }
        if (response.body && tunnel->platform.free_response) {
            tunnel->platform.free_response(tunnel->platform.user, response.body);
        }
    }
}

static void h2_control_start_callback(void *user, int32_t stream_id)
{
    tunnel *tunnel = user;
    (void)stream_id;
    if (tunnel->bootstrap_sent) return;
    uint8_t message[1024];
    size_t length = 0;
    if (rpc_build_bootstrap(message, sizeof(message), &length) == 0) {
        if (h2_send_control(&tunnel->h2, message, length) == 0) {
            tunnel->bootstrap_sent = true;
        }
    }
}

static int handle_control_message(tunnel *tunnel)
{
    while (tunnel->control_in_length >= 8U) {
        const uint32_t segments = (uint32_t)tunnel->control_in[0] |
                                  ((uint32_t)tunnel->control_in[1] << 8) |
                                  ((uint32_t)tunnel->control_in[2] << 16) |
                                  ((uint32_t)tunnel->control_in[3] << 24);
        const uint32_t segment_count = segments + 1U;
        if (segment_count == 0U || segment_count > 16U) return -1;
        const size_t table = 4U * (1U + segment_count);
        if (tunnel->control_in_length < table) return 0;
        uint64_t total = table;
        for (uint32_t i = 0; i < segment_count; i++) {
            const size_t offset = 4U + 4U * i;
            const uint32_t words = (uint32_t)tunnel->control_in[offset] |
                                   ((uint32_t)tunnel->control_in[offset + 1] << 8) |
                                   ((uint32_t)tunnel->control_in[offset + 2] << 16) |
                                   ((uint32_t)tunnel->control_in[offset + 3] << 24);
            total += (uint64_t)words * 8U;
        }
        if (total > TUNNEL_CONTROL_MAX || total > tunnel->control_in_length) return 0;

        rpc_outcome outcome;
        const int result = rpc_handle_message(tunnel->control_in, (size_t)total,
                                              &tunnel->registration, &outcome);
        if (result != 0 || tunnel->registration.error[0] != 0) {
            tunnel_log(tunnel, tunnel->registration.error);
            return -1;
        }
        if (outcome.action == RPC_ACTION_REGISTER) {
            static uint8_t message[4096];
            size_t length = 0;
            if (rpc_build_register(message, sizeof(message), &length,
                                   &tunnel->credentials, tunnel->connection_index,
                                   tunnel->client_id, "2026.12.0", "solaros") != 0) {
                return -1;
            }
            if (h2_send_control(&tunnel->h2, message, length) != 0) return -1;
        } else if (outcome.action == RPC_ACTION_RETURN_BOOTSTRAP) {
            uint8_t response[1024];
            size_t length = 0;
            if (rpc_build_return_bootstrap(response, sizeof(response), &length,
                                           outcome.question_id) == 0) {
                (void)h2_send_control(&tunnel->h2, response, length);
            }
        } else if (outcome.action == RPC_ACTION_RETURN_UNIMPLEMENTED) {
            uint8_t response[1024];
            size_t length = 0;
            if (rpc_build_return_exception(response, sizeof(response), &length,
                                           outcome.question_id, "unimplemented") == 0) {
                (void)h2_send_control(&tunnel->h2, response, length);
            }
        }
        if (tunnel->registration.registered && !tunnel->registered) {
            tunnel->registered = true;
            char uuid[40];
            util_hex(tunnel->registration.uuid, 16, uuid, sizeof(uuid));
            char detail[160];
            snprintf(detail, sizeof(detail), "registered uuid=%s location=%s remote=%s",
                     uuid, tunnel->registration.location,
                     tunnel->registration.remotely_managed ? "yes" : "no");
            tunnel_log(tunnel, detail);
        }
        memmove(tunnel->control_in, tunnel->control_in + total,
                tunnel->control_in_length - (size_t)total);
        tunnel->control_in_length -= (size_t)total;
    }
    return 0;
}

static void h2_control_data_callback(void *user, const uint8_t *data, size_t length)
{
    tunnel *tunnel = user;
    if (length > TUNNEL_CONTROL_MAX - tunnel->control_in_length) {
        tunnel_log(tunnel, "control stream overflow");
        h2_stop(&tunnel->h2);
        return;
    }
    memcpy(tunnel->control_in + tunnel->control_in_length, data, length);
    tunnel->control_in_length += length;
    if (handle_control_message(tunnel) != 0) {
        tunnel_log(tunnel, "control protocol error");
        h2_stop(&tunnel->h2);
    }
}

static void h2_closed_callback(void *user, int32_t stream_id)
{
    tunnel *tunnel = user;
    tunnel_websocket_slot *websocket = find_websocket(tunnel, stream_id);
    if (websocket) release_websocket(tunnel, websocket);
    tunnel_stream_slot *stream = find_stream_slot(tunnel, stream_id);
    if (stream) release_stream_slot(tunnel, stream);
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        if (tunnel->responses[i].stream_id == stream_id) {
            if (tunnel->responses[i].body && tunnel->platform.free_response) {
                tunnel->platform.free_response(tunnel->platform.user,
                                               tunnel->responses[i].body);
            }
            tunnel->responses[i].body = NULL;
            tunnel->responses[i].stream_id = 0;
            break;
        }
    }
}

void tunnel_reset(tunnel *tunnel)
{
    if (!tunnel) return;
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        if (tunnel->websockets[i].active) {
            release_websocket(tunnel, &tunnel->websockets[i]);
        }
    }
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        release_stream_slot(tunnel, &tunnel->streams[i]);
    }
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        if (tunnel->responses[i].body && tunnel->platform.free_response) {
            tunnel->platform.free_response(tunnel->platform.user,
                                           tunnel->responses[i].body);
        }
    }
    memset(tunnel, 0, sizeof(*tunnel));
}

void tunnel_poll(tunnel *tunnel)
{
    if (!tunnel || !tunnel->platform.websocket_receive) return;
    uint8_t buffer[4096];
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        tunnel_websocket_slot *slot = &tunnel->websockets[i];
        if (!slot->active) continue;
        const int received = tunnel->platform.websocket_receive(
            tunnel->platform.user, slot->handle, buffer, sizeof(buffer), 10);
        if (received > 0) {
            if (h2_send_websocket(&tunnel->h2, slot->stream_id, buffer,
                                  (size_t)received) != 0) {
                (void)h2_close_websocket(&tunnel->h2, slot->stream_id);
                release_websocket(tunnel, slot);
            }
        } else if (received < 0) {
            (void)h2_close_websocket(&tunnel->h2, slot->stream_id);
            release_websocket(tunnel, slot);
        }
    }
}

int tunnel_init(tunnel *tunnel, const tunnel_platform *platform,
                const rpc_credentials *credentials)
{
    uint8_t client_id[16];
    util_random_bytes(client_id, sizeof(client_id));
    return tunnel_init_connection(tunnel, platform, credentials, 0, client_id);
}

int tunnel_init_connection(tunnel *tunnel, const tunnel_platform *platform,
                           const rpc_credentials *credentials,
                           uint8_t connection_index,
                           const uint8_t client_id[16])
{
    if (!tunnel || !platform || !credentials || !client_id || connection_index > 3U) return -1;
    tunnel_reset(tunnel);
    tunnel->platform = *platform;
    tunnel->credentials = *credentials;
    memcpy(tunnel->client_id, client_id, sizeof(tunnel->client_id));
    tunnel->connection_index = connection_index;
    h2_config config;
    memset(&config, 0, sizeof(config));
    config.user = tunnel;
    config.read = tunnel_read_callback;
    config.write = tunnel_write_callback;
    config.log = h2_log_callback;
    config.on_request = h2_request_callback;
    if (platform->origin_stream_open_upload && platform->origin_stream_write &&
        platform->origin_stream_finish) {
        config.on_request_start = h2_request_start_callback;
        config.on_request_data = h2_request_data_callback;
        config.on_request_end = h2_request_end_callback;
    }
    config.on_control_start = h2_control_start_callback;
    config.on_control_data = h2_control_data_callback;
    config.on_configuration = h2_configuration_callback;
    config.on_websocket_start = h2_websocket_start_callback;
    config.on_websocket_data = h2_websocket_data_callback;
    config.on_websocket_close = h2_websocket_close_callback;
    config.on_closed = h2_closed_callback;
    h2_init(&tunnel->h2, &config);
    return 0;
}

int tunnel_run(tunnel *tunnel)
{
    if (!tunnel) return -1;
    const int result = h2_run(&tunnel->h2);
    char detail[64];
    snprintf(detail, sizeof(detail), "tunnel loop returned %d", result);
    tunnel_log(tunnel, detail);
    if (tunnel->platform.stopped) tunnel->platform.stopped(tunnel->platform.user);
    return result;
}

void tunnel_stop(tunnel *tunnel)
{
    if (!tunnel) return;
    tunnel->stopped = true;
    h2_stop(&tunnel->h2);
}
