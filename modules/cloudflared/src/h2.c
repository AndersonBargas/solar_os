#include "h2.h"

#include <stdio.h>
#include <string.h>

#define FRAME_DATA 0x0
#define FRAME_HEADERS 0x1
#define FRAME_PRIORITY 0x2
#define FRAME_RST_STREAM 0x3
#define FRAME_SETTINGS 0x4
#define FRAME_PUSH_PROMISE 0x5
#define FRAME_PING 0x6
#define FRAME_GOAWAY 0x7
#define FRAME_WINDOW_UPDATE 0x8
#define FRAME_CONTINUATION 0x9

#define FLAG_END_STREAM 0x1
#define FLAG_ACK 0x1
#define FLAG_END_HEADERS 0x4
#define FLAG_PADDED 0x8
#define FLAG_PRIORITY 0x20

#define SETTINGS_HEADER_TABLE_SIZE 0x1
#define SETTINGS_MAX_CONCURRENT_STREAMS 0x3
#define SETTINGS_INITIAL_WINDOW_SIZE 0x4
#define SETTINGS_MAX_FRAME_SIZE 0x5

#define DEFAULT_WINDOW 65535U
#define DEFAULT_MAX_FRAME 16384U
#define MAX_WINDOW 0x7fffffffU

static uint32_t read_u16(const uint8_t *data)
{
    return (uint32_t)data[0] << 8 | data[1];
}

static uint32_t read_u24(const uint8_t *data)
{
    return (uint32_t)data[0] << 16 | (uint32_t)data[1] << 8 | data[2];
}

static uint32_t read_u32(const uint8_t *data)
{
    return (uint32_t)data[0] << 24 | (uint32_t)data[1] << 16 |
           (uint32_t)data[2] << 8 | data[3];
}

static void write_u16(uint8_t *data, uint32_t value)
{
    data[0] = (uint8_t)(value >> 8);
    data[1] = (uint8_t)value;
}

static void write_u24(uint8_t *data, uint32_t value)
{
    data[0] = (uint8_t)(value >> 16);
    data[1] = (uint8_t)(value >> 8);
    data[2] = (uint8_t)value;
}

static void write_u32(uint8_t *data, uint32_t value)
{
    data[0] = (uint8_t)(value >> 24);
    data[1] = (uint8_t)(value >> 16);
    data[2] = (uint8_t)(value >> 8);
    data[3] = (uint8_t)value;
}

static int write_all(h2_conn *connection, const void *data, size_t length)
{
    if (!connection->config.write) return -1;
    const uint8_t *bytes = data;
    size_t offset = 0;
    while (offset < length) {
        const int written = connection->config.write(connection->config.user,
                                                     bytes + offset, length - offset);
        if (written <= 0) {
            if (connection->config.log) connection->config.log(connection->config.user,
                                                               "http2 write callback failed");
            return -1;
        }
        offset += (size_t)written;
    }
    return 0;
}

static int send_frame(h2_conn *connection, uint8_t type, uint8_t flags,
                      int32_t stream_id, const uint8_t *payload, size_t length)
{
    if (length > 0xffffffU) return -1;
    uint8_t header[9];
    write_u24(header, (uint32_t)length);
    header[3] = type;
    header[4] = flags;
    write_u32(header + 5, (uint32_t)stream_id & 0x7fffffffU);
    if (write_all(connection, header, sizeof(header)) != 0) {
        if (connection->config.log) connection->config.log(connection->config.user,
                                                           "http2 frame header write failed");
        return -1;
    }
    if (length > 0U && write_all(connection, payload, length) != 0) {
        if (connection->config.log) connection->config.log(connection->config.user,
                                                           "http2 frame payload write failed");
        return -1;
    }
    return 0;
}

static int send_settings(h2_conn *connection)
{
    uint8_t payload[24];
    write_u16(payload, SETTINGS_HEADER_TABLE_SIZE);
    write_u32(payload + 2, 0);
    write_u16(payload + 6, SETTINGS_MAX_CONCURRENT_STREAMS);
    write_u32(payload + 8, 32);
    write_u16(payload + 12, SETTINGS_INITIAL_WINDOW_SIZE);
    write_u32(payload + 14, 1024U * 1024U);
    write_u16(payload + 18, SETTINGS_MAX_FRAME_SIZE);
    write_u32(payload + 20, H2_MAX_FRAME);
    connection->settings_sent = true;
    return send_frame(connection, FRAME_SETTINGS, 0, 0, payload, sizeof(payload));
}

static int send_window_update(h2_conn *connection, int32_t stream_id, uint32_t increment)
{
    if (increment == 0U || increment > MAX_WINDOW) return 0;
    uint8_t payload[4];
    write_u32(payload, increment & 0x7fffffffU);
    return send_frame(connection, FRAME_WINDOW_UPDATE, 0, stream_id, payload, sizeof(payload));
}

static h2_stream *find_stream(h2_conn *connection, int32_t stream_id)
{
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        if (connection->streams[i].used && connection->streams[i].id == stream_id) {
            return &connection->streams[i];
        }
    }
    return NULL;
}

static h2_stream *create_stream(h2_conn *connection, int32_t stream_id)
{
    h2_stream *existing = find_stream(connection, stream_id);
    if (existing) return existing;
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        if (!connection->streams[i].used) {
            h2_stream *stream = &connection->streams[i];
            memset(stream, 0, sizeof(*stream));
            stream->id = stream_id;
            stream->used = true;
            stream->send_window = connection->peer_initial_window;
            return stream;
        }
    }
    return NULL;
}

static void close_stream(h2_conn *connection, h2_stream *stream)
{
    if (!stream || !stream->used) return;
    const int32_t id = stream->id;
    memset(stream, 0, sizeof(*stream));
    if (connection->config.on_closed) {
        connection->config.on_closed(connection->config.user, id);
    }
}

static int encode_block(h2_conn *connection, int status,
                        const h2_header *headers, size_t header_count,
                        size_t *block_length)
{
    size_t length = 0;
    char status_text[8];
    snprintf(status_text, sizeof(status_text), "%d", status);
    size_t amount = 0;
    if (hpack_encode_field(connection->out_header, sizeof(connection->out_header),
                           &amount, ":status", status_text) != 0) return -1;
    length = amount;
    for (size_t i = 0; i < header_count; i++) {
        if (!headers[i].name || !headers[i].value) continue;
        if (hpack_encode_field(connection->out_header + length,
                               sizeof(connection->out_header) - length,
                               &amount, headers[i].name, headers[i].value) != 0) {
            return -1;
        }
        length += amount;
    }
    *block_length = length;
    return 0;
}

static int send_header_block(h2_conn *connection, int32_t stream_id, uint8_t flags,
                             const uint8_t *block, size_t length)
{
    if (length <= connection->peer_max_frame) {
        return send_frame(connection, FRAME_HEADERS, flags | FLAG_END_HEADERS,
                          stream_id, block, length);
    }
    size_t offset = 0;
    size_t amount = connection->peer_max_frame;
    if (send_frame(connection, FRAME_HEADERS, flags, stream_id, block, amount) != 0) return -1;
    offset += amount;
    while (offset < length) {
        amount = length - offset;
        if (amount > connection->peer_max_frame) amount = connection->peer_max_frame;
        const uint8_t continuation_flags =
            offset + amount == length ? FLAG_END_HEADERS : 0U;
        if (send_frame(connection, FRAME_CONTINUATION, continuation_flags,
                       stream_id, block + offset, amount) != 0) return -1;
        offset += amount;
    }
    return 0;
}

int h2_flush(h2_conn *connection)
{
    if (!connection) return -1;
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        h2_stream *stream = &connection->streams[i];
        if (!stream->used || stream->control || stream->response_end_sent) continue;
        if (!stream->response_headers_sent) continue;
        if (stream->response_streaming) {
            uint32_t amount = sizeof(connection->response_chunk);
            if (amount > connection->send_window) amount = connection->send_window;
            if (amount > stream->send_window) amount = stream->send_window;
            if (amount > connection->peer_max_frame) amount = connection->peer_max_frame;
            if (amount == 0U) break;
            uint8_t *buffer = connection->response_chunk;
            size_t length = 0;
            bool done = false;
            if (stream->response_source(stream->response_source_user,
                                        buffer, amount, &length, &done) != 0) {
                close_stream(connection, stream);
                break;
            }
            if (length > amount) return -1;
            if (length > 0U) {
                const uint8_t flags = done ? FLAG_END_STREAM : 0U;
                if (send_frame(connection, FRAME_DATA, flags, stream->id,
                               buffer, length) != 0) {
                    return -1;
                }
                connection->send_window -= (uint32_t)length;
                stream->send_window -= (uint32_t)length;
                if (done) {
                    stream->response_end_sent = true;
                    close_stream(connection, stream);
                    break;
                }
                continue;
            }
            if (done) {
                if (send_frame(connection, FRAME_DATA, FLAG_END_STREAM,
                               stream->id, NULL, 0) != 0) {
                    return -1;
                }
                stream->response_end_sent = true;
                close_stream(connection, stream);
                break;
            }
            break;
        }
        while (stream->response_offset < stream->response_length) {
            uint32_t amount = (uint32_t)(stream->response_length - stream->response_offset);
            if (amount > connection->send_window) amount = connection->send_window;
            if (amount > stream->send_window) amount = stream->send_window;
            if (amount > connection->peer_max_frame) amount = connection->peer_max_frame;
            if (amount == 0U) break;
            const bool last = stream->response_offset + amount == stream->response_length;
            const uint8_t flags = last ? FLAG_END_STREAM : 0U;
            if (send_frame(connection, FRAME_DATA, flags, stream->id,
                           stream->response + stream->response_offset, amount) != 0) {
                return -1;
            }
            stream->response_offset += amount;
            connection->send_window -= amount;
            stream->send_window -= amount;
            if (last) {
                stream->response_end_sent = true;
                close_stream(connection, stream);
                break;
            }
        }
    }

    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        h2_stream *stream = &connection->streams[i];
        if (!stream->used || !stream->websocket || !stream->response_headers_sent ||
            stream->websocket_close_sent) {
            continue;
        }
        while (stream->ws_out_offset < stream->ws_out_length) {
            uint32_t amount = (uint32_t)(stream->ws_out_length - stream->ws_out_offset);
            if (amount > connection->send_window) amount = connection->send_window;
            if (amount > stream->send_window) amount = stream->send_window;
            if (amount > connection->peer_max_frame) amount = connection->peer_max_frame;
            if (amount == 0U) break;
            if (send_frame(connection, FRAME_DATA, 0, stream->id,
                           stream->ws_out + stream->ws_out_offset, amount) != 0) {
                return -1;
            }
            stream->ws_out_offset += amount;
            connection->send_window -= amount;
            stream->send_window -= amount;
        }
        if (stream->ws_out_offset == stream->ws_out_length) {
            stream->ws_out_offset = 0;
            stream->ws_out_length = 0;
        }
        if (stream->websocket_close_requested &&
            stream->ws_out_offset == stream->ws_out_length) {
            if (send_frame(connection, FRAME_DATA, FLAG_END_STREAM, stream->id,
                           NULL, 0) != 0) {
                return -1;
            }
            stream->websocket_close_sent = true;
            close_stream(connection, stream);
            break;
        }
    }

    if (connection->control_stream > 0 && connection->control_offset < connection->control_length) {
        h2_stream *control = find_stream(connection, connection->control_stream);
        if (control) {
            while (connection->control_offset < connection->control_length) {
                uint32_t amount = (uint32_t)(connection->control_length - connection->control_offset);
                if (amount > connection->send_window) amount = connection->send_window;
                if (amount > control->send_window) amount = control->send_window;
                if (amount > connection->peer_max_frame) amount = connection->peer_max_frame;
                if (amount == 0U) break;
                if (send_frame(connection, FRAME_DATA, 0, control->id,
                               connection->control_out + connection->control_offset,
                               amount) != 0) {
                    return -1;
                }
                connection->control_offset += amount;
                connection->send_window -= amount;
                control->send_window -= amount;
            }
            if (connection->control_offset == connection->control_length) {
                connection->control_offset = 0;
                connection->control_length = 0;
            } else if (connection->control_offset > 0U) {
                memmove(connection->control_out,
                        connection->control_out + connection->control_offset,
                        connection->control_length - connection->control_offset);
                connection->control_length -= connection->control_offset;
                connection->control_offset = 0;
            }
        }
    }
    return 0;
}

static int append_body(h2_stream *stream, const uint8_t *data, size_t length)
{
    if (length == 0U) return 0;
    if (stream->body_length + length > H2_MAX_BODY) {
        stream->body_overflow = true;
        return 0;
    }
    memcpy(stream->body + stream->body_length, data, length);
    stream->body_length += length;
    return 0;
}

static void build_request(h2_conn *connection, h2_stream *stream, h2_request *request)
{
    memset(request, 0, sizeof(*request));
    request->method = "GET";
    request->path = "/";
    request->authority = "";
    request->headers = &connection->current_headers;
    request->body_overflow = stream->body_overflow;
    for (size_t i = 0; i < connection->current_headers.count; i++) {
        const hpack_field *field = &connection->current_headers.fields[i];
        if (strcmp(field->name, ":method") == 0) request->method = field->value;
        else if (strcmp(field->name, ":path") == 0) request->path = field->value;
        else if (strcmp(field->name, ":authority") == 0) request->authority = field->value;
    }
}

static void deliver_request(h2_conn *connection, h2_stream *stream)
{
    if (!stream || stream->request_complete || stream->control) return;
    stream->request_complete = true;
    h2_request request;
    build_request(connection, stream, &request);
    if (connection->config.on_request) {
        connection->config.on_request(connection->config.user, stream->id, &request,
                                      stream->body, stream->body_length);
    }
}

static bool is_websocket_request(const hpack_list *headers)
{
    for (size_t i = 0; i < headers->count; i++) {
        if (strcmp(headers->fields[i].name,
                   "cf-cloudflared-proxy-connection-upgrade") == 0 &&
            strcmp(headers->fields[i].value, "websocket") == 0) {
            return true;
        }
    }
    return false;
}

static bool is_configuration_request(const hpack_list *headers)
{
    for (size_t i = 0; i < headers->count; i++) {
        if (strcmp(headers->fields[i].name,
                   "cf-cloudflared-proxy-connection-upgrade") == 0 &&
            strcmp(headers->fields[i].value, "update-configuration") == 0) {
            return true;
        }
    }
    return false;
}

static bool is_control_request(const hpack_list *headers)
{
    for (size_t i = 0; i < headers->count; i++) {
        if (strcmp(headers->fields[i].name,
                   "cf-cloudflared-proxy-connection-upgrade") == 0 &&
            strcmp(headers->fields[i].value, "control-stream") == 0) {
            return true;
        }
    }
    return false;
}

static int process_headers(h2_conn *connection, int32_t stream_id, bool end_stream)
{
    if ((stream_id & 1) == 0) return -1;
    h2_stream *stream = find_stream(connection, stream_id);
    if (!stream) stream = create_stream(connection, stream_id);
    if (!stream) return -1;
    if (stream->request_complete) return 0;
    if (hpack_decode(&connection->hpack, connection->header_block,
                     connection->header_length, &connection->current_headers,
                     NULL, 0) != 0) {
        return -1;
    }
    if (is_configuration_request(&connection->current_headers)) {
        stream->configuration = true;
        if (end_stream && connection->config.on_configuration) {
            connection->config.on_configuration(connection->config.user, stream_id,
                                                stream->body, 0);
        }
        return 0;
    }
    if (is_websocket_request(&connection->current_headers)) {
        stream->websocket = true;
        if (connection->config.on_websocket_start) {
            h2_request request;
            build_request(connection, stream, &request);
            connection->config.on_websocket_start(connection->config.user, stream_id,
                                                  &request);
        }
        if (end_stream && connection->config.on_websocket_close) {
            connection->config.on_websocket_close(connection->config.user, stream_id);
        }
        return 0;
    }
    if (is_control_request(&connection->current_headers)) {
        stream->control = true;
        connection->control_stream = stream_id;
        if (h2_submit_control(connection, stream_id) != 0) return -1;
        if (connection->config.on_control_start) {
            connection->config.on_control_start(connection->config.user, stream_id);
        }
        return 0;
    }
    if (end_stream) {
        deliver_request(connection, stream);
    } else if (connection->config.on_request_start) {
        stream->request_streaming = true;
        h2_request request;
        build_request(connection, stream, &request);
        connection->config.on_request_start(connection->config.user, stream_id, &request);
    }
    return 0;
}

static int process_data(h2_conn *connection, int32_t stream_id, uint8_t flags,
                        const uint8_t *payload, size_t length)
{
    h2_stream *stream = find_stream(connection, stream_id);
    if (!stream) return 0;
    const size_t flow_length = length;
    size_t offset = 0;
    if (flags & FLAG_PADDED) {
        if (length < 1U) return -1;
        const size_t padding = payload[0];
        offset = 1U;
        if (padding + offset > length) return -1;
        length -= padding;
    }
    const uint8_t *data = payload + offset;
    const size_t data_length = length - offset;
    (void)send_window_update(connection, 0, (uint32_t)flow_length);
    (void)send_window_update(connection, stream_id, (uint32_t)flow_length);
    if (stream->configuration) {
        if (data_length > 0U) {
            if (stream->body_length + data_length > sizeof(stream->body)) {
                stream->body_overflow = true;
            } else {
                memcpy(stream->body + stream->body_length, data, data_length);
                stream->body_length += data_length;
            }
        }
        if (flags & FLAG_END_STREAM) {
            stream->request_complete = true;
            if (connection->config.on_configuration) {
                connection->config.on_configuration(connection->config.user, stream_id,
                                                    stream->body, stream->body_length);
            }
        }
        return 0;
    }
    if (stream->control) {
        if (data_length > 0U && connection->config.on_control_data) {
            connection->config.on_control_data(connection->config.user, data, data_length);
        }
        return 0;
    }
    if (stream->websocket) {
        if (data_length > 0U && connection->config.on_websocket_data) {
            connection->config.on_websocket_data(connection->config.user, stream_id,
                                                 data, data_length);
        }
        if (flags & FLAG_END_STREAM) {
            if (connection->config.on_websocket_close) {
                connection->config.on_websocket_close(connection->config.user, stream_id);
            }
            if (!stream->websocket_close_requested) {
                stream->websocket_close_requested = true;
                (void)h2_flush(connection);
            }
        }
        return 0;
    }
    if (stream->request_streaming) {
        if (data_length > 0U && connection->config.on_request_data) {
            connection->config.on_request_data(connection->config.user, stream_id,
                                               data, data_length);
        }
        if (flags & FLAG_END_STREAM) {
            stream->request_complete = true;
            if (connection->config.on_request_end) {
                connection->config.on_request_end(connection->config.user, stream_id);
            }
        }
        return 0;
    }
    if (append_body(stream, data, data_length) != 0) return -1;
    if (flags & FLAG_END_STREAM) deliver_request(connection, stream);
    return 0;
}

static int process_frame(h2_conn *connection, uint8_t type, uint8_t flags,
                         int32_t stream_id, const uint8_t *payload, size_t length)
{
    switch (type) {
    case FRAME_SETTINGS:
        if (flags & FLAG_ACK) return 0;
        if (length % 6U != 0U) return -1;
        for (size_t offset = 0; offset < length; offset += 6U) {
            const uint16_t identifier = (uint16_t)read_u16(payload + offset);
            const uint32_t value = read_u32(payload + offset + 2);
            if (identifier == SETTINGS_INITIAL_WINDOW_SIZE) {
                if (value > MAX_WINDOW) return -1;
                const uint32_t previous = connection->peer_initial_window;
                connection->peer_initial_window = value;
                for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
                    if (!connection->streams[i].used) continue;
                    const int64_t adjusted = (int64_t)connection->streams[i].send_window +
                                             (int64_t)value - (int64_t)previous;
                    connection->streams[i].send_window =
                        adjusted < 0 ? 0U : (uint32_t)adjusted;
                }
            } else if (identifier == SETTINGS_MAX_FRAME_SIZE) {
                if (value < 16384U || value > 16777215U) return -1;
                connection->peer_max_frame = value;
            }
        }
        return send_frame(connection, FRAME_SETTINGS, FLAG_ACK, 0, NULL, 0);
    case FRAME_WINDOW_UPDATE: {
        if (length != 4U) return -1;
        const uint32_t increment = read_u32(payload) & 0x7fffffffU;
        if (increment == 0U) return -1;
        if (stream_id == 0) {
            const uint64_t updated = (uint64_t)connection->send_window + increment;
            connection->send_window = updated > MAX_WINDOW ? MAX_WINDOW : (uint32_t)updated;
        } else {
            h2_stream *stream = find_stream(connection, stream_id);
            if (stream) {
                const uint64_t updated = (uint64_t)stream->send_window + increment;
                stream->send_window = updated > MAX_WINDOW ? MAX_WINDOW : (uint32_t)updated;
            }
        }
        return h2_flush(connection);
    }
    case FRAME_PING:
        if (length != 8U) return -1;
        if (flags & FLAG_ACK) return 0;
        return send_frame(connection, FRAME_PING, FLAG_ACK, 0, payload, length);
    case FRAME_GOAWAY:
        connection->stopping = true;
        return 0;
    case FRAME_RST_STREAM: {
        h2_stream *stream = find_stream(connection, stream_id);
        if (stream) close_stream(connection, stream);
        return 0;
    }
    case FRAME_HEADERS:
        if (connection->header_stream != 0) return -1;
        {
            size_t offset = 0;
            if (flags & FLAG_PADDED) {
                if (length < 1U) return -1;
                const size_t padding = payload[0];
                offset = 1U;
                if (padding + offset > length) return -1;
                length -= padding;
            }
            if (flags & FLAG_PRIORITY) {
                if (offset + 5U > length) return -1;
                offset += 5U;
            }
            const size_t fragment = length - offset;
            if (fragment > sizeof(connection->header_block)) return -1;
            memcpy(connection->header_block, payload + offset, fragment);
            connection->header_length = fragment;
            connection->header_stream = stream_id;
            connection->header_end_stream = (flags & FLAG_END_STREAM) != 0;
            if (flags & FLAG_END_HEADERS) {
                const int result = process_headers(connection, stream_id,
                                                   connection->header_end_stream);
                connection->header_stream = 0;
                connection->header_length = 0;
                if (result != 0) return result;
            }
            return 0;
        }
    case FRAME_CONTINUATION: {
        if (connection->header_stream != (int32_t)(stream_id & 0x7fffffffU)) return -1;
        if (connection->header_length + length > sizeof(connection->header_block)) return -1;
        memcpy(connection->header_block + connection->header_length, payload, length);
        connection->header_length += length;
        if (flags & FLAG_END_HEADERS) {
            const int result = process_headers(connection, stream_id,
                                               connection->header_end_stream);
            connection->header_stream = 0;
            connection->header_length = 0;
            if (result != 0) return result;
        }
        return 0;
    }
    case FRAME_DATA:
        return process_data(connection, stream_id, flags, payload, length);
    case FRAME_PRIORITY:
    case FRAME_PUSH_PROMISE:
        return 0;
    default:
        return 0;
    }
}

int h2_feed(h2_conn *connection, const uint8_t *data, size_t length)
{
    if (!connection || (!data && length)) return -1;
    if (connection->input_length + length > sizeof(connection->input)) return -1;
    if (length > 0U) memcpy(connection->input + connection->input_length, data, length);
    connection->input_length += length;
    size_t offset = 0;
    while (offset < connection->input_length && !connection->stopping) {
        if (!connection->preface_seen) {
            static const uint8_t preface[24] = {
                'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2',
                '.', '0', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n',
            };
            if (connection->input_length - offset < sizeof(preface)) break;
            if (memcmp(connection->input + offset, preface, sizeof(preface)) != 0) {
                return -1;
            }
            offset += sizeof(preface);
            connection->preface_seen = true;
            continue;
        }
        if (connection->input_length - offset < 9U) break;
        const uint8_t *header = connection->input + offset;
        const uint32_t frame_length = read_u24(header);
        if (frame_length > H2_MAX_FRAME) return -1;
        if (connection->input_length - offset < 9U + frame_length) break;
        const uint8_t type = header[3];
        const uint8_t flags = header[4];
        const int32_t stream_id = (int32_t)(read_u32(header + 5) & 0x7fffffffU);
        connection->last_frame_type = type;
        connection->last_frame_length = frame_length;
        connection->last_frame_stream = stream_id;
        if (process_frame(connection, type, flags, stream_id,
                          header + 9, frame_length) != 0) {
            return -1;
        }
        offset += 9U + frame_length;
    }
    if (offset > 0U) {
        memmove(connection->input, connection->input + offset,
                connection->input_length - offset);
        connection->input_length -= offset;
    }
    return 0;
}

int h2_submit_control(h2_conn *connection, int32_t stream_id)
{
    h2_stream *stream = find_stream(connection, stream_id);
    if (!stream) return -1;
    size_t block_length = 0;
    if (encode_block(connection, 200, NULL, 0, &block_length) != 0) return -1;
    if (send_header_block(connection, stream_id, 0,
                          connection->out_header, block_length) != 0) {
        return -1;
    }
    stream->response_headers_sent = true;
    return 0;
}

int h2_send_control(h2_conn *connection, const uint8_t *data, size_t length)
{
    if (!connection || (!data && length) || connection->control_stream <= 0) return -1;
    if (connection->control_length + length > sizeof(connection->control_out)) {
        if (connection->control_offset > 0U) {
            memmove(connection->control_out,
                    connection->control_out + connection->control_offset,
                    connection->control_length - connection->control_offset);
            connection->control_length -= connection->control_offset;
            connection->control_offset = 0;
        }
        if (connection->control_length + length > sizeof(connection->control_out)) return -1;
    }
    memcpy(connection->control_out + connection->control_length, data, length);
    connection->control_length += length;
    return h2_flush(connection);
}

int h2_submit_response(h2_conn *connection, int32_t stream_id, int status,
                       const h2_header *headers, size_t header_count,
                       const uint8_t *body, size_t body_length)
{
    h2_stream *stream = find_stream(connection, stream_id);
    if (!stream || stream->control || stream->response_headers_sent) return -1;
    size_t block_length = 0;
    if (encode_block(connection, status, headers, header_count, &block_length) != 0) return -1;
    const uint8_t flags = body_length == 0U ? FLAG_END_STREAM : 0U;
    if (send_header_block(connection, stream_id, flags,
                          connection->out_header, block_length) != 0) {
        return -1;
    }
    stream->response_headers_sent = true;
    if (body_length == 0U) {
        stream->response_end_sent = true;
        close_stream(connection, stream);
        return 0;
    }
    stream->response = body;
    stream->response_length = body_length;
    stream->response_offset = 0;
    return h2_flush(connection);
}

void h2_init(h2_conn *connection, const h2_config *config)
{
    if (!connection) return;
    memset(connection, 0, sizeof(*connection));
    if (config) connection->config = *config;
    connection->send_window = DEFAULT_WINDOW;
    connection->peer_initial_window = DEFAULT_WINDOW;
    connection->peer_max_frame = DEFAULT_MAX_FRAME;
    connection->control_stream = -1;
    hpack_context_init(&connection->hpack);
}

int h2_submit_response_stream(h2_conn *connection, int32_t stream_id, int status,
                              const h2_header *headers, size_t header_count,
                              h2_response_source source, void *user)
{
    h2_stream *stream = find_stream(connection, stream_id);
    if (!stream || stream->control || stream->response_headers_sent || !source) return -1;
    size_t block_length = 0;
    if (encode_block(connection, status, headers, header_count, &block_length) != 0) return -1;
    if (send_header_block(connection, stream_id, 0,
                          connection->out_header, block_length) != 0) {
        return -1;
    }
    stream->response_headers_sent = true;
    stream->response_streaming = true;
    stream->response_source = source;
    stream->response_source_user = user;
    return 0;
}

int h2_submit_websocket_response(h2_conn *connection, int32_t stream_id,
                                 int status, const h2_header *headers,
                                 size_t header_count)
{
    h2_stream *stream = find_stream(connection, stream_id);
    if (!stream || !stream->websocket || stream->response_headers_sent) return -1;
    size_t block_length = 0;
    if (encode_block(connection, status, headers, header_count, &block_length) != 0) {
        return -1;
    }
    if (send_header_block(connection, stream_id, 0,
                          connection->out_header, block_length) != 0) {
        return -1;
    }
    stream->response_headers_sent = true;
    return 0;
}

int h2_send_websocket(h2_conn *connection, int32_t stream_id,
                      const uint8_t *data, size_t length)
{
    h2_stream *stream = find_stream(connection, stream_id);
    if (!stream || !stream->websocket || !stream->response_headers_sent ||
        stream->websocket_close_requested || stream->websocket_close_sent) {
        return -1;
    }
    if (stream->ws_out_offset > 0U) {
        memmove(stream->ws_out, stream->ws_out + stream->ws_out_offset,
                stream->ws_out_length - stream->ws_out_offset);
        stream->ws_out_length -= stream->ws_out_offset;
        stream->ws_out_offset = 0;
    }
    if (stream->ws_out_length + length > sizeof(stream->ws_out)) return -1;
    if (length > 0U) {
        memcpy(stream->ws_out + stream->ws_out_length, data, length);
        stream->ws_out_length += length;
    }
    return h2_flush(connection);
}

int h2_close_websocket(h2_conn *connection, int32_t stream_id)
{
    h2_stream *stream = find_stream(connection, stream_id);
    if (!stream || !stream->websocket) return -1;
    if (!stream->response_headers_sent) return -1;
    stream->websocket_close_requested = true;
    return h2_flush(connection);
}

int h2_start(h2_conn *connection)
{
    if (!connection) return -1;
    if (!connection->settings_sent) return send_settings(connection);
    return 0;
}

int h2_poll(h2_conn *connection)
{
    if (!connection) return -1;
    if (h2_start(connection) != 0) return -1;
    uint8_t buffer[4096];
    const int received = connection->config.read
        ? connection->config.read(connection->config.user, buffer, sizeof(buffer))
        : -1;
    if (received < 0) return -1;
    if (received > 0 && h2_feed(connection, buffer, (size_t)received) != 0) return -1;
    return h2_flush(connection);
}

int h2_run(h2_conn *connection)
{
    if (!connection) return -1;
    if (h2_start(connection) != 0) {
        if (connection->config.log) connection->config.log(connection->config.user,
                                                           "http2 start failed");
        return -1;
    }
    uint8_t buffer[4096];
    while (!connection->stopping) {
        const int received = connection->config.read
                                 ? connection->config.read(connection->config.user,
                                                           buffer, sizeof(buffer))
                                 : -1;
        if (received < 0) {
            if (connection->config.log) connection->config.log(connection->config.user,
                                                               "http2 read failed");
            break;
        }
        if (received == 0) {
            if (h2_flush(connection) != 0) {
                if (connection->config.log) connection->config.log(connection->config.user,
                                                                   "http2 flush failed");
                return -1;
            }
            continue;
        }
        if (h2_feed(connection, buffer, (size_t)received) != 0) {
            if (connection->config.log) connection->config.log(connection->config.user,
                                                               "http2 frame error");
            return -1;
        }
        if (h2_flush(connection) != 0) return -1;
    }
    return 0;
}

void h2_stop(h2_conn *connection)
{
    if (connection) connection->stopping = true;
}
