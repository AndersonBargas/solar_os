#ifndef CLOUDFLARED_H2_H
#define CLOUDFLARED_H2_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hpack.h"

#define H2_MAX_STREAMS 8
#define H2_MAX_BODY 16384
#define H2_MAX_FRAME 16384
#define H2_MAX_HEADER_BLOCK 16384
#define H2_INBUF_SIZE 32768
#define H2_CONTROL_OUT_SIZE 32768

typedef struct {
    const char *name;
    const char *value;
} h2_header;

/* Pulls the next response body bytes. Return 0 on success, -1 on failure.
 * length may be 0 when no bytes are available yet; done ends the stream. */
typedef int (*h2_response_source)(void *user, uint8_t *buffer, size_t capacity,
                                  size_t *length, bool *done);

typedef struct {
    const char *method;
    const char *path;
    const char *authority;
    const hpack_list *headers;
    bool body_overflow;
} h2_request;

typedef struct {
    void *user;
    /* >0 bytes read, 0 timeout/no data, -1 closed or canceled. */
    int (*read)(void *user, void *buffer, size_t capacity);
    int (*write)(void *user, const void *buffer, size_t length);
    void (*log)(void *user, const char *message);
    void (*on_request)(void *user, int32_t stream_id, const h2_request *request,
                       const uint8_t *body, size_t body_length);
    /* Streaming request path. start is called at HEADERS with no body; data
     * follows each DATA frame; end closes the request. When start is absent the
     * legacy buffered on_request path is used. */
    void (*on_request_start)(void *user, int32_t stream_id, const h2_request *request);
    void (*on_request_data)(void *user, int32_t stream_id, const uint8_t *data,
                            size_t length);
    void (*on_request_end)(void *user, int32_t stream_id);
    void (*on_control_start)(void *user, int32_t stream_id);
    void (*on_control_data)(void *user, const uint8_t *data, size_t length);
    void (*on_configuration)(void *user, int32_t stream_id,
                             const uint8_t *data, size_t length);
    void (*on_websocket_start)(void *user, int32_t stream_id, const h2_request *request);
    void (*on_websocket_data)(void *user, int32_t stream_id, const uint8_t *data, size_t length);
    void (*on_websocket_close)(void *user, int32_t stream_id);
    void (*on_closed)(void *user, int32_t stream_id);
} h2_config;

typedef struct {
    int32_t id;
    bool used;
    bool control;
    bool request_complete;
    bool request_streaming;
    bool body_overflow;
    bool response_headers_sent;
    bool response_end_sent;
    bool websocket;
    bool configuration;
    bool websocket_close_requested;
    bool websocket_close_sent;
    uint32_t send_window;
    uint8_t ws_out[32768];
    size_t ws_out_length;
    size_t ws_out_offset;
    uint8_t body[H2_MAX_BODY];
    size_t body_length;
    const uint8_t *response;
    size_t response_length;
    size_t response_offset;
    h2_response_source response_source;
    void *response_source_user;
    bool response_streaming;
} h2_stream;

typedef struct {
    h2_config config;
    h2_stream streams[H2_MAX_STREAMS];
    uint8_t input[H2_INBUF_SIZE];
    uint8_t last_frame_type;
    uint32_t last_frame_length;
    int32_t last_frame_stream;
    size_t input_length;
    uint8_t header_block[H2_MAX_HEADER_BLOCK];
    size_t header_length;
    int32_t header_stream;
    bool header_end_stream;
    bool preface_seen;
    bool settings_sent;
    uint32_t send_window;
    uint32_t peer_initial_window;
    uint32_t peer_max_frame;
    int32_t control_stream;
    uint8_t control_out[H2_CONTROL_OUT_SIZE];
    size_t control_length;
    size_t control_offset;
    hpack_context hpack;
    hpack_list current_headers;
    uint8_t out_header[8192];
    uint8_t response_chunk[H2_MAX_FRAME];
    bool stopping;
} h2_conn;

void h2_init(h2_conn *connection, const h2_config *config);
int h2_start(h2_conn *connection);
int h2_poll(h2_conn *connection);
int h2_run(h2_conn *connection);
void h2_stop(h2_conn *connection);
int h2_feed(h2_conn *connection, const uint8_t *data, size_t length);
int h2_submit_response(h2_conn *connection, int32_t stream_id, int status,
                       const h2_header *headers, size_t header_count,
                       const uint8_t *body, size_t body_length);
int h2_submit_response_stream(h2_conn *connection, int32_t stream_id, int status,
                              const h2_header *headers, size_t header_count,
                              h2_response_source source, void *user);
int h2_submit_control(h2_conn *connection, int32_t stream_id);
int h2_send_control(h2_conn *connection, const uint8_t *data, size_t length);
int h2_submit_websocket_response(h2_conn *connection, int32_t stream_id,
                                 int status, const h2_header *headers,
                                 size_t header_count);
int h2_send_websocket(h2_conn *connection, int32_t stream_id,
                      const uint8_t *data, size_t length);
int h2_close_websocket(h2_conn *connection, int32_t stream_id);
int h2_flush(h2_conn *connection);

#endif
