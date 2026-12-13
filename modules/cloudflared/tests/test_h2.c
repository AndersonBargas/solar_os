#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "h2.h"
#include "hpack.h"

typedef struct {
    uint8_t data[65536];
    size_t length;
    int requests;
    int closed;
    int control_started;
    int control_bytes;
} test_state;

static int test_write(void *user, const void *buffer, size_t length)
{
    test_state *state = user;
    if (state->length + length > sizeof(state->data)) return -1;
    memcpy(state->data + state->length, buffer, length);
    state->length += length;
    return (int)length;
}

static const uint8_t k_hello[] = "hello";

static h2_conn *g_connection;
static test_state *g_state;

static void request_callback(void *user, int32_t stream_id, const h2_request *request,
                             const uint8_t *body, size_t body_length)
{
    test_state *state = user;
    (void)body;
    (void)body_length;
    state->requests++;
    assert(stream_id == 1);
    assert(strcmp(request->method, "GET") == 0);
    assert(strcmp(request->path, "/hello") == 0);
    const h2_header headers[] = {{"content-type", "text/plain"}};
    assert(h2_submit_response(g_connection, stream_id, 200, headers, 1,
                              k_hello, sizeof(k_hello) - 1U) == 0);
}

static void control_callback(void *user, int32_t stream_id)
{
    test_state *state = user;
    (void)stream_id;
    state->control_started++;
    assert(h2_send_control(g_connection, (const uint8_t *)"ping", 4) == 0);
}

static void closed_callback(void *user, int32_t stream_id)
{
    (void)stream_id;
    ((test_state *)user)->closed++;
}

static size_t add_frame(uint8_t *output, uint8_t type, uint8_t flags,
                        int32_t stream_id, const void *payload, size_t length)
{
    output[0] = (uint8_t)(length >> 16);
    output[1] = (uint8_t)(length >> 8);
    output[2] = (uint8_t)length;
    output[3] = type;
    output[4] = flags;
    output[5] = (uint8_t)(stream_id >> 24);
    output[6] = (uint8_t)(stream_id >> 16);
    output[7] = (uint8_t)(stream_id >> 8);
    output[8] = (uint8_t)stream_id;
    if (length > 0U) memcpy(output + 9, payload, length);
    return 9U + length;
}

static size_t build_request_block(uint8_t *output, const char *method,
                                  const char *path, const char *authority)
{
    size_t length = 0;
    size_t amount = 0;
    assert(hpack_encode_field(output + length, 4096 - length, &amount, ":method", method) == 0);
    length += amount;
    assert(hpack_encode_field(output + length, 4096 - length, &amount, ":path", path) == 0);
    length += amount;
    assert(hpack_encode_field(output + length, 4096 - length, &amount, ":authority", authority) == 0);
    length += amount;
    return length;
}

static void test_basic_request(void)
{
    test_state state;
    memset(&state, 0, sizeof(state));
    h2_config config;
    memset(&config, 0, sizeof(config));
    config.user = &state;
    config.write = test_write;
    config.on_request = request_callback;
    config.on_closed = closed_callback;

    h2_conn connection;
    h2_init(&connection, &config);
    g_connection = &connection;
    g_state = &state;

    assert(h2_start(&connection) == 0);
    static const uint8_t preface[24] = {
        'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2',
        '.', '0', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n',
    };
    uint8_t input[4096];
    size_t input_length = 0;
    memcpy(input, preface, sizeof(preface));
    input_length += sizeof(preface);
    input_length += add_frame(input + input_length, 0x4, 0, 0, NULL, 0);

    uint8_t block[4096];
    const size_t block_length = build_request_block(block, "GET", "/hello", "example.test");
    input_length += add_frame(input + input_length, 0x1, 0x5, 1, block, block_length);

    assert(h2_feed(&connection, input, input_length) == 0);
    assert(state.requests == 1);
    assert(state.closed == 1);

    /* Parse the server output, skipping SETTINGS and its ACK. */
    hpack_context context;
    hpack_context_init(&context);
    int saw_headers = 0;
    int saw_body = 0;
    size_t offset = 0;
    while (offset + 9U <= state.length) {
        const size_t length = ((size_t)state.data[offset] << 16) |
                              ((size_t)state.data[offset + 1] << 8) |
                              state.data[offset + 2];
        const uint8_t type = state.data[offset + 3];
        const uint8_t flags = state.data[offset + 4];
        const uint8_t *payload = state.data + offset + 9;
        assert(offset + 9U + length <= state.length);
        if (type == 0x1) {
            hpack_list list;
            assert(hpack_decode(&context, payload, length, &list, NULL, 0) == 0);
            assert(list.count >= 1 && strcmp(list.fields[0].name, ":status") == 0);
            assert(strcmp(list.fields[0].value, "200") == 0);
            saw_headers = 1;
        } else if (type == 0x0) {
            assert(length == sizeof(k_hello) - 1U);
            assert(memcmp(payload, k_hello, length) == 0);
            assert(flags & 0x1);
            saw_body = 1;
        }
        offset += 9U + length;
    }
    assert(saw_headers && saw_body);
}

typedef struct {
    int step;
} stream_source_state;

static stream_source_state g_stream_source;

static int stream_source(void *user, uint8_t *buffer, size_t capacity,
                         size_t *length, bool *done)
{
    stream_source_state *source = user;
    *length = 0;
    *done = false;
    if (source->step == 0) {
        const char part[] = "abc";
        if (capacity < 3U) return -1;
        memcpy(buffer, part, 3);
        *length = 3;
        source->step = 1;
    } else if (source->step == 1) {
        const char part[] = "def";
        if (capacity < 3U) return -1;
        memcpy(buffer, part, 3);
        *length = 3;
        source->step = 2;
    } else {
        *done = true;
    }
    return 0;
}

static void stream_request_callback(void *user, int32_t stream_id,
                                    const h2_request *request,
                                    const uint8_t *body, size_t body_length)
{
    test_state *state = user;
    (void)body;
    (void)body_length;
    assert(strcmp(request->method, "GET") == 0);
    state->requests++;
    const h2_header headers[] = {{"content-type", "text/plain"}};
    assert(h2_submit_response_stream(g_connection, stream_id, 200, headers, 1,
                                     stream_source, &g_stream_source) == 0);
}

typedef struct {
    int started;
    int ended;
    char body[32];
    size_t length;
} request_stream_state;

static request_stream_state g_request_stream;

static void request_start_cb(void *user, int32_t stream_id, const h2_request *request)
{
    (void)user;
    (void)stream_id;
    assert(strcmp(request->method, "POST") == 0);
    g_request_stream.started++;
}

static void request_data_cb(void *user, int32_t stream_id, const uint8_t *data, size_t length)
{
    (void)user;
    (void)stream_id;
    assert(g_request_stream.length + length < sizeof(g_request_stream.body));
    memcpy(g_request_stream.body + g_request_stream.length, data, length);
    g_request_stream.length += length;
}

static void request_end_cb(void *user, int32_t stream_id)
{
    (void)user;
    (void)stream_id;
    g_request_stream.ended++;
}

static void test_stream_request(void)
{
    memset(&g_request_stream, 0, sizeof(g_request_stream));
    test_state state;
    memset(&state, 0, sizeof(state));
    h2_config config;
    memset(&config, 0, sizeof(config));
    config.user = &state;
    config.write = test_write;
    config.on_request_start = request_start_cb;
    config.on_request_data = request_data_cb;
    config.on_request_end = request_end_cb;
    h2_conn connection;
    h2_init(&connection, &config);
    static const uint8_t preface[24] = {
        'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2',
        '.', '0', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n',
    };
    uint8_t input[4096];
    size_t input_length = 0;
    memcpy(input, preface, sizeof(preface));
    input_length += sizeof(preface);
    input_length += add_frame(input + input_length, 0x4, 0, 0, NULL, 0);
    uint8_t block[4096];
    const size_t block_length = build_request_block(block, "POST", "/upload", "example.test");
    input_length += add_frame(input + input_length, 0x1, 0x4, 1, block, block_length);
    input_length += add_frame(input + input_length, 0x0, 0, 1, "hello", 5);
    input_length += add_frame(input + input_length, 0x0, 0x1, 1, NULL, 0);
    assert(h2_feed(&connection, input, input_length) == 0);
    assert(g_request_stream.started == 1);
    assert(g_request_stream.ended == 1);
    assert(g_request_stream.length == 5);
    assert(memcmp(g_request_stream.body, "hello", 5) == 0);
}

static void test_stream_response(void)
{
    test_state state;
    memset(&state, 0, sizeof(state));
    memset(&g_stream_source, 0, sizeof(g_stream_source));
    h2_config config;
    memset(&config, 0, sizeof(config));
    config.user = &state;
    config.write = test_write;
    config.on_request = stream_request_callback;
    config.on_closed = closed_callback;

    h2_conn connection;
    h2_init(&connection, &config);
    g_connection = &connection;
    g_state = &state;
    assert(h2_start(&connection) == 0);

    static const uint8_t preface[24] = {
        'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2',
        '.', '0', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n',
    };
    uint8_t input[4096];
    size_t input_length = 0;
    memcpy(input, preface, sizeof(preface));
    input_length += sizeof(preface);
    input_length += add_frame(input + input_length, 0x4, 0, 0, NULL, 0);
    uint8_t block[4096];
    const size_t block_length = build_request_block(block, "GET", "/stream", "example.test");
    input_length += add_frame(input + input_length, 0x1, 0x5, 1, block, block_length);
    assert(h2_feed(&connection, input, input_length) == 0);
    assert(state.requests == 1);
    for (int i = 0; i < 4; i++) {
        assert(h2_flush(&connection) == 0);
    }
    assert(state.closed == 1);

    char body[16];
    size_t body_length = 0;
    size_t offset = 0;
    while (offset + 9U <= state.length) {
        const size_t length = ((size_t)state.data[offset] << 16) |
                              ((size_t)state.data[offset + 1] << 8) |
                              state.data[offset + 2];
        const uint8_t type = state.data[offset + 3];
        const uint8_t *payload = state.data + offset + 9;
        if (type == 0x0 && length > 0U) {
            assert(body_length + length < sizeof(body));
            memcpy(body + body_length, payload, length);
            body_length += length;
        }
        offset += 9U + length;
    }
    body[body_length] = 0;
    assert(strcmp(body, "abcdef") == 0);
}

static void test_control(void)
{
    test_state state;
    memset(&state, 0, sizeof(state));
    h2_config config;
    memset(&config, 0, sizeof(config));
    config.user = &state;
    config.write = test_write;
    config.on_control_start = control_callback;

    h2_conn connection;
    h2_init(&connection, &config);
    g_connection = &connection;
    g_state = &state;

    assert(h2_start(&connection) == 0);
    static const uint8_t preface[24] = {
        'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2',
        '.', '0', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n',
    };
    uint8_t input[4096];
    size_t input_length = 0;
    memcpy(input, preface, sizeof(preface));
    input_length += sizeof(preface);
    input_length += add_frame(input + input_length, 0x4, 0, 0, NULL, 0);

    uint8_t block[4096];
    size_t block_length = 0;
    size_t amount = 0;
    assert(hpack_encode_field(block + block_length, sizeof(block) - block_length, &amount,
                              ":method", "POST") == 0);
    block_length += amount;
    assert(hpack_encode_field(block + block_length, sizeof(block) - block_length, &amount,
                              ":path", "/") == 0);
    block_length += amount;
    assert(hpack_encode_field(block + block_length, sizeof(block) - block_length, &amount,
                              "cf-cloudflared-proxy-connection-upgrade", "control-stream") == 0);
    block_length += amount;
    input_length += add_frame(input + input_length, 0x1, 0x4, 1, block, block_length);
    assert(h2_feed(&connection, input, input_length) == 0);
    assert(state.control_started == 1);

    /* The control response is a HEADERS frame followed by a DATA frame. */
    int saw_headers = 0;
    int saw_body = 0;
    size_t offset = 0;
    while (offset + 9U <= state.length) {
        const size_t length = ((size_t)state.data[offset] << 16) |
                              ((size_t)state.data[offset + 1] << 8) |
                              state.data[offset + 2];
        const uint8_t type = state.data[offset + 3];
        const uint8_t *payload = state.data + offset + 9;
        if (type == 0x1) saw_headers = 1;
        if (type == 0x0 && length == 4U && memcmp(payload, "ping", 4) == 0) saw_body = 1;
        offset += 9U + length;
    }
    assert(saw_headers && saw_body);
}

int main(void)
{
    test_basic_request();
    test_control();
    test_stream_request();
    test_stream_response();
    printf("h2 tests passed\n");
    return 0;
}
