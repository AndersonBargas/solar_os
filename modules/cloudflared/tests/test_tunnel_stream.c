#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hpack.h"
#include "rpc.h"
#include "tunnel.h"

typedef struct {
    uint8_t out[65536];
    size_t out_length;
    char upload[256];
    size_t upload_length;
    int upload_opened;
    int upload_closed;
    char response[16];
    size_t response_length;
    size_t response_offset;
} fake_platform;

static fake_platform g_fake;

static int fake_read(void *user, void *buffer, size_t capacity)
{
    (void)user; (void)buffer; (void)capacity;
    return 0;
}

static int fake_write(void *user, const void *buffer, size_t length)
{
    fake_platform *fake = user;
    assert(fake->out_length + length <= sizeof(fake->out));
    memcpy(fake->out + fake->out_length, buffer, length);
    fake->out_length += length;
    return (int)length;
}

static void fake_log(void *user, const char *message)
{
    (void)user;
    fprintf(stderr, "%s\n", message);
}

static int fake_open_upload(void *user, const h2_request *request, void **handle)
{
    (void)request;
    fake_platform *fake = user;
    fake->upload_opened++;
    fake->upload_length = 0;
    *handle = fake;
    return 0;
}

static int fake_write_upload(void *user, void *handle, const uint8_t *data, size_t length)
{
    (void)user;
    fake_platform *fake = handle;
    assert(fake->upload_length + length <= sizeof(fake->upload));
    memcpy(fake->upload + fake->upload_length, data, length);
    fake->upload_length += length;
    return 0;
}

static int fake_finish_upload(void *user, void *handle, tunnel_origin_response *response)
{
    (void)user;
    fake_platform *fake = handle;
    memset(response, 0, sizeof(*response));
    response->status = 200;
    snprintf(response->content_length, sizeof(response->content_length), "0");
    fake->response_length = 0;
    return 0;
}

static int fake_open_response(void *user, const h2_request *request,
                              const uint8_t *body, size_t body_length,
                              tunnel_origin_response *response, void **handle)
{
    (void)request; (void)body; (void)body_length;
    fake_platform *fake = user;
    memset(response, 0, sizeof(*response));
    response->status = 200;
    snprintf(response->content_length, sizeof(response->content_length), "%zu",
             strlen("hello\n"));
    fake->response_length = strlen("hello\n");
    fake->response_offset = 0;
    memcpy(fake->response, "hello\n", fake->response_length);
    *handle = fake;
    return 0;
}

static int fake_read_body(void *user, void *handle, uint8_t *data, size_t capacity,
                          size_t *length, bool *done)
{
    (void)user;
    fake_platform *fake = handle;
    *length = 0;
    *done = false;
    if (fake->response_offset >= fake->response_length) {
        *done = true;
        return 0;
    }
    size_t amount = fake->response_length - fake->response_offset;
    if (amount > capacity) amount = capacity;
    memcpy(data, fake->response + fake->response_offset, amount);
    fake->response_offset += amount;
    *length = amount;
    *done = fake->response_offset >= fake->response_length;
    return 0;
}

static void fake_close_stream(void *user, void *handle)
{
    (void)user;
    (void)handle;
    g_fake.upload_closed++;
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

static size_t request_block(uint8_t *out, const char *method, const char *path)
{
    size_t length = 0, amount = 0;
    assert(hpack_encode_field(out, 4096, &amount, ":method", method) == 0);
    length += amount;
    assert(hpack_encode_field(out + length, 4096 - length, &amount, ":path", path) == 0);
    length += amount;
    assert(hpack_encode_field(out + length, 4096 - length, &amount,
                              ":authority", "example.test") == 0);
    length += amount;
    return length;
}

static void feed(tunnel *t, uint8_t *input, size_t length)
{
    assert(h2_feed(&t->h2, input, length) == 0);
    assert(h2_flush(&t->h2) == 0);
}

static void test_request_upload(void)
{
    memset(&g_fake, 0, sizeof(g_fake));
    tunnel_platform platform;
    memset(&platform, 0, sizeof(platform));
    platform.user = &g_fake;
    platform.read = fake_read;
    platform.write = fake_write;
    platform.origin_stream_open_upload = fake_open_upload;
    platform.origin_stream_write = fake_write_upload;
    platform.origin_stream_finish = fake_finish_upload;
    platform.origin_stream_close = fake_close_stream;
    platform.log = fake_log;

    rpc_credentials credentials;
    memset(&credentials, 0, sizeof(credentials));
    tunnel t;
    memset(&t, 0, sizeof(t));
    assert(tunnel_init(&t, &platform, &credentials) == 0);

    uint8_t input[4096];
    size_t length = 0;
    static const uint8_t preface[24] = {
        'P','R','I',' ','*',' ','H','T','T','P','/','2','.','0','\r','\n','\r','\n',
        'S','M','\r','\n','\r','\n'};
    memcpy(input, preface, sizeof(preface));
    length += sizeof(preface);
    length += add_frame(input + length, 0x4, 0, 0, NULL, 0);
    uint8_t block[4096];
    size_t block_length = request_block(block, "POST", "/upload");
    length += add_frame(input + length, 0x1, 0x4, 1, block, block_length);
    length += add_frame(input + length, 0x0, 0, 1, "streamed-body", 13);
    length += add_frame(input + length, 0x0, 0x1, 1, NULL, 0);
    feed(&t, input, length);

    assert(g_fake.upload_opened == 1);
    assert(g_fake.upload_length == 13);
    assert(memcmp(g_fake.upload, "streamed-body", 13) == 0);
    assert(g_fake.upload_closed == 1);
    printf("tunnel upload streaming passed\n");
}

static void test_response_download(void)
{
    memset(&g_fake, 0, sizeof(g_fake));
    tunnel_platform platform;
    memset(&platform, 0, sizeof(platform));
    platform.user = &g_fake;
    platform.read = fake_read;
    platform.write = fake_write;
    platform.origin_stream_open = fake_open_response;
    platform.origin_stream_read = fake_read_body;
    platform.origin_stream_close = fake_close_stream;
    platform.log = fake_log;

    rpc_credentials credentials;
    memset(&credentials, 0, sizeof(credentials));
    tunnel t;
    memset(&t, 0, sizeof(t));
    assert(tunnel_init(&t, &platform, &credentials) == 0);

    uint8_t input[4096];
    size_t length = 0;
    static const uint8_t preface[24] = {
        'P','R','I',' ','*',' ','H','T','T','P','/','2','.','0','\r','\n','\r','\n',
        'S','M','\r','\n','\r','\n'};
    memcpy(input, preface, sizeof(preface));
    length += sizeof(preface);
    length += add_frame(input + length, 0x4, 0, 0, NULL, 0);
    uint8_t block[4096];
    size_t block_length = request_block(block, "GET", "/download");
    length += add_frame(input + length, 0x1, 0x5, 1, block, block_length);
    feed(&t, input, length);

    int saw_body = 0;
    size_t offset = 0;
    while (offset + 9U <= g_fake.out_length) {
        size_t frame_length = ((size_t)g_fake.out[offset] << 16) |
                              ((size_t)g_fake.out[offset + 1] << 8) |
                              g_fake.out[offset + 2];
        uint8_t type = g_fake.out[offset + 3];
        const uint8_t *payload = g_fake.out + offset + 9;
        if (type == 0x0 && frame_length == 6U && memcmp(payload, "hello\n", 6) == 0) {
            saw_body = 1;
        }
        offset += 9U + frame_length;
    }
    assert(saw_body);
    assert(g_fake.upload_closed == 1);
    printf("tunnel response streaming passed\n");
}

int main(void)
{
    test_request_upload();
    test_response_download();
    printf("tunnel streaming tests passed\n");
    return 0;
}
