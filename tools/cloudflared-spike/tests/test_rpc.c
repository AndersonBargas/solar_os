#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "capnp.h"
#include "rpc.h"

static const uint8_t k_client_id[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
};

static void test_bootstrap(void)
{
    uint8_t message[1024];
    size_t length = 0;
    assert(rpc_build_bootstrap(message, sizeof(message), &length) == 0);

    cp_message parsed;
    assert(cpm_parse(&parsed, message, length) == 0);
    cp_object root;
    assert(cpm_root(&parsed, &root) == 0);
    assert(cpm_u16(&parsed, root, 0) == 8);
    cp_object bootstrap;
    assert(cpm_pointer(&parsed, root, 0, &bootstrap) == 0);
    assert(cpm_u32(&parsed, bootstrap, 0) == 0);
}

static void test_register(void)
{
    rpc_credentials credentials;
    memset(&credentials, 0, sizeof(credentials));
    snprintf(credentials.account_tag, sizeof(credentials.account_tag), "account-tag");
    for (unsigned i = 0; i < 16; i++) credentials.tunnel_id[i] = (uint8_t)i;
    for (unsigned i = 0; i < 32; i++) credentials.tunnel_secret[i] = (uint8_t)(0x80 + i);
    credentials.tunnel_secret_len = 32;

    uint8_t message[16384];
    size_t length = 0;
    assert(rpc_build_register(message, sizeof(message), &length, &credentials, 0,
                              k_client_id, "2026.12.0", "solaros_esp32s3") == 0);

    cp_message parsed;
    assert(cpm_parse(&parsed, message, length) == 0);
    cp_object root;
    assert(cpm_root(&parsed, &root) == 0);
    assert(cpm_u16(&parsed, root, 0) == 2);
    cp_object call;
    assert(cpm_pointer(&parsed, root, 0, &call) == 0);
    assert(cpm_u32(&parsed, call, 0) == 1);
    assert(cpm_u16(&parsed, call, 4) == 0);
    assert(cpm_u64(&parsed, call, 8) == 0xf71695ec7fe85497ULL);
    cp_object target;
    assert(cpm_pointer(&parsed, call, 0, &target) == 0);
    assert(cpm_u16(&parsed, target, 4) == 0);
    assert(cpm_u32(&parsed, target, 0) == 0);
    cp_object payload;
    assert(cpm_pointer(&parsed, call, 1, &payload) == 0);
    cp_object parameters;
    assert(cpm_pointer(&parsed, payload, 0, &parameters) == 0);
    assert(cpm_u16(&parsed, parameters, 0) == 0);
    cp_object auth;
    assert(cpm_pointer(&parsed, parameters, 0, &auth) == 0);
    cp_object account;
    assert(cpm_pointer(&parsed, auth, 0, &account) == 0);
    const char *text = NULL;
    size_t size = 0;
    assert(cpm_text(&parsed, account, &text, &size) == 0);
    assert(size == strlen("account-tag") && memcmp(text, "account-tag", size) == 0);
    cp_object secret;
    assert(cpm_pointer(&parsed, auth, 1, &secret) == 0);
    const uint8_t *bytes = NULL;
    assert(cpm_bytes(&parsed, secret, &bytes, &size) == 0);
    assert(size == 32 && bytes[0] == 0x80 && bytes[31] == 0x9f);
    cp_object tunnel_id;
    assert(cpm_pointer(&parsed, parameters, 1, &tunnel_id) == 0);
    assert(cpm_bytes(&parsed, tunnel_id, &bytes, &size) == 0);
    assert(size == 16 && bytes[0] == 0 && bytes[15] == 15);
    cp_object options;
    assert(cpm_pointer(&parsed, parameters, 2, &options) == 0);
    cp_object client;
    assert(cpm_pointer(&parsed, options, 0, &client) == 0);
    cp_object client_id;
    assert(cpm_pointer(&parsed, client, 0, &client_id) == 0);
    assert(cpm_bytes(&parsed, client_id, &bytes, &size) == 0);
    assert(size == 16 && memcmp(bytes, k_client_id, 16) == 0);
    cp_object features;
    assert(cpm_pointer(&parsed, client, 1, &features) == 0);
    assert(features.kind == 1 && features.element_size == 6 && features.count == 5);
    cp_object version;
    assert(cpm_pointer(&parsed, client, 2, &version) == 0);
    assert(cpm_text(&parsed, version, &text, &size) == 0);
    assert(size == 9 && memcmp(text, "2026.12.0", 9) == 0);
}

/* Build a Return message carrying ConnectionResponse. */
static size_t build_return(uint8_t *out, size_t capacity, bool success)
{
    uint8_t body[2048] __attribute__((aligned(8)));
    cp_builder builder;
    cpb_init(&builder, body, sizeof(body));
    assert(cpb_alloc(&builder, 1) == 0);
    const uint32_t message = cpb_alloc(&builder, 2);
    cpb_struct(&builder, 0, message, 1, 1);
    cpb_u16(&builder, message, 0, 3);
    const uint32_t ret = cpb_alloc(&builder, 3);
    cpb_struct(&builder, message + 1, ret, 2, 1);
    cpb_u32(&builder, ret, 0, 1);
    cpb_u16(&builder, ret, 6, 0);
    const uint32_t payload = cpb_alloc(&builder, 2);
    cpb_struct(&builder, ret + 2, payload, 0, 2);
    const uint32_t results = cpb_alloc(&builder, 1);
    cpb_struct(&builder, payload, results, 0, 1);
    const uint32_t response = cpb_alloc(&builder, 2);
    cpb_struct(&builder, results, response, 1, 1);
    cpb_u16(&builder, response, 0, success ? 1 : 0);
    if (success) {
        const uint32_t details = cpb_alloc(&builder, 3);
        cpb_struct(&builder, response + 1, details, 1, 2);
        const uint8_t uuid[16] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
                                  0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
        cpb_data(&builder, details + 1, uuid, 16);
        cpb_text(&builder, details + 2, "GRU");
        cpb_bit(&builder, details, 0, true);
    } else {
        const uint32_t error = cpb_alloc(&builder, 3);
        cpb_struct(&builder, response + 1, error, 2, 1);
        cpb_text(&builder, error + 2, "registration rejected");
        cpb_u64(&builder, error, 0, 123);
        cpb_bit(&builder, error, 64, false);
    }
    assert(!builder.failed);
    const uint32_t segments = 0;
    const uint32_t words = (uint32_t)builder.words;
    assert(capacity >= 8U + builder.words * 8U);
    memcpy(out, &segments, 4);
    memcpy(out + 4, &words, 4);
    memcpy(out + 8, body, builder.words * 8U);
    return 8U + builder.words * 8U;
}

static void test_return(void)
{
    uint8_t message[4096];
    size_t length = build_return(message, sizeof(message), true);
    rpc_registration registration;
    memset(&registration, 0, sizeof(registration));
    rpc_outcome outcome;
    assert(rpc_handle_message(message, length, &registration, &outcome) == 0);
    assert(registration.registered);
    assert(registration.remotely_managed);
    assert(memcmp(registration.location, "GRU", 3) == 0);
    assert(registration.uuid[0] == 0xaa && registration.uuid[15] == 9);

    length = build_return(message, sizeof(message), false);
    memset(&registration, 0, sizeof(registration));
    assert(rpc_handle_message(message, length, &registration, &outcome) == 0);
    assert(!registration.registered);
    assert(strstr(registration.error, "registration rejected") != NULL);
}

static void test_edge_messages(void)
{
    uint8_t message[1024];
    size_t length = 0;
    assert(rpc_build_bootstrap(message, sizeof(message), &length) == 0);
    rpc_registration registration;
    memset(&registration, 0, sizeof(registration));
    rpc_outcome outcome;
    assert(rpc_handle_message(message, length, &registration, &outcome) == 0);
    assert(outcome.action == RPC_ACTION_RETURN_BOOTSTRAP);

    /* Rebuild as an edge bootstrap (same layout), then check the id. */
    uint8_t body[1024] __attribute__((aligned(8)));
    cp_builder builder;
    cpb_init(&builder, body, sizeof(body));
    assert(cpb_alloc(&builder, 1) == 0);
    const uint32_t root = cpb_alloc(&builder, 2);
    cpb_struct(&builder, 0, root, 1, 1);
    cpb_u16(&builder, root, 0, 8);
    const uint32_t bootstrap = cpb_alloc(&builder, 2);
    cpb_struct(&builder, root + 1, bootstrap, 1, 1);
    cpb_u32(&builder, bootstrap, 0, 42);
    const uint32_t segments = 0;
    const uint32_t words = (uint32_t)builder.words;
    memcpy(message, &segments, 4);
    memcpy(message + 4, &words, 4);
    memcpy(message + 8, body, builder.words * 8U);
    length = 8U + builder.words * 8U;
    assert(rpc_handle_message(message, length, &registration, &outcome) == 0);
    assert(outcome.action == RPC_ACTION_RETURN_BOOTSTRAP && outcome.question_id == 42);
}

int main(void)
{
    test_bootstrap();
    test_register();
    test_return();
    test_edge_messages();
    printf("rpc tests passed\n");
    return 0;
}
