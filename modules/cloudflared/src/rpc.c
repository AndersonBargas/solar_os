#include "rpc.h"

#include <stdio.h>
#include <string.h>

#include "capnp.h"

#define REGISTRATION_SERVER_INTERFACE 0xf71695ec7fe85497ULL

static const char *const k_features[] = {
    "allow_remote_config",
    "serialized_headers",
    "support_datagram_v2",
    "support_quic_eof",
    "management_logs",
};

static int finish_message(const cp_builder *builder, const uint8_t *body,
                          uint8_t *out, size_t capacity, size_t *out_length)
{
    if (!builder || builder->failed || !out || !out_length) return -1;
    const size_t body_bytes = builder->words * 8U;
    if (capacity < body_bytes + 8U) return -1;
    const uint32_t segment_count_minus_one = 0;
    const uint32_t words = (uint32_t)builder->words;
    memcpy(out, &segment_count_minus_one, 4);
    memcpy(out + 4, &words, 4);
    memcpy(out + 8, body, body_bytes);
    *out_length = body_bytes + 8U;
    return 0;
}

void rpc_credentials_clear(rpc_credentials *credentials)
{
    if (credentials) memset(credentials, 0, sizeof(*credentials));
}

int rpc_build_bootstrap(uint8_t *out, size_t capacity, size_t *out_length)
{
    uint8_t body[1024] __attribute__((aligned(8)));
    cp_builder builder;
    cpb_init(&builder, body, sizeof(body));
    if (cpb_alloc(&builder, 1) != 0) return -1;
    const uint32_t message = cpb_alloc(&builder, 2);
    cpb_struct(&builder, 0, message, 1, 1);
    cpb_u16(&builder, message, 0, 8); /* Message.bootstrap */
    const uint32_t bootstrap = cpb_alloc(&builder, 2);
    cpb_struct(&builder, message + 1, bootstrap, 1, 1);
    cpb_u32(&builder, bootstrap, 0, 0);
    cpb_null(&builder, bootstrap + 1);
    return finish_message(&builder, body, out, capacity, out_length);
}

int rpc_build_register(uint8_t *out, size_t capacity, size_t *out_length,
                       const rpc_credentials *credentials, uint8_t connection_index,
                       const uint8_t client_id[16], const char *version,
                       const char *architecture)
{
    if (!credentials || credentials->tunnel_secret_len == 0U ||
        credentials->tunnel_secret_len > sizeof(credentials->tunnel_secret) ||
        !out || !out_length) return -1;

    static uint8_t body[4096] __attribute__((aligned(8)));
    cp_builder builder;
    cpb_init(&builder, body, sizeof(body));

    if (cpb_alloc(&builder, 1) != 0) return -1;
    const uint32_t message = cpb_alloc(&builder, 2);
    cpb_struct(&builder, 0, message, 1, 1);
    cpb_u16(&builder, message, 0, 2); /* Message.call */

    const uint32_t call = cpb_alloc(&builder, 6);
    cpb_struct(&builder, message + 1, call, 3, 3);
    cpb_u32(&builder, call, 0, 1); /* questionId */
    cpb_u16(&builder, call, 4, 0); /* methodId */
    cpb_u16(&builder, call, 6, 0); /* sendResultsTo.caller */
    cpb_u64(&builder, call + 1, 0, REGISTRATION_SERVER_INTERFACE);
    /* call + 2 holds the tail-call flags; zero. */

    const uint32_t target = cpb_alloc(&builder, 2);
    cpb_struct(&builder, call + 3, target, 1, 1);
    cpb_u16(&builder, target, 4, 0); /* importedCap */
    cpb_u32(&builder, target, 0, 0);

    const uint32_t payload = cpb_alloc(&builder, 2);
    cpb_struct(&builder, call + 4, payload, 0, 2);

    const uint32_t parameters = cpb_alloc(&builder, 4);
    cpb_struct(&builder, payload, parameters, 1, 3);
    cpb_u8(&builder, parameters, 0, connection_index);

    const uint32_t auth = cpb_alloc(&builder, 2);
    cpb_struct(&builder, parameters + 1, auth, 0, 2);
    cpb_text(&builder, auth, credentials->account_tag);
    cpb_data(&builder, auth + 1, credentials->tunnel_secret,
             credentials->tunnel_secret_len);

    cpb_data(&builder, parameters + 2, credentials->tunnel_id, 16);

    const uint32_t options = cpb_alloc(&builder, 3);
    cpb_struct(&builder, parameters + 3, options, 1, 2);
    /* replaceExisting, compressionQuality and numPreviousAttempts stay zero. */

    const uint32_t client = cpb_alloc(&builder, 4);
    cpb_struct(&builder, options + 1, client, 0, 4);
    cpb_data(&builder, client, client_id, 16);

    const uint32_t feature_count =
        (uint32_t)(sizeof(k_features) / sizeof(k_features[0]));
    const uint32_t features = cpb_alloc(&builder, feature_count);
    cpb_list(&builder, client + 1, features, 6, feature_count);
    for (uint32_t i = 0; i < feature_count; i++) {
        cpb_text(&builder, features + i, k_features[i]);
    }

    cpb_text(&builder, client + 2, version ? version : "solaros-spike");
    cpb_text(&builder, client + 3, architecture ? architecture : "solaros");
    cpb_null(&builder, options + 2); /* originLocalIp */

    return finish_message(&builder, body, out, capacity, out_length);
}

int rpc_build_return_bootstrap(uint8_t *out, size_t capacity, size_t *out_length,
                               uint32_t question_id)
{
    uint8_t body[1024] __attribute__((aligned(8)));
    cp_builder builder;
    cpb_init(&builder, body, sizeof(body));
    if (cpb_alloc(&builder, 1) != 0) return -1;

    const uint32_t message = cpb_alloc(&builder, 2);
    cpb_struct(&builder, 0, message, 1, 1);
    cpb_u16(&builder, message, 0, 3); /* Message.return */

    const uint32_t ret = cpb_alloc(&builder, 3);
    cpb_struct(&builder, message + 1, ret, 2, 1);
    cpb_u32(&builder, ret, 0, question_id);
    cpb_u16(&builder, ret, 6, 0); /* Return.results */

    const uint32_t payload = cpb_alloc(&builder, 2);
    cpb_struct(&builder, ret + 2, payload, 0, 2);
    *cpb_word(&builder, payload) = 3; /* AnyPointer.capability(0) */

    const uint32_t caps = cpb_alloc(&builder, 3); /* tag + one descriptor */
    cpb_list(&builder, payload + 1, caps, 7, 1);
    cpb_struct(&builder, caps, caps + 1, 1, 1);
    cpb_u16(&builder, caps + 1, 0, 1); /* CapDescriptor.senderHosted */
    cpb_u32(&builder, caps + 1, 4, 0); /* export id */
    cpb_null(&builder, caps + 2);

    return finish_message(&builder, body, out, capacity, out_length);
}

int rpc_build_return_exception(uint8_t *out, size_t capacity, size_t *out_length,
                               uint32_t question_id, const char *reason)
{
    uint8_t body[2048] __attribute__((aligned(8)));
    cp_builder builder;
    cpb_init(&builder, body, sizeof(body));
    if (cpb_alloc(&builder, 1) != 0) return -1;

    const uint32_t message = cpb_alloc(&builder, 2);
    cpb_struct(&builder, 0, message, 1, 1);
    cpb_u16(&builder, message, 0, 3); /* Message.return */

    const uint32_t ret = cpb_alloc(&builder, 3);
    cpb_struct(&builder, message + 1, ret, 2, 1);
    cpb_u32(&builder, ret, 0, question_id);
    cpb_u16(&builder, ret, 6, 1); /* Return.exception */

    const uint32_t exception = cpb_alloc(&builder, 4);
    cpb_struct(&builder, ret + 2, exception, 1, 3);
    cpb_u16(&builder, exception, 4, 3); /* Exception.unimplemented */
    cpb_text(&builder, exception + 1, reason ? reason : "unimplemented");
    cpb_null(&builder, exception + 2);
    cpb_null(&builder, exception + 3);

    return finish_message(&builder, body, out, capacity, out_length);
}

int rpc_build_finish(uint8_t *out, size_t capacity, size_t *out_length,
                     uint32_t question_id)
{
    uint8_t body[512] __attribute__((aligned(8)));
    cp_builder builder;
    cpb_init(&builder, body, sizeof(body));
    if (cpb_alloc(&builder, 1) != 0) return -1;
    const uint32_t message = cpb_alloc(&builder, 2);
    cpb_struct(&builder, 0, message, 1, 1);
    cpb_u16(&builder, message, 0, 4); /* Message.finish */
    const uint32_t finish = cpb_alloc(&builder, 1);
    cpb_struct(&builder, message + 1, finish, 1, 0);
    cpb_u32(&builder, finish, 0, question_id);
    cpb_bit(&builder, finish, 32, false); /* keep result caps */
    return finish_message(&builder, body, out, capacity, out_length);
}

static void copy_text(char *destination, size_t capacity, const char *source, size_t length)
{
    if (!destination || capacity == 0U) return;
    if (length >= capacity) length = capacity - 1U;
    if (source && length > 0U) memcpy(destination, source, length);
    destination[length] = 0;
}

static int parse_connection_response(const cp_message *message, cp_object payload,
                                     rpc_registration *registration)
{
    cp_object results;
    if (cpm_pointer(message, payload, 0, &results) != 0 || results.kind != 0) {
        snprintf(registration->error, sizeof(registration->error),
                 "registration results are missing");
        return -1;
    }
    cp_object response;
    if (cpm_pointer(message, results, 0, &response) != 0 ||
        response.kind != 0) {
        snprintf(registration->error, sizeof(registration->error),
                 "registration response has no content");
        return -1;
    }

    const uint16_t which = cpm_u16(message, response, 0);
    cp_object result;
    if (which == 1U) { /* connectionDetails */
        if (cpm_pointer(message, response, 0, &result) != 0 || result.kind != 0) {
            snprintf(registration->error, sizeof(registration->error),
                     "registration details are missing");
            return -1;
        }
        cp_object uuid;
        if (cpm_pointer(message, result, 0, &uuid) == 0) {
            const uint8_t *bytes = NULL;
            size_t size = 0;
            if (cpm_bytes(message, uuid, &bytes, &size) == 0 && size == 16U) {
                memcpy(registration->uuid, bytes, 16);
            }
        }
        cp_object location;
        if (cpm_pointer(message, result, 1, &location) == 0) {
            const char *text = NULL;
            size_t size = 0;
            if (cpm_text(message, location, &text, &size) == 0) {
                copy_text(registration->location, sizeof(registration->location), text, size);
            }
        }
        registration->remotely_managed = cpm_bit(message, result, 0);
        registration->registered = true;
        registration->error[0] = 0;
        return 0;
    }

    /* error */
    if (cpm_pointer(message, response, 0, &result) != 0 || result.kind != 0) {
        snprintf(registration->error, sizeof(registration->error),
                 "registration failed with no details");
        return -1;
    }
    cp_object cause;
    if (cpm_pointer(message, result, 0, &cause) == 0) {
        const char *text = NULL;
        size_t size = 0;
        if (cpm_text(message, cause, &text, &size) == 0) {
            copy_text(registration->error, sizeof(registration->error), text, size);
            return -1;
        }
    }
    snprintf(registration->error, sizeof(registration->error),
             "registration failed without a cause");
    return -1;
}

int rpc_handle_message(const uint8_t *data, size_t length,
                       rpc_registration *registration, rpc_outcome *outcome)
{
    if (!data || !registration || !outcome) return -1;
    memset(outcome, 0, sizeof(*outcome));

    cp_message message;
    if (cpm_parse(&message, data, length) != 0) {
        snprintf(registration->error, sizeof(registration->error),
                 "invalid capnp message frame");
        return -1;
    }
    cp_object root;
    if (cpm_root(&message, &root) != 0 || root.kind != 0) {
        snprintf(registration->error, sizeof(registration->error),
                 "invalid capnp message root");
        return -1;
    }

    const uint16_t which = cpm_u16(&message, root, 0);
    cp_object body;
    switch (which) {
    case 2: { /* call */
        if (cpm_pointer(&message, root, 0, &body) != 0 || body.kind != 0) return -1;
        outcome->question_id = cpm_u32(&message, body, 0);
        outcome->interface_id = (uint32_t)cpm_u64(&message, body, 8);
        outcome->method_id = cpm_u16(&message, body, 4);
        outcome->action = RPC_ACTION_RETURN_UNIMPLEMENTED;
        return 0;
    }
    case 3: { /* return */
        if (cpm_pointer(&message, root, 0, &body) != 0 || body.kind != 0) return -1;
        const uint32_t answer_id = cpm_u32(&message, body, 0);
        const uint16_t result_kind = cpm_u16(&message, body, 6);
        if (result_kind == 1U) {
            cp_object exception;
            if (cpm_pointer(&message, body, 0, &exception) == 0) {
                cp_object reason;
                if (cpm_pointer(&message, exception, 0, &reason) == 0) {
                    const char *text = NULL;
                    size_t size = 0;
                    if (cpm_text(&message, reason, &text, &size) == 0) {
                        copy_text(registration->error, sizeof(registration->error), text, size);
                    }
                }
            }
            if (registration->error[0] == 0) {
                snprintf(registration->error, sizeof(registration->error),
                         "edge returned an RPC exception");
            }
            return 0;
        }
        if (result_kind != 0U) return 0;
        cp_object payload;
        if (cpm_pointer(&message, body, 0, &payload) != 0 || payload.kind != 0) return 0;
        if (answer_id == 0U) {
            outcome->action = RPC_ACTION_REGISTER;
            outcome->question_id = 0;
        } else if (answer_id == 1U) {
            (void)parse_connection_response(&message, payload, registration);
        }
        return 0;
    }
    case 8: { /* bootstrap from the edge */
        if (cpm_pointer(&message, root, 0, &body) != 0 || body.kind != 0) return -1;
        outcome->question_id = cpm_u32(&message, body, 0);
        outcome->action = RPC_ACTION_RETURN_BOOTSTRAP;
        return 0;
    }
    case 4: { /* finish */
        return 0;
    }
    case 1: { /* abort */
        if (cpm_pointer(&message, root, 0, &body) == 0) {
            cp_object reason;
            if (cpm_pointer(&message, body, 0, &reason) == 0) {
                const char *text = NULL;
                size_t size = 0;
                if (cpm_text(&message, reason, &text, &size) == 0) {
                    copy_text(registration->error, sizeof(registration->error), text, size);
                }
            }
        }
        return -1;
    }
    default:
        return 0;
    }
}
