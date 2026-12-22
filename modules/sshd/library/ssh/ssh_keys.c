#include "ssh_keys.h"

#include "sshc_25519.h"
#include "sshc_p256.h"
#include "sshc_rsa.h"

const char *const ssh_hostkey_names[SSH_HOSTKEY_COUNT] = {"ssh-ed25519", "ecdsa-sha2-nistp256"};

void ssh_hostkey_put_blob(const ssh_host_keys_t *keys, unsigned algorithm, ssh_writer_t *writer)
{
    ssh_put_cstring(writer, ssh_hostkey_names[algorithm]);
    if (algorithm == SSH_HOSTKEY_ED25519) {
        ssh_put_string(writer, keys->ed25519_public, 32);
    } else {
        ssh_put_cstring(writer, "nistp256");
        ssh_put_string(writer, keys->p256_public, sizeof(keys->p256_public));
    }
}

bool ssh_hostkey_put_signature(const ssh_host_keys_t *keys, unsigned algorithm,
                               const uint8_t exchange_hash[32], ssh_writer_t *writer)
{
    ssh_put_cstring(writer, ssh_hostkey_names[algorithm]);
    if (algorithm == SSH_HOSTKEY_ED25519) {
        uint8_t signature[64];
        sshc_ed25519_sign(signature, keys->ed25519_seed, keys->ed25519_public, exchange_hash, 32);
        ssh_put_string(writer, signature, sizeof(signature));
        return true;
    }
    uint8_t digest[32], r[32], s[32];
    sshc_sha256(exchange_hash, 32, digest);
    if (!sshc_p256_sign(r, s, keys->p256_secret, digest, sizeof(digest))) return false;
    uint8_t *mark = ssh_put_string_begin(writer);
    ssh_put_mpint(writer, r, sizeof(r));
    ssh_put_mpint(writer, s, sizeof(s));
    ssh_put_string_end(writer, mark);
    return true;
}

/* Right-align a big-endian magnitude of at most 32 bytes. */
static bool scalar32(ssh_view_t value, uint8_t out[32])
{
    if (value.size > 32) return false;
    memset(out, 0, 32);
    if (value.size) memcpy(out + 32 - value.size, value.data, value.size);
    return true;
}

typedef enum {
    KEY_NONE = 0,
    KEY_ED25519,
    KEY_ECDSA_P256,
    KEY_RSA_SHA256,
    KEY_RSA_SHA512,
} key_algorithm_t;

static key_algorithm_t key_algorithm(ssh_view_t name)
{
    if (ssh_view_is(name, "ssh-ed25519")) return KEY_ED25519;
    if (ssh_view_is(name, "ecdsa-sha2-nistp256")) return KEY_ECDSA_P256;
    if (ssh_view_is(name, "rsa-sha2-256")) return KEY_RSA_SHA256;
    if (ssh_view_is(name, "rsa-sha2-512")) return KEY_RSA_SHA512;
    return KEY_NONE;
}

typedef struct {
    ssh_view_t a, b; /* ed25519: key. ecdsa: point. rsa: exponent, modulus. */
} key_parts_t;

/* Decode a key blob and check that it belongs to the algorithm. */
static bool key_parse(key_algorithm_t algorithm, ssh_view_t blob, key_parts_t *parts)
{
    ssh_reader_t r = ssh_reader(blob.data, blob.size);
    const ssh_view_t type = ssh_get_string(&r);
    switch (algorithm) {
    case KEY_ED25519:
        parts->a = ssh_get_string(&r);
        return !r.bad && !ssh_reader_left(&r) && ssh_view_is(type, "ssh-ed25519") && parts->a.size == 32;
    case KEY_ECDSA_P256: {
        const ssh_view_t curve = ssh_get_string(&r);
        parts->a = ssh_get_string(&r);
        return !r.bad && !ssh_reader_left(&r) && ssh_view_is(type, "ecdsa-sha2-nistp256") &&
               ssh_view_is(curve, "nistp256") && parts->a.size == SSHC_P256_POINT_SIZE;
    }
    case KEY_RSA_SHA256:
    case KEY_RSA_SHA512:
        parts->a = ssh_get_mpint(&r);
        parts->b = ssh_get_mpint(&r);
        return !r.bad && !ssh_reader_left(&r) && ssh_view_is(type, "ssh-rsa") &&
               parts->b.size * 8U >= SSHC_RSA_MIN_BITS - 7U && parts->b.size * 8U <= SSHC_RSA_MAX_BITS;
    default:
        return false;
    }
}

bool ssh_key_usable(ssh_view_t algorithm, ssh_view_t blob)
{
    key_parts_t parts;
    return key_parse(key_algorithm(algorithm), blob, &parts);
}

bool ssh_key_verify(ssh_view_t algorithm, ssh_view_t blob, ssh_view_t signature,
                    const uint8_t *data, size_t size)
{
    const key_algorithm_t kind = key_algorithm(algorithm);
    key_parts_t key;
    if (!key_parse(kind, blob, &key)) return false;
    ssh_reader_t r = ssh_reader(signature.data, signature.size);
    const ssh_view_t format = ssh_get_string(&r);
    const ssh_view_t body = ssh_get_string(&r);
    if (r.bad || ssh_reader_left(&r) || format.size != algorithm.size ||
        memcmp(format.data, algorithm.data, format.size) != 0) {
        return false;
    }
    switch (kind) {
    case KEY_ED25519:
        return body.size == 64 && sshc_ed25519_verify(body.data, key.a.data, data, size);
    case KEY_ECDSA_P256: {
        uint8_t digest[32], rs[2][32];
        ssh_reader_t inner = ssh_reader(body.data, body.size);
        const ssh_view_t sig_r = ssh_get_mpint(&inner), sig_s = ssh_get_mpint(&inner);
        if (inner.bad || ssh_reader_left(&inner) || !scalar32(sig_r, rs[0]) || !scalar32(sig_s, rs[1])) return false;
        sshc_sha256(data, size, digest);
        return sshc_p256_verify(rs[0], rs[1], key.a.data, digest, sizeof(digest));
    }
    case KEY_RSA_SHA256: {
        uint8_t digest[32];
        sshc_sha256(data, size, digest);
        return sshc_rsa_verify_pkcs1(key.b.data, key.b.size, key.a.data, key.a.size,
                                     SSHC_RSA_SHA256, digest, body.data, body.size);
    }
    case KEY_RSA_SHA512: {
        uint8_t digest[64];
        sshc_sha512(data, size, digest);
        return sshc_rsa_verify_pkcs1(key.b.data, key.b.size, key.a.data, key.a.size,
                                     SSHC_RSA_SHA512, digest, body.data, body.size);
    }
    default:
        return false;
    }
}

static int base64_value(char ch)
{
    if (ch >= 'A' && ch <= 'Z') return ch - 'A';
    if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
    if (ch >= '0' && ch <= '9') return ch - '0' + 52;
    if (ch == '+') return 62;
    if (ch == '/') return 63;
    return -1;
}

/* Does the base64 token decode to exactly the blob? Decodes on the fly. */
static bool base64_equals(const char *text, size_t size, ssh_view_t blob)
{
    while (size && text[size - 1] == '=') size--;
    if (size % 4U == 1U || size / 4U * 3U + (size % 4U ? size % 4U - 1U : 0U) != blob.size) return false;
    uint32_t bits = 0;
    unsigned count = 0;
    size_t at = 0;
    for (size_t i = 0; i < size; i++) {
        const int value = base64_value(text[i]);
        if (value < 0) return false;
        bits = (bits << 6) | (uint32_t)value;
        count += 6;
        if (count >= 8) {
            count -= 8;
            if (blob.data[at++] != (uint8_t)(bits >> count)) return false;
        }
    }
    return at == blob.size;
}

static bool is_space(char ch)
{
    return ch == ' ' || ch == '\t' || ch == '\r';
}

bool ssh_authorized_keys_match(const char *text, size_t size, ssh_view_t blob)
{
    ssh_reader_t r = ssh_reader(blob.data, blob.size);
    const ssh_view_t type = ssh_get_string(&r);
    if (r.bad || !type.size) return false;
    size_t at = 0;
    while (at < size) {
        size_t end = at;
        while (end < size && text[end] != '\n') end++;
        size_t p = at;
        at = end + 1;
        while (p < end && is_space(text[p])) p++;
        /* The key type must be the first field and equal the blob's own. */
        if (end - p <= type.size || memcmp(text + p, type.data, type.size) != 0 || !is_space(text[p + type.size])) continue;
        p += type.size;
        while (p < end && is_space(text[p])) p++;
        size_t token = p;
        while (token < end && !is_space(text[token])) token++;
        if (base64_equals(text + p, token - p, blob)) return true;
    }
    return false;
}

void ssh_key_fingerprint(const uint8_t *blob, size_t size, char *out, size_t capacity)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint8_t digest[33];
    if (capacity < 51) {
        if (capacity) out[0] = '\0';
        return;
    }
    sshc_sha256(blob, size, digest);
    digest[32] = 0;
    memcpy(out, "SHA256:", 7);
    char *p = out + 7;
    /* 32 bytes encode to 43 characters; OpenSSH omits the padding. */
    for (unsigned i = 0; i < 33; i += 3) {
        const uint32_t v = ((uint32_t)digest[i] << 16) | ((uint32_t)digest[i + 1] << 8) | digest[i + 2];
        *p++ = alphabet[v >> 18]; *p++ = alphabet[(v >> 12) & 63];
        *p++ = alphabet[(v >> 6) & 63]; *p++ = alphabet[v & 63];
    }
    out[7 + 43] = '\0';
}
