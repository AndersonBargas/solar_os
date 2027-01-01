/* Context types of the host test crypto backend; see sshc.h. */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    void *state;  /* EVP_MD_CTX */
} sshc_sha256_t;

typedef struct {
    void *state;  /* HMAC_CTX-like: an EVP_MAC_CTX holding the key */
    void *fresh;  /* A keyed copy to restart from. */
} sshc_hmac_t;

typedef struct {
    void *state;  /* EVP_CIPHER_CTX */
} sshc_aes_ctr_t;
