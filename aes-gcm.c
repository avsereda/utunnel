#include "common.h"
#include "aes-gcm.h"
#include <openssl/evp.h>
#include <openssl/err.h>
#include <string.h>
#include <stdlib.h>

int aes_gcm_init(aes_gcm_context_t *ctx, int encrypt) {
    ctx->ctx = EVP_CIPHER_CTX_new();
    if (!ctx->ctx) {
        return 0;
    }

    if (encrypt) {
        if (EVP_EncryptInit_ex(ctx->ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
            EVP_CIPHER_CTX_free(ctx->ctx);
            return 0;
        }
    } else {
        if (EVP_DecryptInit_ex(ctx->ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
            EVP_CIPHER_CTX_free(ctx->ctx);
            return 0;
        }
    }

    return 1;
}

int aes_gcm_set_tag(aes_gcm_context_t *ctx, unsigned char *tag, size_t tag_len) {
    if (!ctx || !tag) {
        return 0;
    }
    return EVP_CIPHER_CTX_ctrl(ctx->ctx, EVP_CTRL_AEAD_SET_TAG, tag_len, tag);
}

int aes_gcm_set_iv(aes_gcm_context_t *ctx, unsigned char *iv, size_t iv_len) {
    if (!ctx || !iv) {
        return 0;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx->ctx, EVP_CTRL_AEAD_SET_IVLEN, iv_len, NULL) != 1) {
        return 0;
    }
    return EVP_CipherInit_ex(ctx->ctx, NULL, NULL, NULL, iv, -1) == 1;
}

int aes_gcm_set_key(aes_gcm_context_t *ctx, unsigned char *key, size_t key_len) {
    if (!ctx || !key) {
        return 0;
    }
    return EVP_CipherInit_ex(ctx->ctx, NULL, NULL, key, NULL, -1) > 0;
}

int aes_gcm_encrypt(
    aes_gcm_context_t *ctx,
    unsigned char *in,
    size_t in_len,
    unsigned char *out,
    size_t *out_len,
    unsigned char *aad,
    size_t aad_len
) {
    int ret;
    int len = 0;

    if (!ctx || !in || !out || !out_len || in_len == 0) {
        return 0;
    }

    if (aad && aad_len > 0) {
        ret = EVP_EncryptUpdate(ctx->ctx, NULL, &len, aad, aad_len);
        if (ret != 1) {
            return 0;
        }
    }

    ret = EVP_EncryptUpdate(ctx->ctx, out, &len, in, in_len);
    if (ret != 1) {
        return 0;
    }
    *out_len = len;

    ret = EVP_EncryptFinal_ex(ctx->ctx, out + len, &len);
    if (ret != 1) {
        return 0;
    }
    *out_len += len;

    return 1;
}

int aes_gcm_decrypt(
    aes_gcm_context_t *ctx,
    unsigned char *in,
    size_t in_len,
    unsigned char *out,
    size_t *out_len,
    unsigned char *aad,
    size_t aad_len
) {
    int ret;
    int len = 0;
    unsigned char tag[16];

    if (!ctx || !in || !out || !out_len || in_len == 0) {
        return 0;
    }

    if (aad && aad_len > 0) {
        ret = EVP_DecryptUpdate(ctx->ctx, NULL, &len, aad, aad_len);
        if (ret != 1) {
            return 0;
        }
    }

    ret = EVP_DecryptUpdate(ctx->ctx, out, &len, in, in_len);
    if (ret != 1) {
        return 0;
    }
    *out_len = len;

    ret = EVP_DecryptFinal_ex(ctx->ctx, out + len, &len);
    if (ret != 1) {
        return 0;
    }
    *out_len += len;

    return 1;
}

int aes_gcm_get_tag(aes_gcm_context_t *ctx, unsigned char *tag, size_t *tag_len) {
    if (!ctx || !tag || !tag_len) {
        return 0;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx->ctx, EVP_CTRL_AEAD_GET_TAG, *tag_len, tag) != 1) {
        return 0;
    }
    return 1;
}

void aes_gcm_cleanup(aes_gcm_context_t *ctx) {
    if (ctx && ctx->ctx) {
        EVP_CIPHER_CTX_free(ctx->ctx);
        ctx->ctx = NULL;
    }
}