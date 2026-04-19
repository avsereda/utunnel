#include "common.h"
#include "aes-gcm.h"
#include <openssl/evp.h>
#include <openssl/err.h>
#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>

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

static int get_random_bytes(uint8_t *buf, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return 0;
    }
    ssize_t r = read(fd, buf, len);
    close(fd);
    return (r == (ssize_t)len) ? 1 : 0;
}

int aes_gcm_encrypt_packet(
    aes_gcm_context_t *ctx,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *output, size_t *output_len
) {
    uint8_t iv[AES_GCM_IV_LEN];
    size_t ciphertext_len = 0;
    uint8_t tag[AES_GCM_TAG_LEN];
    size_t tag_len = AES_GCM_TAG_LEN;

    if (!ctx || !plaintext || !output || !output_len || plaintext_len == 0) {
        return 0;
    }

    if (!get_random_bytes(iv, AES_GCM_IV_LEN)) {
        LOG_ERROR("Failed to generate random IV");
        return 0;
    }

    if (!aes_gcm_set_iv(ctx, iv, AES_GCM_IV_LEN)) {
        return 0;
    }

    if (aes_gcm_encrypt(ctx, (uint8_t *)plaintext, plaintext_len,
                      output + AES_GCM_IV_LEN, &ciphertext_len, NULL, 0) != 1) {
        LOG_ERROR("AES-GCM encryption failed");
        return 0;
    }

    if (aes_gcm_get_tag(ctx, tag, &tag_len) != 1) {
        LOG_ERROR("Failed to get auth tag");
        return 0;
    }

    memcpy(output, iv, AES_GCM_IV_LEN);
    memcpy(output + AES_GCM_IV_LEN + ciphertext_len, tag, AES_GCM_TAG_LEN);

    *output_len = AES_GCM_IV_LEN + ciphertext_len + AES_GCM_TAG_LEN;

    return 1;
}

int aes_gcm_decrypt_packet(
    aes_gcm_context_t *ctx,
    const uint8_t *input, size_t input_len,
    uint8_t *plaintext, size_t *plaintext_len
) {
    size_t ciphertext_len;
    uint8_t tag[AES_GCM_TAG_LEN];

    if (!ctx || !input || !plaintext || !plaintext_len || input_len == 0) {
        return 0;
    }

    if (input_len < AES_GCM_IV_LEN + AES_GCM_TAG_LEN) {
        LOG_ERROR("Input too short for IV and tag");
        return 0;
    }

    const uint8_t *iv = input;
    const uint8_t *ciphertext = input + AES_GCM_IV_LEN;
    ciphertext_len = input_len - AES_GCM_IV_LEN - AES_GCM_TAG_LEN;

    memcpy(tag, input + AES_GCM_IV_LEN + ciphertext_len, AES_GCM_TAG_LEN);

    if (!aes_gcm_set_iv(ctx, (uint8_t *)iv, AES_GCM_IV_LEN)) {
        return 0;
    }

    if (!aes_gcm_set_tag(ctx, tag, AES_GCM_TAG_LEN)) {
        return 0;
    }

    if (aes_gcm_decrypt(ctx, (uint8_t *)ciphertext, ciphertext_len,
                       plaintext, plaintext_len, NULL, 0) != 1) {
        LOG_WARN("AES-GCM decryption/authentication failed");
        return 0;
    }

    return 1;
}