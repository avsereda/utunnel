#include "common.h"
#include "aes-gcm.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST_ASSERT(cond, msg) do { \
    if (cond) { \
        tests_passed++; \
        LOG_INFO("PASS: " msg); \
    } else { \
        tests_failed++; \
        LOG_ERROR("FAIL: " msg); \
    } \
} while(0)

static void test_encrypt_decrypt_basic(void) {
    aes_gcm_context_t ctx;
    unsigned char key[32] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                          0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
                          0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                          0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
    unsigned char iv[12] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                          0x08, 0x09, 0x0a, 0x0b};
    unsigned char plaintext[] = "Hello, World!";
    unsigned char ciphertext[64];
    unsigned char decrypted[64];
    unsigned char tag[16];
    size_t out_len = 0;
    size_t tag_len = 16;
    size_t ct_len = sizeof(plaintext) - 1;
    int decrypt_ret;

    TEST_ASSERT(aes_gcm_init(&ctx, 1) == 1, "init encryption context");
    TEST_ASSERT(aes_gcm_set_key(&ctx, key, 32) == 1, "set key");
    TEST_ASSERT(aes_gcm_set_iv(&ctx, iv, 12) == 1, "set IV");
    TEST_ASSERT(aes_gcm_encrypt(&ctx, plaintext, ct_len,
                              ciphertext, &out_len, NULL, 0) == 1, "encrypt");
    TEST_ASSERT(aes_gcm_get_tag(&ctx, tag, &tag_len) == 1, "get tag");
    aes_gcm_cleanup(&ctx);

    TEST_ASSERT(aes_gcm_init(&ctx, 0) == 1, "init decryption context");
    TEST_ASSERT(aes_gcm_set_key(&ctx, key, 32) == 1, "set key");
    TEST_ASSERT(aes_gcm_set_iv(&ctx, iv, 12) == 1, "set IV");
    TEST_ASSERT(aes_gcm_set_tag(&ctx, tag, tag_len) == 1, "set tag for decryption");
    memset(decrypted, 0, sizeof(decrypted));
    decrypt_ret = aes_gcm_decrypt(&ctx, ciphertext, ct_len,
                                decrypted, &out_len, NULL, 0);
    TEST_ASSERT(decrypt_ret == 1, "decrypt");
    if (decrypt_ret == 1) {
        TEST_ASSERT(memcmp(plaintext, decrypted, ct_len) == 0,
                    "decrypted matches plaintext");
    }
    aes_gcm_cleanup(&ctx);
}

static void test_encrypt_decrypt_with_aad(void) {
    aes_gcm_context_t ctx;
    unsigned char key[32] = {0};
    unsigned char iv[12] = {0};
    unsigned char plaintext[] = "Test message with AAD";
    unsigned char aad[] = "Additional authenticated data";
    unsigned char ciphertext[64];
    unsigned char decrypted[64];
    unsigned char tag[16];
    size_t out_len = 0;
    size_t tag_len = 16;
    size_t ct_len = sizeof(plaintext) - 1;
    int decrypt_ret;

    for (int i = 0; i < 32; i++) key[i] = i;
    for (int i = 0; i < 12; i++) iv[i] = i;

    TEST_ASSERT(aes_gcm_init(&ctx, 1) == 1, "init encryption context with AAD");
    TEST_ASSERT(aes_gcm_set_key(&ctx, key, 32) == 1, "set key");
    TEST_ASSERT(aes_gcm_set_iv(&ctx, iv, 12) == 1, "set IV");
    TEST_ASSERT(aes_gcm_encrypt(&ctx, plaintext, ct_len,
                              ciphertext, &out_len, aad,
                              sizeof(aad) - 1) == 1, "encrypt with AAD");
    TEST_ASSERT(aes_gcm_get_tag(&ctx, tag, &tag_len) == 1, "get tag");
    aes_gcm_cleanup(&ctx);

    TEST_ASSERT(aes_gcm_init(&ctx, 0) == 1, "init decryption context with AAD");
    TEST_ASSERT(aes_gcm_set_key(&ctx, key, 32) == 1, "set key");
    TEST_ASSERT(aes_gcm_set_iv(&ctx, iv, 12) == 1, "set IV");
    TEST_ASSERT(aes_gcm_set_tag(&ctx, tag, tag_len) == 1, "set tag");
    memset(decrypted, 0, sizeof(decrypted));
    decrypt_ret = aes_gcm_decrypt(&ctx, ciphertext, ct_len,
                                decrypted, &out_len, aad,
                                sizeof(aad) - 1);
    TEST_ASSERT(decrypt_ret == 1, "decrypt with AAD");
    if (decrypt_ret == 1) {
        TEST_ASSERT(memcmp(plaintext, decrypted, ct_len) == 0,
                    "decrypted matches plaintext with AAD");
    }
    aes_gcm_cleanup(&ctx);
}

static void test_wrong_tag_decryption_fails(void) {
    aes_gcm_context_t ctx;
    unsigned char key[32] = {0};
    unsigned char iv[12] = {0};
    unsigned char plaintext[] = "Secret";
    unsigned char ciphertext[64];
    unsigned char wrong_tag[16] = {0xFF};
    unsigned char decrypted[64];
    size_t out_len = 0;
    size_t tag_len = 16;
    size_t ct_len = sizeof(plaintext) - 1;

    for (int i = 0; i < 32; i++) key[i] = i;
    for (int i = 0; i < 12; i++) iv[i] = i;

    TEST_ASSERT(aes_gcm_init(&ctx, 1) == 1, "init for wrong tag test");
    TEST_ASSERT(aes_gcm_set_key(&ctx, key, 32) == 1, "set key");
    TEST_ASSERT(aes_gcm_set_iv(&ctx, iv, 12) == 1, "set IV");
    TEST_ASSERT(aes_gcm_encrypt(&ctx, plaintext, ct_len,
                              ciphertext, &out_len, NULL, 0) == 1, "encrypt");
    aes_gcm_cleanup(&ctx);

    TEST_ASSERT(aes_gcm_init(&ctx, 0) == 1, "init decryption");
    TEST_ASSERT(aes_gcm_set_key(&ctx, key, 32) == 1, "set key");
    TEST_ASSERT(aes_gcm_set_iv(&ctx, iv, 12) == 1, "set IV");
    TEST_ASSERT(aes_gcm_set_tag(&ctx, wrong_tag, tag_len) == 1, "set wrong tag");
    out_len = ct_len;
    TEST_ASSERT(aes_gcm_decrypt(&ctx, ciphertext, out_len,
                                decrypted, &out_len, NULL, 0) == 0,
                "decryption fails with wrong tag");
    aes_gcm_cleanup(&ctx);
}

int main(int argc, char **argv) {
    LOG_INFO("Starting AES-GCM unit tests");

    test_encrypt_decrypt_basic();
    test_encrypt_decrypt_with_aad();
    test_wrong_tag_decryption_fails();

    fprintf(stderr, "Tests passed: %d\n", tests_passed);
    fprintf(stderr, "Tests failed: %d\n", tests_failed);

    return tests_failed > 0 ? 1 : 0;
}