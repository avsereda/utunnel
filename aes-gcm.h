/**
 * @file aes-gcm.h
 * @brief AES-GCM encryption/decryption interface
 *
 * This library provides AES-256-GCM authenticated encryption using
 * OpenSSL's EVP interface. GCM (Galois/Counter Mode) provides both
 * confidentiality and authenticity through an authentication tag.
 *
 * # Usage
 *
 * ## Encryption
 * @code
 * aes_gcm_context_t ctx;
 * unsigned char key[32] = {...};
 * unsigned char iv[12] = {...};
 * unsigned char aad[] = {...};
 * unsigned char plaintext[] = {...};
 * unsigned char ciphertext[256];
 * unsigned char tag[16];
 * size_t out_len;
 *
 * aes_gcm_init(&ctx, 1);  // 1 = encrypt mode
 * aes_gcm_set_key(&ctx, key, 32);
 * aes_gcm_set_iv(&ctx, iv, 12);
 * aes_gcm_encrypt(&ctx, plaintext, sizeof(plaintext), ciphertext, &out_len, aad, sizeof(aad));
 * aes_gcm_get_tag(&ctx, tag, &(size_t){16});
 * // Use ciphertext and tag
 * aes_gcm_cleanup(&ctx);
 * @endcode
 *
 * ## Decryption
 * @code
 * aes_gcm_context_t ctx;
 * unsigned char key[32] = {...};
 * unsigned char iv[12] = {...};
 * unsigned char aad[] = {...};
 * unsigned char ciphertext[] = {...};
 * unsigned char tag[16] = {...};
 * unsigned char plaintext[256];
 * size_t out_len;
 *
 * aes_gcm_init(&ctx, 0);  // 0 = decrypt mode
 * aes_gcm_set_key(&ctx, key, 32);
 * aes_gcm_set_iv(&ctx, iv, 12);
 * aes_gcm_set_tag(&ctx, tag, 16);
 * aes_gcm_decrypt(&ctx, ciphertext, sizeof(ciphertext), plaintext, &out_len, aad, sizeof(aad));
 * aes_gcm_cleanup(&ctx);
 * @endcode
 *
 * # Security Notes
 *
 * - key must be exactly 32 bytes (256-bit)
 * - iv (nonce) should be 12 bytes (96-bit) for best performance
 * - Never reuse iv with the same key
 * - tag is 16 bytes by default
 * - Always verify tag before using decrypted data
 */

#ifndef AES_GCM_H
#define AES_GCM_H

#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

/**
 * @brief AES-GCM context handle
 *
 * Opaque structure that holds the cipher context and state.
 * Must be initialized with aes_gcm_init() before use.
 */
typedef struct aes_gcm_context aes_gcm_context_t;

/**
 * @brief Internal context structure
 *
 * Contains the OpenSSL cipher context used for encryption/decryption.
 */
struct aes_gcm_context {
    EVP_CIPHER_CTX *ctx;  ///< OpenSSL cipher context
    unsigned char key[32]; ///< Encryption key
    int key_len;          ///< Key length
};

/**
 * @brief Initialize AES-GCM context
 * @param[out] ctx  Context to initialize
 * @param[in] encrypt  1 for encryption mode, 0 for decryption mode
 * @return 1 on success, 0 on failure
 *
 * Allocates and configures the internal cipher context.
 * Must be called before any other operation.
 *
 * @note For decryption, you must call aes_gcm_set_tag() before
 *       aes_gcm_decrypt() to provide the authentication tag.
 */
int aes_gcm_init(aes_gcm_context_t *ctx, int encrypt);

/**
 * @brief Set authentication tag (for decryption or verification)
 * @param[in] ctx  Context handle
 * @param[in] tag  Authentication tag bytes
 * @param[in] tag_len  Length of tag (must be 16 for AES-GCM)
 * @return 1 on success, 0 on failure
 *
 * For decryption, this must be called before aes_gcm_decrypt()
 * to provide the tag for authentication verification.
 */
int aes_gcm_set_tag(aes_gcm_context_t *ctx, unsigned char *tag, size_t tag_len);

/**
 * @brief Set initialization vector (nonce)
 * @param[in] ctx  Context handle
 * @param[in] iv  Initialization vector/nonce bytes
 * @param[in] iv_len  Length of iv (recommended: 12 bytes)
 * @return 1 on success, 0 on failure
 *
 * Sets the nonce/iv for the encryption or decryption operation.
 * Recommended iv length is 12 bytes (96 bits) for AES-GCM.
 * Never reuse an iv with the same key.
 */
int aes_gcm_set_iv(aes_gcm_context_t *ctx, unsigned char *iv, size_t iv_len);

/**
 * @brief Set encryption key
 * @param[in] ctx  Context handle
 * @param[in] key  Key bytes (must be 32 bytes for AES-256)
 * @param[in] key_len  Length of key (must be 32)
 * @return 1 on success, 0 on failure
 *
 * Sets the encryption/decryption key. Must be 32 bytes (256-bit)
 * for AES-256-GCM.
 */
int aes_gcm_set_key(aes_gcm_context_t *ctx, unsigned char *key, size_t key_len);

/**
 * @brief Encrypt data with AES-GCM
 * @param[in] ctx  Context handle (must be in encrypt mode)
 * @param[in] in  Plaintext to encrypt
 * @param[in] in_len  Length of plaintext
 * @param[out] out  Output buffer for ciphertext
 * @param[out] out_len  Length of output written
 * @param[in] aad  Additional authenticated data (optional, can be NULL)
 * @param[in] aad_len  Length of aad (0 if not used)
 * @return 1 on success, 0 on failure
 *
 * Encrypts plaintext using AES-GCM. The authentication tag can be
 * retrieved after encryption using aes_gcm_get_tag().
 *
 * @note Output buffer should be at least in_len + 16 bytes to
 *       accommodate potential expansion.
 */
int aes_gcm_encrypt(
    aes_gcm_context_t *ctx,
    unsigned char *in,
    size_t in_len,
    unsigned char *out,
    size_t *out_len,
    unsigned char *aad,
    size_t aad_len
);

/**
 * @brief Decrypt data with AES-GCM
 * @param[in] ctx  Context handle (must be in decrypt mode)
 * @param[in] in  Ciphertext to decrypt
 * @param[in] in_len  Length of ciphertext
 * @param[out] out  Output buffer for plaintext
 * @param[out] out_len  Length of output written
 * @param[in] aad  Additional authenticated data (optional, can be NULL)
 * @param[in] aad_len  Length of aad (0 if not used)
 * @return 1 on success (tag valid), 0 on failure (tag invalid)
 *
 * Decrypts ciphertext and verifies the authentication tag.
 * Returns 0 if authentication fails (tag mismatch).
 *
 * @note You must call aes_gcm_set_tag() before this function
 *       to provide the authentication tag for verification.
 */
int aes_gcm_decrypt(
    aes_gcm_context_t *ctx,
    unsigned char *in,
    size_t in_len,
    unsigned char *out,
    size_t *out_len,
    unsigned char *aad,
    size_t aad_len
);

/**
 * @brief Get authentication tag
 * @param[in] ctx  Context handle (must have completed encrypt/decrypt)
 * @param[out] tag  Buffer to store tag
 * @param[in,out] tag_len  Input: buffer size, Output: tag length
 * @return 1 on success, 0 on failure
 *
 * Retrieves the authentication tag after encryption.
 * The tag is needed for decryption verification.
 *
 * @note Call after aes_gcm_encrypt() to get the tag.
 *       tag_len should be 16 (or less to truncate).
 */
int aes_gcm_get_tag(aes_gcm_context_t *ctx, unsigned char *tag, size_t *tag_len);

/**
 * @brief Clean up AES-GCM context
 * @param[in,out] ctx  Context to clean up
 *
 * Frees all resources associated with the context.
 * Should be called when done with encryption/decryption.
 * After this call, the context is invalid and must be
 * reinitialized with aes_gcm_init() for reuse.
 */
void aes_gcm_cleanup(aes_gcm_context_t *ctx);

#define AES_GCM_IV_LEN 12 /**< Recommended IV length (96 bits) for AES-GCM */
#define AES_GCM_TAG_LEN 16 /**< Default authentication tag length for AES-GCM */
#define AES_GCM_KEY_LEN 32 /**< Required key length (256-bit) for AES-256-GCM */

int aes_gcm_encrypt_packet(
    aes_gcm_context_t *ctx,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *output, size_t *output_len
);

int aes_gcm_decrypt_packet(
    aes_gcm_context_t *ctx,
    const uint8_t *input, size_t input_len,
    uint8_t *plaintext, size_t *plaintext_len
);

#endif