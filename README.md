# AES-GCM Encryption Module

## Overview

This module provides AES-256-GCM (Galois/Counter Mode) encryption using OpenSSL. GCM is an authenticated encryption mode that provides both confidentiality and integrity.

## Features

- AES-256-GCM encryption and decryption
- Support for Additional Authenticated Data (AAD)
- 96-bit (12-byte) IV recommended for GCM
- 128-bit (16-byte) authentication tag
- Thread-compatible OpenSSL contexts

## API Reference

### Initialize Context

```c
int aes_gcm_init(aes_gcm_context_t *ctx, int encrypt);
```

Initializes a new AES-GCM context.

**Parameters:**
- `ctx` - Pointer to context structure
- `encrypt` - 1 for encryption, 0 for decryption

**Returns:** 1 on success, 0 on failure

### Set Key

```c
int aes_gcm_set_key(aes_gcm_context_t *ctx, unsigned char *key, size_t key_len);
```

Sets the encryption key.

**Parameters:**
- `ctx` - Context pointer
- `key` - 32-byte key
- `key_len` - Must be 32

**Returns:** 1 on success, 0 on failure

### Set IV

```c
int aes_gcm_set_iv(aes_gcm_context_t *ctx, unsigned char *iv, size_t iv_len);
```

Sets the Initialization Vector (nonce).

**Parameters:**
- `ctx` - Context pointer
- `iv` - 12-byte IV (recommended)
- `iv_len` - IV length

**Returns:** 1 on success, 0 on failure

**Note:** Each encryption must use a unique IV. Never reuse an IV with the same key.

### Set Authentication Tag

```c
int aes_gcm_set_tag(aes_gcm_context_t *ctx, unsigned char *tag, size_t tag_len);
```

Sets authentication tag for decryption (must be called before decrypt).

**Parameters:**
- `ctx` - Context pointer
- `tag` - 16-byte tag
- `tag_len` - Tag length (typically 16)

**Returns:** 1 on success, 0 on failure

### Encrypt

```c
int aes_gcm_encrypt(
    aes_gcm_context_t *ctx,
    unsigned char *in,
    size_t in_len,
    unsigned char *out,
    size_t *out_len,
    unsigned char *aad,
    size_t aad_len
);
```

Encrypts data with optional AAD.

**Parameters:**
- `ctx` - Context pointer
- `in` - Input plaintext
- `in_len` - Input length
- `out` - Output buffer
- `out_len` - Output length (set by function)
- `aad` - Additional authenticated data (optional, can be NULL)
- `aad_len` - AAD length (0 if no AAD)

**Returns:** 1 on success, 0 on failure

### Decrypt

```c
int aes_gcm_decrypt(
    aes_gcm_context_t *ctx,
    unsigned char *in,
    size_t in_len,
    unsigned char *out,
    size_t *out_len,
    unsigned char *aad,
    size_t aad_len
);
```

Decrypts data and verifies authentication tag.

**Parameters:**
- `ctx` - Context pointer
- `in` - Input ciphertext
- `in_len` - Input length
- `out` - Output buffer
- `out_len` - Output length (set by function)
- `aad` - AAD used during encryption (optional)
- `aad_len` - AAD length

**Returns:** 1 on success, 0 on failure (authentication failure returns 0)

### Get Authentication Tag

```c
int aes_gcm_get_tag(aes_gcm_context_t *ctx, unsigned char *tag, size_t *tag_len);
```

Retrieves authentication tag after encryption.

**Parameters:**
- `ctx` - Context pointer
- `tag` - Buffer for tag
- `tag_len` - Tag length (set to 16 before call)

**Returns:** 1 on success, 0 on failure

### Cleanup

```c
void aes_gcm_cleanup(aes_gcm_context_t *ctx);
```

Frees resources. Must be called after use.

## Usage Examples

### Basic Encryption/Decryption

```c
aes_gcm_context_t ctx;
unsigned char key[32] = { /* 32-byte key */ };
unsigned char iv[12] = { /* 12-byte unique IV */ };
unsigned char plaintext[] = "Hello, World!";
unsigned char ciphertext[64];
unsigned char decrypted[64];
unsigned char tag[16];
size_t out_len = 0;
size_t tag_len = 16;

// Encrypt
aes_gcm_init(&ctx, 1);
aes_gcm_set_key(&ctx, key, 32);
aes_gcm_set_iv(&ctx, iv, 12);
aes_gcm_encrypt(&ctx, plaintext, 13, ciphertext, &out_len, NULL, 0);
aes_gcm_get_tag(&ctx, tag, &tag_len);
aes_gcm_cleanup(&ctx);

// Decrypt (use same key and IV, but different context)
out_len = 0;
aes_gcm_init(&ctx, 0);
aes_gcm_set_key(&ctx, key, 32);
aes_gcm_set_iv(&ctx, iv, 12);
aes_gcm_set_tag(&ctx, tag, tag_len);
aes_gcm_decrypt(&ctx, ciphertext, 13, decrypted, &out_len, NULL, 0);
aes_gcm_cleanup(&ctx);
```

### With Additional Authenticated Data

```c
aes_gcm_context_t ctx;
unsigned char key[32] = { /* key */ };
unsigned char iv[12] = { /* IV */ };
unsigned char plaintext[] = "Secret message";
unsigned char aad[] = "Header data to authenticate";
unsigned char ciphertext[64];
unsigned char decrypted[64];
unsigned char tag[16];
size_t out_len = 0;
size_t tag_len = 16;
size_t pt_len = sizeof(plaintext) - 1;
size_t aad_len = sizeof(aad) - 1;

// Encrypt with AAD
aes_gcm_init(&ctx, 1);
aes_gcm_set_key(&ctx, key, 32);
aes_gcm_set_iv(&ctx, iv, 12);
aes_gcm_encrypt(&ctx, plaintext, pt_len, ciphertext, &out_len, aad, aad_len);
aes_gcm_get_tag(&ctx, tag, &tag_len);
aes_gcm_cleanup(&ctx);

// Decrypt with AAD
aes_gcm_init(&ctx, 0);
aes_gcm_set_key(&ctx, key, 32);
aes_gcm_set_iv(&ctx, iv, 12);
aes_gcm_set_tag(&ctx, tag, tag_len);
aes_gcm_decrypt(&ctx, ciphertext, pt_len, decrypted, &out_len, aad, aad_len);
aes_gcm_cleanup(&ctx);
```

## Security Considerations

### IV Requirements
- Use unique 12-byte IV for each encryption with the same key
- Never reuse IVs (predictable IVs compromise security)
- Use cryptographic random generator for IV

### Key Management
- Use cryptographically secure random source for keys
- Store keys securely, never in plaintext
- Keys should be 32 bytes (256 bits)

### Tag Security
- Always verify tag before using decrypted data
- Use 16-byte tags (128 bits)
- Tags are not secret but should be authenticated

### Buffer Sizes
- Ciphertext buffer should be same size as plaintext
- GCM produces no ciphertext expansion
- Additional bytes may be needed for alignment

## Error Handling

All functions return 0 on failure. Check return values:

```c
if (aes_gcm_encrypt(&ctx, pt, pt_len, ct, &ct_len, NULL, 0) != 1) {
    // Handle error
}
if (aes_gcm_decrypt(&ctx, ct, ct_len, pt, &pt_len, NULL, 0) != 1) {
    // Authentication failed - data tampered or wrong key/tag
}
```

## Building

```bash
make
```

Requires: OpenSSL development libraries

## Testing

```bash
make test
```

Runs unit tests covering:
- Basic encryption/decryption
- Encryption/decryption with AAD
- Authentication failure with wrong tag