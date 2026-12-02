// Prototype Graviola SHA-256 C ABI for the node-build OpenSSL spike.
// All functions return 1 on success, 0 on failure. Buffers are caller-owned.
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  _Alignas(8) unsigned char opaque[256];
} GSha256Ctx;

int g_sha256_init(GSha256Ctx* ctx);
int g_sha256_update(GSha256Ctx* ctx, const uint8_t* data, size_t len);
int g_sha256_clone(GSha256Ctx* dst, const GSha256Ctx* src);
int g_sha256_final(GSha256Ctx* ctx, uint8_t out[32]);

typedef struct {
  _Alignas(8) unsigned char opaque[512];
} GHmacCtx;

int g_hmac_sha256_init(GHmacCtx* ctx, const uint8_t* key, size_t key_len);
int g_hmac_sha256_update(GHmacCtx* ctx, const uint8_t* data, size_t len);
int g_hmac_sha256_clone(GHmacCtx* dst, const GHmacCtx* src);
int g_hmac_sha256_final(GHmacCtx* ctx, uint8_t out[32]);

typedef struct {
  void* state;
} GAesGcmCtx;

int g_aesgcm_init(GAesGcmCtx* ctx, const uint8_t key[32], const uint8_t nonce[12], int encrypt);
int g_aesgcm_aad(GAesGcmCtx* ctx, const uint8_t* aad, size_t len);
int g_aesgcm_update(GAesGcmCtx* ctx, const uint8_t* data, size_t len);
int g_aesgcm_set_tag(GAesGcmCtx* ctx, const uint8_t tag[16]);
int g_aesgcm_final(GAesGcmCtx* ctx, uint8_t* out, size_t out_cap, size_t* out_len);
int g_aesgcm_get_tag(GAesGcmCtx* ctx, uint8_t out[16]);
void g_aesgcm_reset(GAesGcmCtx* ctx);
size_t g_aesgcm_pending(GAesGcmCtx* ctx);

int g_random_fill(uint8_t* out, size_t len);

#ifdef __cplusplus
}
#endif
