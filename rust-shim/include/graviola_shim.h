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

int g_aesgcm_init(GAesGcmCtx* ctx, const uint8_t* key, size_t key_len, const uint8_t nonce[12], int encrypt, int alg);
int g_aesgcm_aad(GAesGcmCtx* ctx, const uint8_t* aad, size_t len);
int g_aesgcm_update(GAesGcmCtx* ctx, const uint8_t* data, size_t len);
int g_aesgcm_set_tag(GAesGcmCtx* ctx, const uint8_t tag[16]);
int g_aesgcm_final(GAesGcmCtx* ctx, uint8_t* out, size_t out_cap, size_t* out_len);
int g_aesgcm_get_tag(GAesGcmCtx* ctx, uint8_t out[16]);
void g_aesgcm_reset(GAesGcmCtx* ctx);
size_t g_aesgcm_pending(GAesGcmCtx* ctx);

int g_random_fill(uint8_t* out, size_t len);

typedef struct {
  _Alignas(8) unsigned char opaque[256];
} GSha384Ctx;

int g_sha384_init(GSha384Ctx* ctx);
int g_sha384_update(GSha384Ctx* ctx, const uint8_t* data, size_t len);
int g_sha384_clone(GSha384Ctx* dst, const GSha384Ctx* src);
int g_sha384_final(GSha384Ctx* ctx, uint8_t out[48]);

typedef struct {
  _Alignas(8) unsigned char opaque[256];
} GSha512Ctx;

int g_sha512_init(GSha512Ctx* ctx);
int g_sha512_update(GSha512Ctx* ctx, const uint8_t* data, size_t len);
int g_sha512_clone(GSha512Ctx* dst, const GSha512Ctx* src);
int g_sha512_final(GSha512Ctx* ctx, uint8_t out[64]);

typedef struct {
  _Alignas(8) unsigned char opaque[512];
} GHmac384Ctx;

int g_hmac_sha384_init(GHmac384Ctx* ctx, const uint8_t* key, size_t key_len);
int g_hmac_sha384_update(GHmac384Ctx* ctx, const uint8_t* data, size_t len);
int g_hmac_sha384_clone(GHmac384Ctx* dst, const GHmac384Ctx* src);
int g_hmac_sha384_final(GHmac384Ctx* ctx, uint8_t out[48]);

typedef struct {
  _Alignas(8) unsigned char opaque[1024];
} GHmac512Ctx;

typedef struct {
  _Alignas(8) unsigned char opaque[512];
} GSha3_256Ctx;

int g_sha3_256_init(GSha3_256Ctx* ctx);
int g_sha3_256_update(GSha3_256Ctx* ctx, const uint8_t* data, size_t len);
int g_sha3_256_final(GSha3_256Ctx* ctx, uint8_t out[32]);

typedef struct {
  _Alignas(8) unsigned char opaque[512];
} GSha3_512Ctx;

int g_sha3_512_init(GSha3_512Ctx* ctx);
int g_sha3_512_update(GSha3_512Ctx* ctx, const uint8_t* data, size_t len);
int g_sha3_512_final(GSha3_512Ctx* ctx, uint8_t out[64]);

int g_pbkdf2(int prf, const uint8_t* pass, size_t pass_len, const uint8_t* salt, size_t salt_len, uint32_t iterations, uint8_t* out, size_t out_len);
int g_scrypt(const uint8_t* pass, size_t pass_len, const uint8_t* salt, size_t salt_len, uint64_t n, uint64_t r, uint64_t p, uint64_t maxmem, uint8_t* out, size_t out_len);
int g_hkdf(int hash, const uint8_t* ikm, size_t ikm_len, const uint8_t* salt, size_t salt_len, const uint8_t* info, size_t info_len, uint8_t* out, size_t out_len);

int g_hmac_sha512_init(GHmac512Ctx* ctx, const uint8_t* key, size_t key_len);
int g_hmac_sha512_update(GHmac512Ctx* ctx, const uint8_t* data, size_t len);
int g_hmac_sha512_clone(GHmac512Ctx* dst, const GHmac512Ctx* src);
int g_hmac_sha512_final(GHmac512Ctx* ctx, uint8_t out[64]);

#ifdef __cplusplus
}
#endif
