#ifndef GRAVIOLA_SHIM_H_
#define GRAVIOLA_SHIM_H_

#include <stddef.h>
#include <stdint.h>

/*
 * C ABI of the graviola-node-shim static library.
 *
 * Every int-returning function returns 1 on success and 0 on failure; a
 * failure never falls back to another implementation. A pointer argument
 * paired with a zero length may be NULL. Handles come from the matching
 * *_new function and are released with the matching *_free function, which
 * accepts NULL.
 */

#ifdef __cplusplus
extern "C" {
#endif

enum {
  GSHIM_SHA256 = 1,
  GSHIM_SHA384 = 2,
  GSHIM_SHA512 = 3,
  GSHIM_SHA3_256 = 4,
  GSHIM_SHA3_512 = 5,
};

enum {
  GSHIM_AES_128_GCM = 1,
  GSHIM_AES_256_GCM = 2,
  GSHIM_CHACHA20_POLY1305 = 3,
};

typedef struct gshim_ed25519_key gshim_ed25519_key;

enum {
  GSHIM_ED25519_PUBLIC_RAW = 1,
  GSHIM_ED25519_PRIVATE_RAW = 2,
  GSHIM_ED25519_PUBLIC_SPKI = 3,
  GSHIM_ED25519_PRIVATE_PKCS8 = 4,
};

/* DER inputs use PKCS#8 for private keys and SPKI for public keys. Raw inputs
 * are 32 bytes. A private raw input must include its matching public key.
 * Export buffers must be exactly 32, 44, or 48 bytes for raw, SPKI, or PKCS#8.
 * The public-only handle contains no private key and cannot sign or export it. */
gshim_ed25519_key* gshim_ed25519_private_der(const uint8_t* der, size_t len);
gshim_ed25519_key* gshim_ed25519_public_der(const uint8_t* der, size_t len);
gshim_ed25519_key* gshim_ed25519_private_seed(const uint8_t* seed);
gshim_ed25519_key* gshim_ed25519_private_raw(const uint8_t* seed, const uint8_t* public_key);
gshim_ed25519_key* gshim_ed25519_public_raw(const uint8_t* public_key);
gshim_ed25519_key* gshim_ed25519_public_only(const gshim_ed25519_key* key);
int gshim_ed25519_export(const gshim_ed25519_key* key, int format, uint8_t* out, size_t out_len);
int gshim_ed25519_sign(const gshim_ed25519_key* key, const uint8_t* message, size_t len, uint8_t* signature);
int gshim_ed25519_verify(const gshim_ed25519_key* key, const uint8_t* message, size_t len, const uint8_t* signature, size_t signature_len);
void gshim_ed25519_free(gshim_ed25519_key* key);

typedef struct gshim_digest gshim_digest;
typedef struct gshim_hmac gshim_hmac;
typedef struct gshim_aead gshim_aead;

/* Returns NULL for an algorithm the shim does not serve. */
gshim_digest* gshim_digest_new(int alg);
int gshim_digest_update(gshim_digest* digest, const uint8_t* data, size_t len);
/* out_len must equal the digest size. The state is consumed. */
int gshim_digest_final(gshim_digest* digest, uint8_t* out, size_t out_len);
/* Overwrites dst with the state of src; both must use the same algorithm.
 * Fails for SHA-3, whose Graviola state cannot be duplicated. */
int gshim_digest_copy(gshim_digest* dst, const gshim_digest* src);
void gshim_digest_free(gshim_digest* digest);
int gshim_digest_oneshot(int alg,
                         const uint8_t* data,
                         size_t len,
                         uint8_t* out,
                         size_t out_len);

/* SHA-2 algorithms only. */
gshim_hmac* gshim_hmac_new(int alg, const uint8_t* key, size_t key_len);
int gshim_hmac_update(gshim_hmac* hmac, const uint8_t* data, size_t len);
/* out_len must equal the digest size. The state is consumed. */
int gshim_hmac_final(gshim_hmac* hmac, uint8_t* out, size_t out_len);
void gshim_hmac_free(gshim_hmac* hmac);

/*
 * One message per handle with a 12-byte nonce and a 16-byte tag. AAD must
 * precede data. Data is buffered and processed by gshim_aead_final, so
 * output appears only there; decryption releases no plaintext unless the
 * tag verifies.
 */
gshim_aead* gshim_aead_new(int alg,
                           int encrypt,
                           const uint8_t* key,
                           size_t key_len,
                           const uint8_t* nonce,
                           size_t nonce_len);
int gshim_aead_aad(gshim_aead* aead, const uint8_t* data, size_t len);
int gshim_aead_update(gshim_aead* aead, const uint8_t* data, size_t len);
size_t gshim_aead_pending(const gshim_aead* aead);
/* Decryption only, before final. */
int gshim_aead_set_tag(gshim_aead* aead, const uint8_t* tag, size_t tag_len);
/* Writes every buffered byte; fails unless out_cap covers them. */
int gshim_aead_final(gshim_aead* aead,
                     uint8_t* out,
                     size_t out_cap,
                     size_t* out_len);
/* Encryption only, after final. */
int gshim_aead_get_tag(const gshim_aead* aead, uint8_t* out, size_t out_len);
void gshim_aead_free(gshim_aead* aead);

int gshim_random_fill(uint8_t* out, size_t len);

/* SHA-2 PRFs only. */
int gshim_pbkdf2(int alg,
                 const uint8_t* pass,
                 size_t pass_len,
                 const uint8_t* salt,
                 size_t salt_len,
                 uint32_t iterations,
                 uint8_t* out,
                 size_t out_len);
/* Extract-and-expand; an empty salt means HashLen zero bytes. */
int gshim_hkdf(int alg,
               const uint8_t* ikm,
               size_t ikm_len,
               const uint8_t* salt,
               size_t salt_len,
               const uint8_t* info,
               size_t info_len,
               uint8_t* out,
               size_t out_len);
/* Accepts exactly the parameters OpenSSL's scrypt accepts; maxmem 0 means
 * 32 MiB. */
int gshim_scrypt_check(uint64_t n, uint64_t r, uint64_t p, uint64_t maxmem);
int gshim_scrypt(const uint8_t* pass,
                 size_t pass_len,
                 const uint8_t* salt,
                 size_t salt_len,
                 uint64_t n,
                 uint64_t r,
                 uint64_t p,
                 uint64_t maxmem,
                 uint8_t* out,
                 size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* GRAVIOLA_SHIM_H_ */
