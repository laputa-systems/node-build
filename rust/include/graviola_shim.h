#ifndef GRAVIOLA_SHIM_H_
#define GRAVIOLA_SHIM_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * C ABI of the graviola-node-shim static library.
 *
 * Int-returning functions return 1 on success and 0 on failure, except where
 * documented below. A pointer argument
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
  GSHIM_SHA1 = 6,
  GSHIM_MD5 = 7,
  GSHIM_SHA3_384 = 8,
};

enum {
  GSHIM_AES_128_GCM = 1,
  GSHIM_AES_256_GCM = 2,
  GSHIM_CHACHA20_POLY1305 = 3,
};

enum {
  GSHIM_ARGON2D = 1,
  GSHIM_ARGON2I = 2,
  GSHIM_ARGON2ID = 3,
};

typedef struct gshim_ed25519_key gshim_ed25519_key;
typedef struct gshim_x25519_key gshim_x25519_key;
typedef struct gshim_pbe_encrypted_key gshim_pbe_encrypted_key;
typedef struct gshim_pbe_decrypted_key gshim_pbe_decrypted_key;

enum {
  GSHIM_PBE_AES_128_CBC = 1,
  GSHIM_PBE_AES_192_CBC = 2,
  GSHIM_PBE_AES_256_CBC = 3,
};

enum {
  GSHIM_ED25519_PUBLIC_RAW = 1,
  GSHIM_ED25519_PRIVATE_RAW = 2,
  GSHIM_ED25519_PUBLIC_SPKI = 3,
  GSHIM_ED25519_PRIVATE_PKCS8 = 4,
};

enum {
  GSHIM_X25519_PUBLIC_RAW = 1,
  GSHIM_X25519_PRIVATE_RAW = 2,
  GSHIM_X25519_PUBLIC_SPKI = 3,
  GSHIM_X25519_PRIVATE_PKCS8 = 4,
};

/* DER inputs use PKCS#8 for private keys and SPKI for public keys. Raw inputs
 * are 32 bytes. A private raw input must include its matching public key.
 * Export buffers must be exactly 32, 44, or 48 bytes for raw, SPKI, or PKCS#8.
 * The public-only handle contains no private key and cannot sign or export it.
 * Output buffers must not overlap the key or any input buffer. A handle must
 * remain live while in use and be freed exactly once after all uses complete.
 * Public imports require canonical nonidentity prime-order points; this is
 * stricter than implementations that accept other encoded group elements.
 * PKCS#8 public components, when present, must match the private seed. */
gshim_ed25519_key* gshim_ed25519_generate(void);
/* Returns 1 with an owned key, -2 for inconsistent PKCS#8 version, or -1 for invalid data. */
int gshim_ed25519_private_pkcs8(const uint8_t* der, size_t len, gshim_ed25519_key** key);
gshim_ed25519_key* gshim_ed25519_public_der(const uint8_t* der, size_t len);
/* SPKI classification returns 1 for Ed25519, 0 for another algorithm,
 * and -1 for malformed or invalid input. The key slot must not alias der. */
int gshim_ed25519_public_spki(const uint8_t* der, size_t len, gshim_ed25519_key** key);
gshim_ed25519_key* gshim_ed25519_private_seed(const uint8_t* seed);
gshim_ed25519_key* gshim_ed25519_private_raw(const uint8_t* seed, const uint8_t* public_key);
gshim_ed25519_key* gshim_ed25519_public_raw(const uint8_t* public_key);
gshim_ed25519_key* gshim_ed25519_public_only(const gshim_ed25519_key* key);
int gshim_ed25519_export(const gshim_ed25519_key* key, int format, uint8_t* out, size_t out_len);
int gshim_ed25519_sign(const gshim_ed25519_key* key, const uint8_t* message, size_t len, uint8_t* signature);
/* Returns 1 for equal bytes, 0 for unequal bytes, and -1 for invalid input.
 * Both inputs may be null when len is zero. */
int gshim_constant_time_equal(const uint8_t* left, const uint8_t* right, size_t len);
int gshim_ed25519_verify(const gshim_ed25519_key* key, const uint8_t* message, size_t len, const uint8_t* signature, size_t signature_len);
void gshim_ed25519_free(gshim_ed25519_key* key);
/* Raw keys and agreement outputs are 32 bytes; SPKI and PKCS#8 exports are
 * 44 and 48 bytes. Live handles and non-overlapping readable or writable
 * buffers are required. Free each handle once after its last use. */
gshim_x25519_key* gshim_x25519_generate(void);
gshim_x25519_key* gshim_x25519_private_raw(const uint8_t* raw);
gshim_x25519_key* gshim_x25519_public_raw(const uint8_t* raw);
/* SPKI import returns 1 for X25519, 0 for another algorithm and -1 for invalid data.
 * PKCS#8 import returns 1 for X25519, -2 for an invalid version and -1 for invalid data. */
int gshim_x25519_public_spki(const uint8_t* der, size_t len, gshim_x25519_key** key);
int gshim_x25519_private_pkcs8(const uint8_t* der, size_t len, gshim_x25519_key** key);
gshim_x25519_key* gshim_x25519_public_only(const gshim_x25519_key* key);
int gshim_x25519_export(const gshim_x25519_key* key, int format, uint8_t* out, size_t out_len);
int gshim_x25519_agree(const gshim_x25519_key* key, const gshim_x25519_key* peer, uint8_t* out);
int gshim_x25519_encapsulate(const gshim_x25519_key* key, uint8_t* ciphertext, uint8_t* secret);
int gshim_x25519_decapsulate(const gshim_x25519_key* key, const uint8_t* ciphertext, size_t len, uint8_t* secret);
void gshim_x25519_free(gshim_x25519_key* key);
/* The encrypted DER span belongs to its handle and remains valid until freed.
 * Passwords are byte strings and may be empty or contain zero bytes.
 * Encrypted import returns 1 for an Ed25519 key, 0 for another key type,
 * -1 for invalid input or password, and -2 for an unsupported encoding.
 * The key slot must not alias either input range. */
int gshim_ed25519_private_encrypted_der(const uint8_t* der, size_t der_len, const uint8_t* password, size_t password_len, gshim_ed25519_key** key);
/* Generic decrypt: 1 success, -1 invalid input/password, -2 unsupported.
 * The borrowed plaintext span remains live until its handle is freed; freeing
 * zeroizes it. The output slot must not alias the inputs. */
int gshim_pbe_decrypt_pkcs8(const uint8_t* der, size_t der_len, const uint8_t* password, size_t password_len, gshim_pbe_decrypted_key** out);
const uint8_t* gshim_pbe_decrypted_data(const gshim_pbe_decrypted_key* decoded, size_t* length);
void gshim_pbe_decrypted_free(gshim_pbe_decrypted_key* decoded);
/* Encrypt borrowed PKCS#8 DER. Caller must clear its plaintext buffer.
 * Returned ciphertext uses the encrypted-data/free functions below. */
gshim_pbe_encrypted_key* gshim_pbe_encrypt_pkcs8(const uint8_t* der, size_t der_len, int cipher, const uint8_t* password, size_t password_len);
/* Traditional PEM encryption returns an owned value consisting of a 16-byte IV
 * followed by AES-CBC ciphertext; use the existing data/free accessors. */
gshim_pbe_encrypted_key* gshim_pbe_encrypt_traditional(const uint8_t* der, size_t der_len, int cipher, const uint8_t* password, size_t password_len);
gshim_pbe_encrypted_key* gshim_ed25519_export_encrypted(const gshim_ed25519_key* key, int cipher, const uint8_t* password, size_t password_len);
gshim_pbe_encrypted_key* gshim_x25519_export_encrypted(const gshim_x25519_key* key, int cipher, const uint8_t* password, size_t password_len);
const uint8_t* gshim_pbe_encrypted_data(const gshim_pbe_encrypted_key* encoded, size_t* length);
void gshim_pbe_encrypted_free(gshim_pbe_encrypted_key* encoded);

typedef struct gshim_digest gshim_digest;
typedef struct gshim_hmac gshim_hmac;
typedef struct gshim_aead gshim_aead;
typedef struct gshim_cbc gshim_cbc;
typedef struct gshim_x509 gshim_x509;
typedef struct gshim_x509_value gshim_x509_value;

enum {
  GSHIM_X509_SUBJECT = 1,
  GSHIM_X509_ISSUER = 2,
  GSHIM_X509_SUBJECT_ALT_NAME = 3,
  GSHIM_X509_INFO_ACCESS = 4,
  GSHIM_X509_RAW_DER = 5,
  GSHIM_X509_VALID_FROM = 6,
  GSHIM_X509_VALID_TO = 7,
  GSHIM_X509_SERIAL_NUMBER = 8,
  GSHIM_X509_FINGERPRINT_SHA1 = 9,
  GSHIM_X509_FINGERPRINT_SHA256 = 10,
  GSHIM_X509_FINGERPRINT_SHA512 = 11,
  GSHIM_X509_SUBJECT_NAME_RAW = 12,
  GSHIM_X509_ISSUER_NAME_RAW = 13,
  GSHIM_X509_SPKI_DER = 14,
  GSHIM_X509_SIGNED_TBS = 15,
  GSHIM_X509_SIGNATURE_OID = 16,
  GSHIM_X509_SIGNATURE_VALUE = 17,
  GSHIM_X509_SIGNATURE_ALGORITHM_DER = 18,
  GSHIM_X509_SIGNATURE_NAME = 19,
  GSHIM_X509_SIGNATURE_PARAMETERS_DER = 20,
  GSHIM_X509_TBS_SIGNATURE_ALGORITHM_DER = 21,
  GSHIM_X509_P256_PUBLIC_RAW = 22,
  GSHIM_X509_RSA_MODULUS = 23,
  GSHIM_X509_RSA_EXPONENT = 24,
  GSHIM_X509_P384_PUBLIC_RAW = 25,
  GSHIM_X509_PEM = 26,
  GSHIM_X509_PSS_LEGACY_PUBLIC_DER = 27,
};

enum {
  GSHIM_X509_ERROR = -1,
  GSHIM_X509_ABSENT = 0,
  GSHIM_X509_PRESENT = 1,
};

/* Input accepts DER and supported BER encodings; trailing bytes are ignored.
 * Raw output re-encodes the outer certificate and preserves the TBS bytes.
 * get clears its writable value slot and returns PRESENT, ABSENT for a
 * missing extension, or ERROR. The slot
 * must not alias cert or its owned memory. A value is owned independently of
 * cert; its byte span remains valid until value is freed. The writable length
 * slot passed to data must not alias value or its byte span. Empty values have
 * length zero. SPKI_DER contains normalized SubjectPublicKeyInfo; it does not
 * validate the key or assert support for its algorithm. SIGNED_TBS contains
 * the original encoded TBSCertificate. SIGNATURE_VALUE is absent when the
 * signature has unused bits. SIGNATURE_ALGORITHM_DER is the normalized outer
 * AlgorithmIdentifier, including any parameters. These fields do not verify
 * the signature or compare the inner and outer algorithms. SIGNATURE_NAME is
 * absent for unregistered OIDs; SIGNATURE_PARAMETERS_DER is absent when no
 * parameters are encoded. TBS_SIGNATURE_ALGORITHM_DER is the normalized inner
 * AlgorithmIdentifier, separate from the outer algorithm for caller checks.
 * PEM is the line-wrapped certificate encoding of RAW_DER.
 * P256_PUBLIC_RAW and P384_PUBLIC_RAW are present only for validated
 * uncompressed points on their respective curves.
 * RSA_MODULUS and RSA_EXPONENT are present only for supported positive,
 * canonical RSA public keys; the exponent includes the 0x prefix. */
/* Input must be a validated X509 certificate with optional OpenSSL AUX data.
 * Returns 1 for nonempty trust or reject lists, 0 when absent, or -1 when their encoding cannot be read. */
int gshim_x509_aux_restricted(const uint8_t* data, size_t len);
gshim_x509* gshim_x509_new(const uint8_t* data, size_t len);
/* new_input accepts a conservative single PEM or DER subset and returns NULL
 * for all other input. It does not verify trust or signatures. */
gshim_x509* gshim_x509_new_input(const uint8_t* data, size_t len);
/* Parses one trust certificate without applying peer-inspection eligibility. */
gshim_x509* gshim_x509_new_trust(const uint8_t* data, size_t len);
void gshim_x509_free(gshim_x509* cert);
/* Returns 1 for an issuer match, 0 for a mismatch, or -1 if unsupported. */
int gshim_x509_issued_by(const gshim_x509* subject, const gshim_x509* issuer);
typedef struct gshim_rsa_key gshim_rsa_key;
enum { GSHIM_X509_ECDSA_P256 = 1, GSHIM_X509_ECDSA_P384 = 2 };
/* Verification returns 1 for valid, 0 for invalid or retired, and -1 for unsupported input. */
int gshim_x509_verify_rsa(const gshim_x509* cert, const gshim_rsa_key* key);
int gshim_x509_verify_ecdsa(const gshim_x509* cert, int curve, const uint8_t* point, size_t point_len);
/* Store issuer lookup permits an issuer without certificate-signing key usage. */
int gshim_x509_likely_issued_by(const gshim_x509* subject, const gshim_x509* issuer);
int gshim_x509_get(const gshim_x509* cert, int field, gshim_x509_value** value);
/* Name fields are SUBJECT or ISSUER. count returns PRESENT or ERROR. entry
 * returns PRESENT, ABSENT for an out-of-range index, or ERROR. RDN indices
 * start at zero; oid, label, and optional value are independently owned and
 * must be released. A null value means the attribute is not a string. Output
 * slots must be writable, mutually disjoint, and not alias cert or its memory. */
/* Returns the unsigned 32-bit directory hash of a DER name, or -1 on error. */
int64_t gshim_x509_directory_name_hash(const uint8_t* data, size_t len);
int gshim_x509_name_count(const gshim_x509* cert, int field, size_t* count);
int gshim_x509_name_entry(const gshim_x509* cert, int field, size_t index,
                          size_t* rdn, gshim_x509_value** oid,
                          gshim_x509_value** label, gshim_x509_value** value);
/* Extensions retain certificate order, including duplicates. count returns
 * PRESENT or ERROR; entry returns PRESENT, ABSENT for an out-of-range index,
 * or ERROR. oid and value are independently owned. Output slots must be
 * writable, mutually disjoint, and not alias cert or its owned memory. */
int gshim_x509_extension_count(const gshim_x509* cert, size_t* count);
int gshim_x509_extension(const gshim_x509* cert, size_t index, int* critical,
                          gshim_x509_value** oid, gshim_x509_value** value);
/* key_usage_count returns PRESENT for a decoded extended-key-usage list,
 * ABSENT when the extension is absent, duplicated or malformed, and ERROR for
 * an invalid argument. key_usage returns PRESENT for an owned OID value,
 * ABSENT for an unavailable list or out-of-range index, and ERROR for invalid
 * arguments. Output slots must not alias cert or its owned memory. */
int gshim_x509_key_usage_count(const gshim_x509* cert, size_t* count);
int gshim_x509_key_usage(const gshim_x509* cert, size_t index,
                          gshim_x509_value** value);
/* ca returns PRESENT with a boolean, or ERROR when the inputs or an extension
 * cannot be classified. ca must not alias cert or its owned memory. */
int gshim_x509_ca(const gshim_x509* cert, int* ca);
/* check_ip returns 1 for a match, 0 for no match, and -1 when arguments or
 * SAN decoding require the caller's fallback. ip is len readable bytes. */
int gshim_x509_check_ip(const gshim_x509* cert, const uint8_t* ip, size_t len);
/* check_email and check_host return -2 for an invalid name. Flags use the
 * X509_CHECK_FLAG_* bit assignments exposed by Node. Other failures return -1. */
int gshim_x509_check_email(const gshim_x509* cert, const uint8_t* email, size_t len, uint32_t flags);
/* On a host match, the output
 * slots receive matching SAN or subject bytes, borrowed for the certificate lifetime.
 * The slots must be writable and must not alias each other or cert. */
int gshim_x509_check_host(const gshim_x509* cert, const uint8_t* host, size_t len, uint32_t flags,
                          const uint8_t** matched, size_t* matched_len);
/* peer_eligible returns PRESENT only for the supported peer-inspection
 * subset, ABSENT for other certificates, or ERROR for an invalid handle. It
 * checks structure and supported key formats; it does not verify trust or
 * signatures. */
int gshim_x509_peer_eligible(const gshim_x509* cert);
/* rsa_bits returns PRESENT for a supported RSA key, ABSENT otherwise, or
 * ERROR for an invalid handle or output slot. */
int gshim_x509_rsa_bits(const gshim_x509* cert, uint32_t* bits);
/* version returns PRESENT with the one-based version, ABSENT for unsupported
 * values, or ERROR for an invalid handle or output slot. */
int gshim_x509_version(const gshim_x509* cert, int* version);
/* time returns PRESENT with epoch seconds, ABSENT for an invalid date, and
 * ERROR for an invalid handle or field. seconds must not alias cert or its
 * owned memory; the slot is cleared before validation. */
int gshim_x509_time(const gshim_x509* cert, int field, int64_t* seconds);
const uint8_t* gshim_x509_value_data(const gshim_x509_value* value, size_t* len);
void gshim_x509_value_free(gshim_x509_value* value);

/* Returns NULL for an algorithm the shim does not serve. */
gshim_digest* gshim_digest_new(int alg);
int gshim_digest_update(gshim_digest* digest, const uint8_t* data, size_t len);
/* out_len must equal the digest size. The state is consumed. */
int gshim_digest_final(gshim_digest* digest, uint8_t* out, size_t out_len);
/* Overwrites dst with the state of src; both must use the same algorithm. */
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
 * precede data. Encryption writes ciphertext during update; decryption
 * buffers ciphertext and releases plaintext only after the tag verifies.
 */
gshim_aead* gshim_aead_new(int alg,
                           int encrypt,
                           const uint8_t* key,
                           size_t key_len,
                           const uint8_t* nonce,
                           size_t nonce_len);
int gshim_aead_aad(gshim_aead* aead, const uint8_t* data, size_t len);
int gshim_aead_update(gshim_aead* aead, const uint8_t* data, size_t len,
                      uint8_t* out, size_t out_cap, size_t* out_len);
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

/* Input, output, handle, and out_len must not overlap; output may be uninitialized. */
gshim_cbc* gshim_cbc_new(int encrypt, const uint8_t* key, size_t key_len,
                         const uint8_t* iv, size_t iv_len);
int gshim_cbc_set_padding(gshim_cbc* cbc, int padding);
int gshim_cbc_update(gshim_cbc* cbc, const uint8_t* data, size_t len,
                     uint8_t* out, size_t out_cap, size_t* out_len);
/* Returns 2 for invalid padding and 3 for incomplete blocks. */
int gshim_cbc_final(gshim_cbc* cbc, uint8_t* out, size_t out_cap, size_t* out_len);
void gshim_cbc_free(gshim_cbc* cbc);

/* Argon2 returns 1 on success, 0 for an unsupported/internal failure, or one
 * of the stable parameter diagnostics below. */
enum {
  GSHIM_ARGON2_INVALID_THREAD_POOL_SIZE = 2,
  GSHIM_ARGON2_INVALID_MEMORY_SIZE = 3,
  GSHIM_ARGON2_INVALID_ITERATION_COUNT = 4,
  GSHIM_ARGON2_INVALID_OUTPUT_LENGTH = 5,
  GSHIM_ARGON2_INVALID_SALT_LENGTH = 6,
};
int gshim_argon2(int algorithm,
                  const uint8_t* pass, size_t pass_len,
                  const uint8_t* salt, size_t salt_len,
                  uint32_t lanes, uint32_t memory, uint32_t iterations, uint32_t version,
                  const uint8_t* secret, size_t secret_len,
                  const uint8_t* data, size_t data_len,
                  uint8_t* out, size_t out_len);

enum {
  GSHIM_KEY_ALGORITHM_INVALID = -1,
  GSHIM_KEY_ALGORITHM_OTHER = 0,
  GSHIM_KEY_ALGORITHM_RSA = 1,
  GSHIM_KEY_ALGORITHM_RSA_PSS = 2,
  GSHIM_KEY_ALGORITHM_ED25519 = 3,
  GSHIM_KEY_ENCRYPTED_PKCS8 = 4,
  GSHIM_KEY_ALGORITHM_MLKEM768 = 5,
  GSHIM_KEY_ALGORITHM_X25519 = 6,
  GSHIM_KEY_ALGORITHM_SLH_DSA = 7,
};
/* Classifies the algorithm identifier in SPKI (format 1) or PKCS#8 (format 3).
 * Encrypted PKCS#8 is classified before password handling or algorithm selection.
 * The recognized key must still be imported and validated by its provider. */
int gshim_key_classify_der(int format, const uint8_t* der, size_t len);


/* The DER input is PKCS#1; is_private is exactly 0 or 1. */
gshim_rsa_key* gshim_rsa_import_pkcs1(int is_private, const uint8_t* der, size_t len);
enum {
  GSHIM_RSA_PUBLIC_PKCS1 = 0,
  GSHIM_RSA_PUBLIC_SPKI = 1,
  GSHIM_RSA_PRIVATE_PKCS1 = 2,
  GSHIM_RSA_PRIVATE_PKCS8 = 3,
};
/* Export may project public data from a private key; callers wipe private output. */
gshim_rsa_key* gshim_rsa_import_der(int format, const uint8_t* der, size_t len);
int gshim_rsa_export_der(const gshim_rsa_key* key, int format,
                         uint8_t* out, size_t out_cap, size_t* out_len);
typedef struct { const uint8_t* data; size_t len; } gshim_rsa_component;
/* Components are n,e for public and n,e,d,p,q,dp,dq,qi for private keys.
 * Exported private components are sensitive and must be wiped by the caller. */
gshim_rsa_key* gshim_rsa_import_components(const gshim_rsa_component* components, size_t count);
int gshim_rsa_export_component(const gshim_rsa_key* key, size_t index,
                               uint8_t* out, size_t out_cap, size_t* out_len);
/* Returns 0 for RSA, 1 for unrestricted RSA-PSS, 2 for restricted RSA-PSS,
 * and -1 for invalid arguments. Outputs are written only for restricted keys. */
int gshim_rsa_pss_details(const gshim_rsa_key* key, int* hash, int* mgf1_hash, size_t* minimum_salt);
/* Compare public values and RSA versus RSA-PSS type, independent of restrictions. */
int gshim_rsa_public_equals(const gshim_rsa_key* left, const gshim_rsa_key* right);
/* Returns public modulus bit length and exponent for either key type. */
int gshim_rsa_public_details(const gshim_rsa_key* key, uint32_t* bits, uint32_t* exponent);
int gshim_rsa_public_details_full(const gshim_rsa_key* key, uint32_t* bits, uint8_t* exponent,
                                  size_t capacity, size_t* length);
/* Returns a separately owned public-only handle. */
gshim_rsa_key* gshim_rsa_public_only(const gshim_rsa_key* key);
/* Returns the modulus width in bytes, or zero for a null key. */
size_t gshim_rsa_modulus_len(const gshim_rsa_key* key);
void gshim_rsa_free(gshim_rsa_key* key);
/* RSA signatures consume a digest identified by GSHIM_SHA*. Padding is 1 for
 * PKCS#1 v1.5 or 6 for PSS. PSS salt -1 means digest length; -2 means maximum
 * for signing and automatic for verification; -3 is maximum in either mode.
 * Restricted PSS keys reject -2 for signing. Nonnegative values are exact. */
int gshim_rsa_sign_prehashed(const gshim_rsa_key* key, int digest, int padding, int salt_len,
                            const uint8_t* hash, size_t hash_len,
                            uint8_t* out, size_t out_cap, size_t* out_len);
int gshim_rsa_verify_prehashed(const gshim_rsa_key* key, int digest, int padding, int salt_len,
                              const uint8_t* hash, size_t hash_len,
                              const uint8_t* signature, size_t signature_len);
enum { GSHIM_RSA_SIGN_MESSAGE = 1, GSHIM_RSA_RECOVER_MESSAGE = 2 };
/* PKCS#1 v1.5 type-1 signature data; output remains untouched on failure. */
int gshim_rsa_pkcs1_message(const gshim_rsa_key* key, int operation,
                           const uint8_t* data, size_t data_len,
                           uint8_t* out, size_t out_cap, size_t* out_len);
/* A borrowed handle remains live for the call; buffers must not overlap. */
int gshim_rsa_oaep_key(const gshim_rsa_key* key, int encrypt, int hash, int mgf1_hash,
                       const uint8_t* label, size_t label_len,
                       const uint8_t* data, size_t data_len,
                       uint8_t* out, size_t out_cap, size_t* out_len);

/* OAEP: encrypt 1 uses PKCS#1 public DER; encrypt 0 uses PKCS#1 private DER.
 * Hash identifiers: 1 SHA-1, 2 SHA-256, 3 SHA-384, 4 SHA-512,
 * 5 SHA3-256, 6 SHA3-512, 7 SHA3-384. Inputs, output and out_len must not overlap.
 * Plaintext is written only after padding and label validation succeed. */
int gshim_rsa_oaep(int encrypt, const uint8_t* key, size_t key_len,
                    int hash, int mgf1_hash, const uint8_t* label, size_t label_len,
                    const uint8_t* data, size_t data_len,
                    uint8_t* out, size_t out_cap, size_t* out_len);

/* Public candidate is big-endian; callback returns nonzero to continue.
 * Returns 1 for probable prime, 0 for composite, -1 for failure or cancellation. */
typedef int (*gshim_prime_continue)(void* context);
int gshim_prime_check(const uint8_t* candidate, size_t length, uint32_t checks,
                      gshim_prime_continue keep_running, void* context);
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
enum gshim_scrypt_validation {
  GSHIM_SCRYPT_INVALID = 0,
  GSHIM_SCRYPT_VALID = 1,
  GSHIM_SCRYPT_MEMORY_LIMIT = 2,
};
enum gshim_scrypt_validation gshim_scrypt_validate(
    uint64_t n, uint64_t r, uint64_t p, uint64_t maxmem);
/* Boolean compatibility check: one if valid, zero otherwise. */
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

typedef struct gshim_slh_key gshim_slh_key;

/* SLH algorithm IDs 0 through 11, in order, are SHA2-128f, SHA2-128s,
 * SHA2-192f, SHA2-192s, SHA2-256f, SHA2-256s, SHAKE-128f, SHAKE-128s,
 * SHAKE-192f, SHAKE-192s, SHAKE-256f and SHAKE-256s. Import and generation
 * return owned handles, or NULL on invalid input, allocation or entropy failure.
 * An optional public_key passed to import must match the public portion of raw.
 * public_only returns a newly owned public handle. free accepts NULL.
 *
 * DER import returns 1 for success, 0 for an unrecognized algorithm, -1 for
 * malformed input, and -2 for allocation failure. Its initialized output slot is
 * set to NULL on failure and must not overlap the input. Private DER is PKCS#8;
 * public DER is SPKI. DER import accepts trailing bytes after the first object.
 * Exports return the number of bytes written or 0 on failure. Use the size
 * functions to allocate outputs. Export buffers must not overlap the key.
 *
 * sign returns 1 on success or -1 on invalid input or entropy failure. verify
 * returns 1 for a valid signature, 0 for a mismatch and -1 for invalid input.
 * The signing output must have exactly signature_size bytes and must not alias
 * the key, data or context. Context length is at most 255 bytes. Handles must
 * remain live for each call and must not be freed concurrently with a call. */
gshim_slh_key* gshim_slh_import(uint8_t algorithm, bool private_key, const uint8_t* raw, size_t len, const uint8_t* public_key, size_t public_len);
gshim_slh_key* gshim_slh_generate(uint8_t algorithm);
void gshim_slh_free(gshim_slh_key* key);
uint8_t gshim_slh_algorithm(const gshim_slh_key* key);
gshim_slh_key* gshim_slh_public_only(const gshim_slh_key* key);
size_t gshim_slh_export(const gshim_slh_key* key, bool private_key, uint8_t* out, size_t len);
size_t gshim_slh_raw_size(uint8_t algorithm, bool private_key);
size_t gshim_slh_der_size(uint8_t algorithm, bool private_key);
size_t gshim_slh_export_der(const gshim_slh_key* key, bool private_key, uint8_t* out, size_t len);
int gshim_slh_import_der(bool private_key, const uint8_t* der, size_t len, gshim_slh_key** out);
size_t gshim_slh_signature_size(uint8_t algorithm);
int gshim_slh_sign(const gshim_slh_key* key, const uint8_t* data, size_t data_len, const uint8_t* context, size_t context_len, uint8_t* out, size_t out_len);
int gshim_slh_verify(const gshim_slh_key* key, const uint8_t* data, size_t data_len, const uint8_t* context, size_t context_len, const uint8_t* signature, size_t signature_len);

typedef struct gshim_mlkem_key gshim_mlkem_key;
/* DER import returns 1 on success, -1 for malformed data, and -2 for an invalid
 * expanded private key. The output slot is initialized even on failure.
 * Private DER is PKCS#8; public DER is SPKI. Raw private input and output are
 * 64-byte seeds; raw public keys are 1184 bytes. Export with a null output
 * returns the required DER length. Output buffers must not alias the key or
 * any input. Encapsulation writes 1088 ciphertext bytes and 32 secret bytes;
 * decapsulation requires 1088 ciphertext bytes and writes 32 secret bytes. */
int gshim_mlkem_import_der(bool private_key, const uint8_t* der, size_t len, gshim_mlkem_key** out);
gshim_mlkem_key* gshim_mlkem_import_raw(bool private_key, const uint8_t* bytes, size_t len);
bool gshim_mlkem_export_raw(const gshim_mlkem_key* key, bool private_key, uint8_t* out, size_t len);
gshim_mlkem_key* gshim_mlkem_public_only(const gshim_mlkem_key* key);
size_t gshim_mlkem_export(const gshim_mlkem_key* key, bool private_key, uint8_t* out, size_t len);
bool gshim_mlkem_encapsulate(const gshim_mlkem_key* key, uint8_t* ciphertext, uint8_t* secret);
bool gshim_mlkem_decapsulate(const gshim_mlkem_key* key, const uint8_t* ciphertext, size_t len, uint8_t* secret);
void gshim_mlkem_free(gshim_mlkem_key* key);

/* Curve is 256 or 384. Export kind 0 is PKCS#8, 1 is SEC1, and 2 is
 * SPKI. A null export output queries length. Public points are uncompressed.
 * Output buffers must not overlap inputs or handles. A zero result signals
 * invalid input, an undersized buffer, or a provider failure. */
typedef struct gshim_ec_key gshim_ec_key;
gshim_ec_key* gshim_ec_generate(uint32_t curve);
gshim_ec_key* gshim_ec_import_private(uint32_t curve, uint32_t kind, const uint8_t* bytes, size_t len);
gshim_ec_key* gshim_ec_import_public(uint32_t curve, const uint8_t* bytes, size_t len);
gshim_ec_key* gshim_ec_import_scalar(uint32_t curve, const uint8_t* bytes, size_t len);
size_t gshim_ec_export_scalar(const gshim_ec_key* key, uint8_t* out, size_t len);
uint32_t gshim_ec_curve(const gshim_ec_key* key);
gshim_ec_key* gshim_ec_public_only(const gshim_ec_key* key);
size_t gshim_ec_export(const gshim_ec_key* key, uint32_t kind, uint8_t* out, size_t len);
size_t gshim_ec_public(const gshim_ec_key* key, uint8_t* out, size_t len);
size_t gshim_ec_derive(const gshim_ec_key* key, const uint8_t* peer, size_t peer_len, uint8_t* out, size_t out_len);
size_t gshim_ec_sign_digest(const gshim_ec_key* key, const uint8_t* digest, size_t len, uint8_t* out, size_t out_len);
bool gshim_ec_verify_digest(const gshim_ec_key* key, const uint8_t* digest, size_t len, const uint8_t* signature, size_t signature_len);
bool gshim_ec_encapsulate(const gshim_ec_key* key, uint8_t* ciphertext, size_t ciphertext_len, uint8_t* secret, size_t secret_len);
bool gshim_ec_decapsulate(const gshim_ec_key* key, const uint8_t* ciphertext, size_t ciphertext_len, uint8_t* secret, size_t secret_len);
void gshim_ec_free(gshim_ec_key* key);

#ifdef __cplusplus
}
#endif

#endif /* GRAVIOLA_SHIM_H_ */
