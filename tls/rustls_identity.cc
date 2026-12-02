#include "rustls_identity.h"

#include "rustls_ffi.h"

namespace node_rustls {

void SigningKeyDeleter::operator()(rustls_signing_key* key) const { rustls_signing_key_free(key); }

OwnedSigningKey LoadEcSigningKey(const uint8_t* der, size_t length) {
  rustls_signing_key* key = nullptr;
  if (rustls_default_crypto_provider_load_ecdsa_der(der, length, &key) != RUSTLS_RESULT_OK)
    return {};
  return OwnedSigningKey(key);
}

std::unique_ptr<CertifiedIdentity> CertifiedIdentity::Bind(std::string_view chain, OwnedSigningKey key) {
  if (chain.empty() || !key) return nullptr;
  const rustls_certified_key* bound = nullptr;
  auto result = rustls_certified_key_build_with_signing_key(
      reinterpret_cast<const uint8_t*>(chain.data()), chain.size(), key.release(), &bound);
  if (result != RUSTLS_RESULT_OK) return nullptr;
  if (rustls_certified_key_keys_match(bound) != RUSTLS_RESULT_OK) {
    rustls_certified_key_free(bound);
    return nullptr;
  }
  return std::unique_ptr<CertifiedIdentity>(new CertifiedIdentity(bound, chain));
}

std::span<const uint8_t> CertifiedIdentity::LeafDer() const {
  const uint8_t* data = nullptr;
  size_t length = 0;
  auto* leaf = rustls_certified_key_get_certificate(key_, 0);
  if (rustls_certificate_get_der(leaf, &data, &length) != RUSTLS_RESULT_OK) return {};
  return {data, length};
}

CertifiedIdentity::~CertifiedIdentity() { rustls_certified_key_free(key_); }

std::unique_ptr<CertifiedIdentity> CertifiedIdentity::WithCertificateChain(std::string_view chain) const {
  const rustls_certified_key* replacement = nullptr;
  if (rustls_certified_key_with_chain(key_, reinterpret_cast<const uint8_t*>(chain.data()),
                                      chain.size(), &replacement) != RUSTLS_RESULT_OK)
    return nullptr;
  return std::unique_ptr<CertifiedIdentity>(new CertifiedIdentity(replacement, chain));
}

std::unique_ptr<CertifiedIdentity> CertifiedIdentity::Create(const EncodedIdentity& pem,
                                                             Error* error) {
  const rustls_certified_key* key = nullptr;
  rustls_result result;
  if (pem.private_key_encoding == PrivateKeyEncoding::kPkcs8Der) {
    if (pem.certificate.data() == nullptr) {
      if (error) *error = ErrorFromRustls(RUSTLS_RESULT_NULL_PARAMETER);
      return nullptr;
    }
    rustls_signing_key* signing_key = nullptr;
    result = rustls_default_crypto_provider_load_pkcs8_der(
        reinterpret_cast<const uint8_t*>(pem.private_key.data()), pem.private_key.size(), &signing_key);
    if (result == RUSTLS_RESULT_OK) {
      // The FFI consumes signing_key once it accepts the certificate pointer.
      result = rustls_certified_key_build_with_signing_key(
          reinterpret_cast<const uint8_t*>(pem.certificate.data()), pem.certificate.size(),
          signing_key, &key);
    }
  } else {
    result = rustls_certified_key_build(
        reinterpret_cast<const uint8_t*>(pem.certificate.data()), pem.certificate.size(),
        reinterpret_cast<const uint8_t*>(pem.private_key.data()), pem.private_key.size(), &key);
  }
  if (result == RUSTLS_RESULT_OK) result = rustls_certified_key_keys_match(key);
  if (result != RUSTLS_RESULT_OK) {
    rustls_certified_key_free(key);
    if (error) *error = ErrorFromRustls(result);
    return nullptr;
  }
  return std::unique_ptr<CertifiedIdentity>(new CertifiedIdentity(key, pem.certificate));
}

}
