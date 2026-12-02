#include "rustls_identity.h"

#include "rustls_ffi.h"

namespace node_rustls {

CertifiedIdentity::~CertifiedIdentity() { rustls_certified_key_free(key_); }

std::unique_ptr<CertifiedIdentity> CertifiedIdentity::Create(const IdentityPem& pem,
                                                             Error* error) {
  const rustls_certified_key* key = nullptr;
  rustls_result result = rustls_certified_key_build(
      reinterpret_cast<const uint8_t*>(pem.certificate.data()), pem.certificate.size(),
      reinterpret_cast<const uint8_t*>(pem.private_key.data()), pem.private_key.size(), &key);
  if (result == RUSTLS_RESULT_OK) result = rustls_certified_key_keys_match(key);
  if (result != RUSTLS_RESULT_OK) {
    rustls_certified_key_free(key);
    if (error) *error = ErrorFromRustls(result);
    return nullptr;
  }
  return std::unique_ptr<CertifiedIdentity>(new CertifiedIdentity(key));
}

}
