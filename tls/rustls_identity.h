#ifndef NODE_BUILD_TLS_RUSTLS_IDENTITY_H_
#define NODE_BUILD_TLS_RUSTLS_IDENTITY_H_

#include <memory>
#include <string>
#include <string_view>

#include "rustls_client.h"

struct rustls_certified_key;
struct rustls_signing_key;

namespace node_rustls {

struct SigningKeyDeleter {
  void operator()(rustls_signing_key* key) const;
};
using OwnedSigningKey = std::unique_ptr<rustls_signing_key, SigningKeyDeleter>;
OwnedSigningKey LoadEcSigningKey(const uint8_t* der, size_t length);

class CertifiedIdentity {
 public:
  static std::unique_ptr<CertifiedIdentity> Create(const EncodedIdentity& pem, Error* error);
  std::unique_ptr<CertifiedIdentity> WithCertificateChain(std::string_view chain) const;
  static std::unique_ptr<CertifiedIdentity> Bind(std::string_view chain, OwnedSigningKey key);
  ~CertifiedIdentity();
  CertifiedIdentity(const CertifiedIdentity&) = delete;
  CertifiedIdentity& operator=(const CertifiedIdentity&) = delete;
  const std::string& certificate_chain() const { return certificate_chain_; }
  std::span<const uint8_t> LeafDer() const;
  const rustls_certified_key* get() const { return key_; }

 private:
  CertifiedIdentity(const rustls_certified_key* key, std::string_view certificate_chain)
      : key_(key), certificate_chain_(certificate_chain) {}
  const rustls_certified_key* key_;
  std::string certificate_chain_;
};

}

#endif
