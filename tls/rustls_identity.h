#ifndef NODE_BUILD_TLS_RUSTLS_IDENTITY_H_
#define NODE_BUILD_TLS_RUSTLS_IDENTITY_H_

#include <memory>
#include <string_view>

#include "rustls_client.h"

struct rustls_certified_key;

namespace node_rustls {

class CertifiedIdentity {
 public:
  static std::unique_ptr<CertifiedIdentity> Create(const EncodedIdentity& pem, Error* error);
  ~CertifiedIdentity();
  CertifiedIdentity(const CertifiedIdentity&) = delete;
  CertifiedIdentity& operator=(const CertifiedIdentity&) = delete;
  const rustls_certified_key* get() const { return key_; }

 private:
  explicit CertifiedIdentity(const rustls_certified_key* key) : key_(key) {}
  const rustls_certified_key* key_;
};

}

#endif
