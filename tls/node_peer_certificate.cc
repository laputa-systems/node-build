#include "crypto/rustls/node_peer_certificate.h"

#include "crypto/crypto_x509.h"
#include "env-inl.h"
#include "ncrypto.h"
#include "util-inl.h"

namespace node::crypto {

v8::MaybeLocal<v8::Object> RustlsPeerX509Certificate(
    Environment* env, const std::vector<std::span<const uint8_t>>& chain) {
  if (chain.empty()) return {};
  ncrypto::StackOfX509 issuers(sk_X509_new_null());
  if (!issuers) return {};
  ncrypto::X509Pointer leaf;
  for (size_t i = 0; i < chain.size(); i++) {
    const auto& der = chain[i];
    const unsigned char* cursor = der.data();
    ncrypto::X509Pointer cert(d2i_X509(nullptr, &cursor, der.size()));
    if (!cert || cursor != der.data() + der.size()) return {};
    if (i == 0) {
      leaf = std::move(cert);
    } else {
      if (!sk_X509_push(issuers.get(), cert.get())) return {};
      cert.release();
    }
  }
  return X509Certificate::New(env, std::move(leaf), issuers.get());
}

int RustlsUnknownIssuerError(const std::vector<std::span<const uint8_t>>& chain) {
  if (chain.empty()) return X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT;
  const auto& der = chain.back();
  const unsigned char* cursor = der.data();
  ncrypto::X509Pointer cert(d2i_X509(nullptr, &cursor, der.size()));
  if (!cert || cursor != der.data() + der.size())
    return X509_V_ERR_APPLICATION_VERIFICATION;
  if (X509_NAME_cmp(X509_get_subject_name(cert.get()),
                    X509_get_issuer_name(cert.get())) == 0)
    return chain.size() == 1 ? X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
                             : X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN;
  return chain.size() == 1 ? X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE
                           : X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
}

v8::MaybeLocal<v8::Value> RustlsPeerCertificate(
    Environment* env,
    const std::vector<std::span<const uint8_t>>& chain,
    bool detailed) {
  if (chain.empty()) return v8::Undefined(env->isolate());
  v8::Local<v8::Value> issuer;
  size_t count = detailed ? chain.size() : 1;
  for (size_t i = count; i > 0; i--) {
    const auto& der = chain[i - 1];
    bool handled = false;
    v8::Local<v8::Value> value;
    auto owned = X509Certificate::OwnedToObject(env, der.data(), der.size(), &handled);
    if (handled) {
      if (!owned.ToLocal(&value)) return {};
    } else {
      const unsigned char* cursor = der.data();
      ncrypto::X509Pointer cert(d2i_X509(nullptr, &cursor, der.size()));
      if (!cert || cursor != der.data() + der.size()) return {};
      if (!X509Certificate::toObject(env, cert.view()).ToLocal(&value)) return {};
    }
    if (!issuer.IsEmpty() && value->IsObject() &&
        value.As<v8::Object>()
            ->Set(env->context(), env->issuercert_string(), issuer)
            .IsNothing())
      return {};
    issuer = value;
  }
  return issuer;
}

}
