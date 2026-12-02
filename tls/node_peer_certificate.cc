#include "crypto/rustls/node_peer_certificate.h"

#include "crypto/crypto_x509.h"
#include "env-inl.h"
#include "graviola_shim.h"
#include "ncrypto.h"
#include "util-inl.h"

#include <cstring>
#include <memory>

namespace node::crypto {

v8::MaybeLocal<v8::Object> RustlsPeerX509Certificate(
    Environment* env, const std::vector<std::span<const uint8_t>>& chain) {
  if (chain.empty()) return {};
  std::vector<X509CertificateSnapshot::DER> certificates;
  certificates.reserve(chain.size());
  for (const auto& der : chain) certificates.emplace_back(der.begin(), der.end());
  bool handled = false;
  auto owned = X509Certificate::NewOwnedPeer(env, std::move(certificates), &handled);
  if (handled) return owned;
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
  std::unique_ptr<gshim_x509, decltype(&gshim_x509_free)> owned(
      gshim_x509_new(der.data(), der.size()), gshim_x509_free);
  if (owned) {
    gshim_x509_value *raw_der = nullptr, *raw_subject = nullptr, *raw_issuer = nullptr;
    const int der_status = gshim_x509_get(owned.get(), GSHIM_X509_RAW_DER, &raw_der);
    const int subject_status = gshim_x509_get(owned.get(), GSHIM_X509_SUBJECT_NAME_RAW, &raw_subject);
    const int issuer_status = gshim_x509_get(owned.get(), GSHIM_X509_ISSUER_NAME_RAW, &raw_issuer);
    std::unique_ptr<gshim_x509_value, decltype(&gshim_x509_value_free)> encoded(raw_der, gshim_x509_value_free);
    std::unique_ptr<gshim_x509_value, decltype(&gshim_x509_value_free)> subject(raw_subject, gshim_x509_value_free);
    std::unique_ptr<gshim_x509_value, decltype(&gshim_x509_value_free)> issuer(raw_issuer, gshim_x509_value_free);
    if (der_status == GSHIM_X509_PRESENT && subject_status == GSHIM_X509_PRESENT && issuer_status == GSHIM_X509_PRESENT) {
      size_t encoded_length = 0, subject_length = 0, issuer_length = 0;
      const uint8_t* encoded_data = gshim_x509_value_data(encoded.get(), &encoded_length);
      const uint8_t* subject_data = gshim_x509_value_data(subject.get(), &subject_length);
      const uint8_t* issuer_data = gshim_x509_value_data(issuer.get(), &issuer_length);
      if (encoded_length == der.size() && std::memcmp(encoded_data, der.data(), der.size()) == 0 &&
          subject_length == issuer_length && std::memcmp(subject_data, issuer_data, subject_length) == 0) {
        return chain.size() == 1 ? X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
                                 : X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN;
      }
    }
  }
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
