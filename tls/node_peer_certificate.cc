#include "crypto/rustls/node_peer_certificate.h"

#include "crypto/crypto_x509.h"
#include "env-inl.h"
#include "graviola_shim.h"
#include "ncrypto.h"
#include "util-inl.h"

#include <cstring>
#include <ctime>
#include <limits>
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
    bool detailed,
    const std::vector<std::string>& roots) {
  if (chain.empty()) return v8::Undefined(env->isolate());
  using OwnedCertificate = std::unique_ptr<gshim_x509, decltype(&gshim_x509_free)>;
  std::vector<OwnedCertificate> candidates;
  std::vector<std::vector<uint8_t>> encoded;
  if (detailed) {
    for (const auto& der : chain) {
      encoded.emplace_back(der.begin(), der.end());
      candidates.emplace_back(gshim_x509_new(der.data(), der.size()), gshim_x509_free);
    }
    for (const auto& pem : roots) {
      OwnedCertificate cert(gshim_x509_new_trust(
          reinterpret_cast<const uint8_t*>(pem.data()), pem.size()), gshim_x509_free);
      if (!cert) continue;
      gshim_x509_value* raw = nullptr;
      if (gshim_x509_get(cert.get(), GSHIM_X509_RAW_DER, &raw) != GSHIM_X509_PRESENT)
        continue;
      std::unique_ptr<gshim_x509_value, decltype(&gshim_x509_value_free)> der(raw, gshim_x509_value_free);
      size_t length = 0;
      const uint8_t* data = gshim_x509_value_data(der.get(), &length);
      encoded.emplace_back(data, data + length);
      candidates.push_back(std::move(cert));
    }
  } else {
    encoded.emplace_back(chain[0].begin(), chain[0].end());
  }
  std::vector<size_t> order{0};
  bool self_issued = false;
  if (detailed && candidates[0]) {
    std::vector<bool> used(candidates.size(), false);
    used[0] = true;
    size_t current = 0;
    for (;;) {
      size_t next = candidates.size();
      for (size_t i = 1; i < chain.size(); i++) {
        if (!used[i] && candidates[i] &&
            gshim_x509_issued_by(candidates[current].get(), candidates[i].get()) == 1) {
          next = i;
          break;
        }
      }
      if (next == candidates.size()) {
        if (gshim_x509_issued_by(candidates[current].get(), candidates[current].get()) == 1) {
          self_issued = true;
          break;
        }
        int64_t best_expiration = std::numeric_limits<int64_t>::min();
        const int64_t now = std::time(nullptr);
        for (size_t i = chain.size(); i < candidates.size(); i++) {
          if (used[i] || !candidates[i] ||
              gshim_x509_likely_issued_by(candidates[current].get(), candidates[i].get()) != 1)
            continue;
          int64_t valid_from = 0;
          int64_t valid_to = 0;
          bool has_start = gshim_x509_time(candidates[i].get(), GSHIM_X509_VALID_FROM, &valid_from) == 1;
          bool has_end = gshim_x509_time(candidates[i].get(), GSHIM_X509_VALID_TO, &valid_to) == 1;
          if (has_start && has_end && valid_from <= now && now <= valid_to) {
            next = i;
            break;
          }
          if (next == candidates.size() || (has_end && valid_to > best_expiration)) {
            next = i;
            if (has_end) best_expiration = valid_to;
          }
        }
      }
      if (next == candidates.size()) break;
      used[next] = true;
      order.push_back(next);
      current = next;
    }
  }
  v8::Local<v8::Value> issuer;
  for (size_t i = order.size(); i > 0; i--) {
    const auto& der = encoded[order[i - 1]];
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
    if (i == order.size() && self_issued) issuer = value;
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
