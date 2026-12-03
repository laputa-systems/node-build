#ifndef NODE_BUILD_TLS_TRUST_STATE_H_
#define NODE_BUILD_TLS_TRUST_STATE_H_

#include <algorithm>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace node_rustls {

enum class CertificateTrust { kUnrestricted, kAuxiliaryRestrictions };

class ContextTrust {
 public:
  void AddCertificate(std::string pem, CertificateTrust trust) {
    auto existing = std::find_if(certificates_.begin(), certificates_.end(),
                                 [&](const Certificate& cert) { return cert.pem == pem; });
    if (existing == certificates_.end()) {
      certificates_.push_back({std::move(pem), trust});
    } else if (trust == CertificateTrust::kAuxiliaryRestrictions) {
      existing->trust = trust;
    }
  }

  void SetDefaultCrls(std::optional<std::vector<std::string>> crls) {
    default_crls_ = std::move(crls);
  }
  void AddCrl(std::string pem) {
    if (!default_crls_) {
      FailEncoding();
      return;
    }
    if (crls_.empty()) crls_ = std::move(*default_crls_);
    if (std::find(crls_.begin(), crls_.end(), pem) == crls_.end())
      crls_.push_back(std::move(pem));
  }
  void SetOpenSslPaths(std::string directories) { openssl_directories_ = std::move(directories); }
  void FailEncoding() { encoding_failed_ = true; }
  const std::optional<std::string>& openssl_directories() const { return openssl_directories_; }
  bool encoding_failed() const { return encoding_failed_; }
  bool has_crls() const { return !crls_.empty(); }
  const std::vector<std::string>& crls() const { return crls_; }
  bool has_auxiliary_restrictions() const {
    return std::any_of(certificates_.begin(), certificates_.end(), [](const Certificate& cert) {
      return cert.trust == CertificateTrust::kAuxiliaryRestrictions;
    });
  }
  std::vector<std::string_view> certificates() const {
    std::vector<std::string_view> result;
    result.reserve(certificates_.size());
    for (const Certificate& cert : certificates_) result.push_back(cert.pem);
    return result;
  }

 private:
  struct Certificate {
    std::string pem;
    CertificateTrust trust;
  };
  std::vector<Certificate> certificates_;
  std::optional<std::vector<std::string>> default_crls_{std::in_place};
  std::vector<std::string> crls_;
  std::optional<std::string> openssl_directories_;
  bool encoding_failed_ = false;
};

}

#endif
