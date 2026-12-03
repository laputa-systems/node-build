#ifndef NODE_BUILD_TLS_TRUST_STORE_H_
#define NODE_BUILD_TLS_TRUST_STORE_H_

#include <memory>
#include <optional>
#include <string_view>
#include <vector>

#include "rustls_client.h"

struct rustls_root_cert_store;

namespace node_rustls {

enum class DefaultCaSource { kBundled, kBundledAndSystem, kOpenSslPaths };

struct TrustSources {
  std::optional<std::vector<std::string_view>> context_ca;
  std::vector<std::string_view> intermediates;
  std::optional<std::vector<std::string_view>> user_default_ca;
  DefaultCaSource default_source = DefaultCaSource::kBundled;
  std::vector<std::string_view> bundled;
  std::vector<std::string_view> system;
  std::vector<std::string_view> openssl_paths;
  std::vector<std::string_view> extra;
};

class TrustStore {
 public:
  static std::unique_ptr<TrustStore> Build(const TrustSources& sources,
                                           Error* error);
  ~TrustStore();
  TrustStore(const TrustStore&) = delete;
  TrustStore& operator=(const TrustStore&) = delete;
  const rustls_root_cert_store* get() const { return store_; }
  bool empty() const { return empty_; }
  const std::vector<std::string>& direct_trust_pem() const { return direct_trust_pem_; }
  const std::vector<std::string>& intermediate_pem() const { return intermediate_pem_; }

 private:
  TrustStore(const rustls_root_cert_store* store, bool empty,
             std::vector<std::string> direct_trust_pem, std::vector<std::string> intermediate_pem)
      : store_(store), empty_(empty), direct_trust_pem_(std::move(direct_trust_pem)),
        intermediate_pem_(std::move(intermediate_pem)) {}
  const rustls_root_cert_store* store_;
  bool empty_;
  std::vector<std::string> direct_trust_pem_;
  std::vector<std::string> intermediate_pem_;
};

}

#endif
