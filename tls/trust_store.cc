#include "trust_store.h"

#include <cstdint>
#include <string>

#include "rustls_ffi.h"

namespace node_rustls {

TrustStore::~TrustStore() { rustls_root_cert_store_free(store_); }

std::unique_ptr<TrustStore> TrustStore::Build(const TrustSources& sources,
                                              Error* error) {
  auto* builder = rustls_root_cert_store_builder_new();
  rustls_result result = RUSTLS_RESULT_OK;
  bool empty = true;
  std::vector<std::string> direct_trust_pem;
  std::vector<std::string> intermediate_pem;
  auto add = [&](const std::vector<std::string_view>& certs) {
    for (std::string_view pem : certs) {
      if (pem.empty()) continue;
      result = rustls_root_cert_store_builder_add_pem(
          builder, reinterpret_cast<const uint8_t*>(pem.data()), pem.size(), true);
      if (result != RUSTLS_RESULT_OK) return;
      empty = false;
      direct_trust_pem.emplace_back(pem);
    }
  };
  if (sources.context_ca) {
    add(*sources.context_ca);
  } else if (sources.user_default_ca) {
    add(*sources.user_default_ca);
  } else {
    if (sources.default_source == DefaultCaSource::kOpenSslPaths) {
      add(sources.openssl_paths);
    } else {
      add(sources.bundled);
      if (result == RUSTLS_RESULT_OK &&
          sources.default_source == DefaultCaSource::kBundledAndSystem)
        add(sources.system);
    }
    if (result == RUSTLS_RESULT_OK) add(sources.extra);
  }
  for (auto pem : sources.intermediates) {
    intermediate_pem.emplace_back(pem);
    direct_trust_pem.emplace_back(pem);
  }
  const rustls_root_cert_store* store = nullptr;
  if (result == RUSTLS_RESULT_OK)
    result = rustls_root_cert_store_builder_build(builder, &store);
  rustls_root_cert_store_builder_free(builder);
  if (result != RUSTLS_RESULT_OK) {
    if (error != nullptr) {
      char buffer[512];
      size_t length = 0;
      rustls_error(result, buffer, sizeof(buffer), &length);
      error->code = result;
      error->message = std::string(buffer, length);
      error->certificate_error = rustls_result_is_cert_error(result);
    }
    return nullptr;
  }
  return std::unique_ptr<TrustStore>(new TrustStore(store, empty, sources.allow_partial_chain, std::move(direct_trust_pem), std::move(intermediate_pem)));
}

}
