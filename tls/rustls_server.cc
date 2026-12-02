#include "rustls_server.h"

#include "rustls_ffi.h"
#include "rustls_identity.h"
#include "trust_store.h"

namespace node_rustls {

ServerContext::~ServerContext() { rustls_server_config_free(config_); }

std::unique_ptr<ServerContext> ServerContext::Create(const ServerContextOptions& options,
                                                      Error* error) {
  auto identity = CertifiedIdentity::Create({options.certificate_pem, options.private_key_pem}, error);
  if (!identity) return nullptr;
  const rustls_certified_key* key = identity->get();
  rustls_result result;
  auto* builder = rustls_server_config_builder_new();
  if (options.protocol_versions != ProtocolVersions::kTls12And13 || options.cipher_suites) {
    rustls_server_config_builder_free(builder);
    const rustls_crypto_provider* provider = nullptr;
    uint32_t provider_result = ConfigureCryptoProvider(options.cipher_suites, &provider);
    if (provider_result != RUSTLS_RESULT_OK) {
      if (error) *error = ErrorFromRustls(provider_result);
      return nullptr;
    }
    auto versions = ProtocolVersionList(options.protocol_versions);
    builder = nullptr;
    result = rustls_server_config_builder_new_custom(provider, versions.data(), versions.size(), &builder);
    rustls_crypto_provider_free(provider);
    if (result != RUSTLS_RESULT_OK) {
      if (error) *error = ErrorFromRustls(result);
      return nullptr;
    }
  }
  result = rustls_server_config_builder_set_certified_keys(builder, &key, 1);
  if (result == RUSTLS_RESULT_OK && options.client_authentication) {
    const auto& authentication = *options.client_authentication;
    if (authentication.requirement == ClientCertificateRequirement::kRecord)
      rustls_server_config_builder_record_client_verdict(builder, authentication.roots.empty());
    if (!authentication.roots.empty()) {
      auto* verifier_builder = rustls_web_pki_client_cert_verifier_builder_new(
          authentication.roots.get());
      if (authentication.requirement != ClientCertificateRequirement::kRequired)
        result = rustls_web_pki_client_cert_verifier_builder_allow_unauthenticated(verifier_builder);
      rustls_client_cert_verifier* verifier = nullptr;
      if (result == RUSTLS_RESULT_OK)
        result = rustls_web_pki_client_cert_verifier_builder_build(verifier_builder, &verifier);
      rustls_web_pki_client_cert_verifier_builder_free(verifier_builder);
      if (result == RUSTLS_RESULT_OK) {
        rustls_server_config_builder_set_client_verifier(builder, verifier);
        rustls_client_cert_verifier_free(verifier);
      }
    } else if (authentication.requirement != ClientCertificateRequirement::kRecord) {
      result = RUSTLS_RESULT_CERT_UNKNOWN_ISSUER;
    }
  }
  if (result == RUSTLS_RESULT_OK && options.key_logging == KeyLogging::kEnabled)
    result = rustls_server_config_builder_set_key_log(builder, RecordRustlsKeyLog, nullptr);
  if (result == RUSTLS_RESULT_OK && !options.alpn_protocols.empty()) {
    std::vector<rustls_slice_bytes> protocols;
    for (const auto& protocol : options.alpn_protocols)
      protocols.push_back({reinterpret_cast<const uint8_t*>(protocol.data()), protocol.size()});
    result = rustls_server_config_builder_set_alpn_protocols(builder, protocols.data(),
                                                             protocols.size());
  }
  if (result != RUSTLS_RESULT_OK) {
    rustls_server_config_builder_free(builder);
    if (error) *error = ErrorFromRustls(result);
    return nullptr;
  }
  const rustls_server_config* config = nullptr;
  result = rustls_server_config_builder_build(builder, &config);
  if (result != RUSTLS_RESULT_OK) {
    if (error) *error = ErrorFromRustls(result);
    return nullptr;
  }
  return std::unique_ptr<ServerContext>(new ServerContext(config));
}

std::unique_ptr<ServerSession> ServerSession::Create(const ServerContext& context,
                                                      Error* error) {
  rustls_connection* connection = nullptr;
  rustls_result result = rustls_server_connection_new(context.config(), &connection);
  if (result != RUSTLS_RESULT_OK) {
    if (error) *error = ErrorFromRustls(result);
    return nullptr;
  }
  auto session = std::unique_ptr<ServerSession>(new ServerSession(connection));
  session->DrainEncrypted();
  return session;
}

std::optional<Error> ServerSession::ClientCertificateError() const {
  const auto result = rustls_connection_get_client_cert_verdict(connection_);
  if (result == RUSTLS_RESULT_OK) return std::nullopt;
  return ErrorFromRustls(result);
}

std::string ServerSession::ServerName() const {
  rustls_str name = rustls_server_connection_get_server_name(connection_);
  return name.data ? std::string(name.data, name.len) : std::string();
}

}
