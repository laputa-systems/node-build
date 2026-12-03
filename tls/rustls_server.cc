#include "rustls_server.h"

#include <algorithm>
#include <cstring>

#include "rustls_ffi.h"
#include "rustls_identity.h"
#include "trust_store.h"

namespace node_rustls {

namespace {

struct AcceptorInput {
  std::span<const uint8_t> bytes;
  size_t consumed = 0;
};

rustls_io_result ReadAcceptorInput(void* userdata, uint8_t* buffer, size_t length,
                                   size_t* out) noexcept {
  auto* input = static_cast<AcceptorInput*>(userdata);
  size_t count = std::min(length, input->bytes.size() - input->consumed);
  if (count != 0) std::memcpy(buffer, input->bytes.data() + input->consumed, count);
  input->consumed += count;
  *out = count;
  return 0;
}

rustls_io_result WriteAcceptedAlert(void* userdata, const uint8_t* buffer, size_t length,
                                    size_t* out) noexcept {
  auto* bytes = static_cast<std::vector<uint8_t>*>(userdata);
  bytes->insert(bytes->end(), buffer, buffer + length);
  *out = length;
  return 0;
}

bool CaptureAcceptedAlert(rustls_accepted_alert* alert, std::vector<uint8_t>* bytes) {
  if (alert == nullptr) return true;
  size_t count;
  rustls_io_result result;
  do {
    count = 0;
    result = rustls_accepted_alert_write_tls(alert, WriteAcceptedAlert, bytes, &count);
  } while (result == 0 && count != 0);
  rustls_accepted_alert_free(alert);
  return result == 0;
}

}

ServerAcceptor::ServerAcceptor() : acceptor_(rustls_acceptor_new()) {}

ServerAcceptor::~ServerAcceptor() {
  rustls_accepted_free(accepted_);
  rustls_acceptor_free(acceptor_);
}

bool ServerAcceptor::Receive(std::span<const uint8_t> input, size_t* consumed, Error* error) {
  AcceptorInput cursor{input};
  size_t count = 0;
  auto io = rustls_acceptor_read_tls(acceptor_, ReadAcceptorInput, &cursor, &count);
  *consumed = cursor.consumed;
  if (io != 0) {
    if (error) *error = ErrorFromRustls(RUSTLS_RESULT_IO);
    return false;
  }
  rustls_accepted_alert* alert = nullptr;
  auto result = rustls_acceptor_accept(acceptor_, &accepted_, &alert);
  if (result == RUSTLS_RESULT_OK || result == RUSTLS_RESULT_ACCEPTOR_NOT_READY) return true;
  bool captured = CaptureAcceptedAlert(alert, &alert_);
  if (error) *error = ErrorFromRustls(captured ? result : RUSTLS_RESULT_IO);
  return false;
}

std::string ServerAcceptor::ServerName() const {
  auto name = rustls_accepted_server_name(accepted_);
  return name.data ? std::string(name.data, name.len) : std::string();
}

bool ServerAcceptor::OffersTls13() const { return rustls_accepted_offers_tls13(accepted_); }

bool ServerAcceptor::RequestsOcsp() const { return rustls_accepted_requests_ocsp(accepted_); }

std::vector<std::string> ServerAcceptor::OfferedAlpn() const {
  std::vector<std::string> protocols;
  for (size_t i = 0;; i++) {
    auto protocol = rustls_accepted_alpn(accepted_, i);
    if (protocol.len == 0) break;
    protocols.emplace_back(reinterpret_cast<const char*>(protocol.data), protocol.len);
  }
  return protocols;
}

std::vector<uint8_t> ServerAcceptor::TakeAlert() { return std::move(alert_); }

std::unique_ptr<ServerContext> ServerContext::WithMaxSendFragment(size_t length, Error* error) const {
  const rustls_server_config* config = nullptr;
  auto result = rustls_server_config_clone_with_max_send_fragment(config_, length, &config);
  if (result != RUSTLS_RESULT_OK) {
    if (error) *error = ErrorFromRustls(result);
    return nullptr;
  }
  return std::unique_ptr<ServerContext>(new ServerContext(config));
}

ServerContext::~ServerContext() { rustls_server_config_free(config_); }

std::unique_ptr<ServerContext> ServerContext::Create(const ServerContextOptions& options,
                                                      Error* error) {
  std::vector<const rustls_certified_key*> keys;
  if (options.identity) keys.push_back(options.identity->get());
  for (const auto* identity : options.additional_identities) keys.push_back(identity->get());
  rustls_result result;
  std::vector<const rustls_certified_key*> stapled_keys;
  if (!options.ocsp_response.empty()) {
    rustls_slice_bytes response{reinterpret_cast<const uint8_t*>(options.ocsp_response.data()),
                                options.ocsp_response.size()};
    for (auto& key : keys) {
      const rustls_certified_key* stapled_key = nullptr;
      result = rustls_certified_key_clone_with_ocsp(key, &response, &stapled_key);
      if (result != RUSTLS_RESULT_OK) {
        for (const auto* stapled : stapled_keys) rustls_certified_key_free(stapled);
        if (error) *error = ErrorFromRustls(result);
        return nullptr;
      }
      key = stapled_key;
      stapled_keys.push_back(stapled_key);
    }
  }
  auto* builder = rustls_server_config_builder_new();
  if (options.protocol_versions != ProtocolVersions::kTls12And13 || options.cipher_suites || options.kx_groups) {
    rustls_server_config_builder_free(builder);
    const rustls_crypto_provider* provider = nullptr;
    uint32_t provider_result = ConfigureCryptoProvider(options.cipher_suites, options.kx_groups, &provider);
    if (provider_result != RUSTLS_RESULT_OK) {
      for (const auto* stapled : stapled_keys) rustls_certified_key_free(stapled);
      if (error) *error = ErrorFromRustls(provider_result);
      return nullptr;
    }
    auto versions = ProtocolVersionList(options.protocol_versions);
    builder = nullptr;
    result = rustls_server_config_builder_new_custom(provider, versions.data(), versions.size(), &builder);
    rustls_crypto_provider_free(provider);
    if (result != RUSTLS_RESULT_OK) {
      for (const auto* stapled : stapled_keys) rustls_certified_key_free(stapled);
      if (error) *error = ErrorFromRustls(result);
      return nullptr;
    }
  }
  result = rustls_server_config_builder_set_ignore_client_order(
      builder, options.prefer_server_cipher_order);
  const rustls_certified_key* empty_key = nullptr;
  if (result == RUSTLS_RESULT_OK)
    result = rustls_server_config_builder_set_certified_keys(
        builder, keys.empty() ? &empty_key : keys.data(), keys.size());
  for (const auto* stapled : stapled_keys) rustls_certified_key_free(stapled);
  if (result == RUSTLS_RESULT_OK)
    result = options.session_timeout_seconds
        ? rustls_server_config_builder_set_ticket_timeout(builder, *options.session_timeout_seconds)
        : rustls_server_config_builder_disable_resumption(builder);
  if (result == RUSTLS_RESULT_OK && options.client_authentication) {
    const auto& authentication = *options.client_authentication;
    if (!authentication.crls.empty() && authentication.crl_directory != nullptr)
      result = rustls_server_config_builder_set_crl_directory(builder, authentication.crl_directory);
    if (authentication.roots.empty() && !authentication.crls.empty()) {
      rustls_server_config_builder_free(builder);
      if (error) *error = ErrorFromRustls(RUSTLS_RESULT_CERT_UNKNOWN_ISSUER);
      return nullptr;
    }
    if (authentication.requirement == ClientCertificateRequirement::kRecord)
      rustls_server_config_builder_record_client_verdict(builder, authentication.roots.empty());
    if (authentication.requirement == ClientCertificateRequirement::kRequired && authentication.roots.empty())
      rustls_server_config_builder_reject_empty_client_roots(builder);
    for (const std::string& pem : authentication.roots.intermediate_pem()) {
      if (result != RUSTLS_RESULT_OK) break;
      result = rustls_server_config_builder_add_trust_intermediates(
          builder, reinterpret_cast<const uint8_t*>(pem.data()), pem.size());
    }
    for (const std::string& pem : authentication.roots.direct_trust_pem()) {
      if (result != RUSTLS_RESULT_OK) break;
      result = rustls_server_config_builder_add_direct_trust_anchors(
          builder, reinterpret_cast<const uint8_t*>(pem.data()), pem.size(),
          authentication.roots.allow_partial_chain());
      if (result != RUSTLS_RESULT_OK) break;
    }
    for (std::string_view crl : authentication.crls) {
      if (result != RUSTLS_RESULT_OK) break;
      result = rustls_server_config_builder_add_direct_trust_crls(
          builder, reinterpret_cast<const uint8_t*>(crl.data()), crl.size());
    }
    if (result == RUSTLS_RESULT_OK && !authentication.roots.empty()) {
      auto* verifier_builder = rustls_web_pki_client_cert_verifier_builder_new(
          authentication.roots.get());
      if (!authentication.crls.empty() && authentication.crl_directory != nullptr)
        result = rustls_web_pki_client_cert_verifier_builder_set_crl_directory(
            verifier_builder, authentication.crl_directory);
      for (auto crl : authentication.crls) {
        if (result != RUSTLS_RESULT_OK) break;
        result = rustls_web_pki_client_cert_verifier_builder_add_crl(
            verifier_builder, reinterpret_cast<const uint8_t*>(crl.data()), crl.size());
        if (result != RUSTLS_RESULT_OK) break;
      }
      if (result == RUSTLS_RESULT_OK && !authentication.crls.empty())
        result = rustls_web_pki_client_cert_verifier_enforce_revocation_expiry(verifier_builder);
      if (result == RUSTLS_RESULT_OK && authentication.requirement != ClientCertificateRequirement::kRequired)
        result = rustls_web_pki_client_cert_verifier_builder_allow_unauthenticated(verifier_builder);
      rustls_client_cert_verifier* verifier = nullptr;
      if (result == RUSTLS_RESULT_OK)
        result = rustls_web_pki_client_cert_verifier_builder_build(verifier_builder, &verifier);
      rustls_web_pki_client_cert_verifier_builder_free(verifier_builder);
      if (result == RUSTLS_RESULT_OK) {
        rustls_server_config_builder_set_client_verifier(builder, verifier);
        rustls_client_cert_verifier_free(verifier);
      }
    } else if (result == RUSTLS_RESULT_OK && authentication.requirement == ClientCertificateRequirement::kOptional) {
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
  if (options.signature_schemes) {
    const rustls_server_config* restricted = nullptr;
    result = rustls_server_config_clone_with_signature_schemes(
        config, options.signature_schemes->data(), options.signature_schemes->size(), &restricted);
    rustls_server_config_free(config);
    if (result != RUSTLS_RESULT_OK) {
      if (error) *error = ErrorFromRustls(result);
      return nullptr;
    }
    config = restricted;
  }
  if (!options.cert_compression.empty()) {
    const rustls_server_config* restricted = nullptr;
    result = rustls_server_config_clone_with_cert_compression(
        config, options.cert_compression.data(), options.cert_compression.size(), &restricted);
    rustls_server_config_free(config);
    if (result != RUSTLS_RESULT_OK) {
      if (error) *error = ErrorFromRustls(result);
      return nullptr;
    }
    config = restricted;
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

std::unique_ptr<ServerSession> ServerSession::CreateAccepted(
    ServerAcceptor& acceptor, const ServerContext& context, Error* error,
    bool (*callback)(void*, bool, const rustls_certified_key*, const rustls_server_config**, const rustls_certified_key**),
    void* userdata) {
  auto session = std::unique_ptr<ServerSession>(new ServerSession(nullptr));
  rustls_accepted_alert* alert = nullptr;
  auto result = session->AcceptServerConnection(acceptor.accepted_, context.config(), &alert, callback, userdata);
  if (result != RUSTLS_RESULT_OK) {
    bool captured = CaptureAcceptedAlert(alert, &acceptor.alert_);
    if (error) *error = ErrorFromRustls(captured ? result : RUSTLS_RESULT_IO);
    return nullptr;
  }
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
