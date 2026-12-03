#include "rustls_client.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <utility>

#include "rustls_ffi.h"
#include "trust_store.h"
#include "rustls_identity.h"

namespace node_rustls {

namespace {

std::string ErrorText(uint32_t code) {
  char buffer[512];
  size_t length = 0;
  rustls_error(code, buffer, sizeof(buffer), &length);
  return std::string(buffer, length);
}

void SetError(Error* error, uint32_t code) {
  if (error == nullptr) return;
  *error = ErrorFromRustls(code);
}

std::optional<Error> CheckError(uint32_t code) {
  if (code == RUSTLS_RESULT_OK) return std::nullopt;
  return ErrorFromRustls(code);
}

uint32_t RejectUntrustedRoot(void*, const rustls_verify_server_cert_params*) {
  return RUSTLS_RESULT_CERT_UNKNOWN_ISSUER;
}

thread_local SessionCore* active_key_log_session = nullptr;

class KeyLogScope {
 public:
  explicit KeyLogScope(SessionCore* session) : previous_(active_key_log_session) {
    active_key_log_session = session;
  }
  ~KeyLogScope() { active_key_log_session = previous_; }

 private:
  SessionCore* previous_;
};

struct Cursor {
  const uint8_t* data;
  size_t length;
  size_t consumed;
};

rustls_io_result ReadFromCursor(void* userdata,
                                uint8_t* buffer,
                                size_t length,
                                size_t* out) noexcept {
  auto* cursor = static_cast<Cursor*>(userdata);
  size_t count = std::min(length, cursor->length - cursor->consumed);
  std::memcpy(buffer, cursor->data + cursor->consumed, count);
  cursor->consumed += count;
  *out = count;
  return 0;
}

rustls_io_result ReadEof(void*, uint8_t*, size_t, size_t* out) noexcept {
  *out = 0;
  return 0;
}

rustls_io_result AppendChunk(void* userdata,
                             const uint8_t* buffer,
                             size_t length,
                             size_t* out) noexcept {
  auto* chunks = static_cast<std::deque<std::vector<uint8_t>>*>(userdata);
  chunks->emplace_back(buffer, buffer + length);
  *out = length;
  return 0;
}

}  // namespace

void RecordRustlsKeyLog(rustls_str label, const uint8_t* client_random,
                        size_t client_random_len, const uint8_t* secret, size_t secret_len) {
  if (!active_key_log_session) return;
  static constexpr char hex[] = "0123456789abcdef";
  std::string line(label.data, label.len);
  line.reserve(label.len + 3 + 2 * (client_random_len + secret_len));
  auto append = [&](const uint8_t* data, size_t length) {
    line.push_back(' ');
    for (size_t i = 0; i < length; i++) {
      line.push_back(hex[data[i] >> 4]);
      line.push_back(hex[data[i] & 0xf]);
    }
  };
  append(client_random, client_random_len);
  append(secret, secret_len);
  line.push_back('\n');
  active_key_log_session->RecordKeyLog(std::move(line));
}

Error ErrorFromRustls(uint32_t code) {
  return Error{code, ErrorText(code), rustls_result_is_cert_error(code)};
}

uint32_t ConfigureCryptoProvider(const std::optional<std::vector<uint16_t>>& ciphers,
                                 const std::optional<std::vector<uint16_t>>& groups,
                                 const rustls_crypto_provider** out) {
  const rustls_crypto_provider* provider = rustls_crypto_provider_default();
  if (!provider) return RUSTLS_RESULT_NO_DEFAULT_CRYPTO_PROVIDER;
  if (!ciphers && !groups) {
    *out = provider;
    return RUSTLS_RESULT_OK;
  }
  std::vector<const rustls_supported_ciphersuite*> suites;
  if (ciphers) {
    for (uint16_t wanted : *ciphers) {
      for (size_t i = 0; i < rustls_crypto_provider_ciphersuites_len(provider); i++) {
        const auto* suite = rustls_crypto_provider_ciphersuites_get(provider, i);
        if (rustls_supported_ciphersuite_get_suite(suite) == wanted) {
          suites.push_back(suite);
          break;
        }
      }
    }
  }
  if (ciphers && suites.empty()) {
    rustls_crypto_provider_free(provider);
    return RUSTLS_RESULT_INVALID_PARAMETER;
  }
  auto* builder = rustls_crypto_provider_builder_new_with_base(provider);
  rustls_result result = RUSTLS_RESULT_OK;
  if (ciphers) result = rustls_crypto_provider_builder_set_cipher_suites(
      builder, suites.data(), suites.size());
  if (result == RUSTLS_RESULT_OK && groups)
    result = rustls_crypto_provider_builder_set_kx_groups(builder, groups->data(), groups->size());
  if (result == RUSTLS_RESULT_OK)
    result = rustls_crypto_provider_builder_build(builder, out);
  rustls_crypto_provider_builder_free(builder);
  rustls_crypto_provider_free(provider);
  return result;
}

std::vector<uint16_t> ProtocolVersionList(ProtocolVersions versions) {
  if (versions == ProtocolVersions::kTls12) return {RUSTLS_TLS_VERSION_TLSV1_2};
  if (versions == ProtocolVersions::kTls13) return {RUSTLS_TLS_VERSION_TLSV1_3};
  return {RUSTLS_TLS_VERSION_TLSV1_3, RUSTLS_TLS_VERSION_TLSV1_2};
}

ClientContext::ClientContext(const rustls_client_config* config,
                             ServerVerification server_verification,
                             ProtocolVersions protocol_versions)
    : config_(config), server_verification_(server_verification),
      protocol_versions_(protocol_versions) {}

ClientContext::~ClientContext() { rustls_client_config_free(config_); }

std::unique_ptr<ClientContext> ClientContext::Create(
    const ClientContextOptions& options, Error* error) {
  rustls_client_config_builder* builder = rustls_client_config_builder_new();
  rustls_result result;
  if (options.protocol_versions != ProtocolVersions::kTls12And13 || options.cipher_suites || options.kx_groups) {
    rustls_client_config_builder_free(builder);
    const rustls_crypto_provider* provider = nullptr;
    uint32_t provider_result = ConfigureCryptoProvider(options.cipher_suites, options.kx_groups, &provider);
    if (provider_result != RUSTLS_RESULT_OK) {
      SetError(error, provider_result);
      return nullptr;
    }
    auto versions = ProtocolVersionList(options.protocol_versions);
    builder = nullptr;
    result = rustls_client_config_builder_new_custom(provider, versions.data(), versions.size(), &builder);
    rustls_crypto_provider_free(provider);
    if (result != RUSTLS_RESULT_OK) {
      SetError(error, result);
      return nullptr;
    }
  }
  if (options.trusted_roots.empty() && !options.crls.empty()) {
    rustls_client_config_builder_free(builder);
    SetError(error, RUSTLS_RESULT_CERT_UNKNOWN_ISSUER);
    return nullptr;
  }
  if (options.trusted_roots.empty()) {
    result = rustls_client_config_builder_dangerous_set_certificate_verifier(
        builder, RejectUntrustedRoot);
    if (result != RUSTLS_RESULT_OK) {
      rustls_client_config_builder_free(builder);
      SetError(error, result);
      return nullptr;
    }
  } else {
    rustls_web_pki_server_cert_verifier_builder* verifier_builder =
        rustls_web_pki_server_cert_verifier_builder_new(options.trusted_roots.get());
    rustls_server_cert_verifier* verifier = nullptr;
    result = RUSTLS_RESULT_OK;
    if (!options.crls.empty() && options.crl_directory != nullptr)
      result = rustls_web_pki_server_cert_verifier_builder_set_crl_directory(
          verifier_builder, options.crl_directory);
    for (auto crl : options.crls) {
      if (result != RUSTLS_RESULT_OK) break;
      result = rustls_web_pki_server_cert_verifier_builder_add_crl(
          verifier_builder, reinterpret_cast<const uint8_t*>(crl.data()), crl.size());
      if (result != RUSTLS_RESULT_OK) break;
    }
    if (result == RUSTLS_RESULT_OK && !options.crls.empty())
      result = rustls_web_pki_server_cert_verifier_enforce_revocation_expiry(verifier_builder);
    if (result == RUSTLS_RESULT_OK)
      result = rustls_web_pki_server_cert_verifier_builder_build(verifier_builder, &verifier);
    rustls_web_pki_server_cert_verifier_builder_free(verifier_builder);
    if (result != RUSTLS_RESULT_OK) {
      rustls_client_config_builder_free(builder);
      SetError(error, result);
      return nullptr;
    }
    rustls_client_config_builder_set_server_verifier(builder, verifier);
    rustls_server_cert_verifier_free(verifier);
  }
  if (!options.crls.empty() && options.crl_directory != nullptr) {
    result = rustls_client_config_builder_set_crl_directory(builder, options.crl_directory);
    if (result != RUSTLS_RESULT_OK) {
      rustls_client_config_builder_free(builder);
      SetError(error, result);
      return nullptr;
    }
  }
  for (const std::string& pem : options.trusted_roots.intermediate_pem()) {
    result = rustls_client_config_builder_add_trust_intermediates(
        builder, reinterpret_cast<const uint8_t*>(pem.data()), pem.size());
    if (result != RUSTLS_RESULT_OK) {
      rustls_client_config_builder_free(builder);
      SetError(error, result);
      return nullptr;
    }
  }
  for (const std::string& pem : options.trusted_roots.direct_trust_pem()) {
    result = rustls_client_config_builder_add_direct_trust_anchors(
        builder, reinterpret_cast<const uint8_t*>(pem.data()), pem.size(),
        options.trusted_roots.allow_partial_chain());
    if (result != RUSTLS_RESULT_OK) {
      rustls_client_config_builder_free(builder);
      SetError(error, result);
      return nullptr;
    }
  }
  for (std::string_view crl : options.crls) {
    result = rustls_client_config_builder_add_direct_trust_crls(
        builder, reinterpret_cast<const uint8_t*>(crl.data()), crl.size());
    if (result != RUSTLS_RESULT_OK) {
      rustls_client_config_builder_free(builder);
      SetError(error, result);
      return nullptr;
    }
  }
  if (options.identity) {
    const rustls_certified_key* key = options.identity->get();
    result = rustls_client_config_builder_set_certified_key(builder, &key, 1);
    if (result != RUSTLS_RESULT_OK) {
      rustls_client_config_builder_free(builder);
      SetError(error, result);
      return nullptr;
    }
  }
  if (options.key_logging == KeyLogging::kEnabled) {
    result = rustls_client_config_builder_set_key_log(builder, RecordRustlsKeyLog, nullptr);
    if (result != RUSTLS_RESULT_OK) {
      rustls_client_config_builder_free(builder);
      SetError(error, result);
      return nullptr;
    }
  }
  result = rustls_client_config_builder_set_max_send_fragment(builder, options.max_send_fragment);
  if (result != RUSTLS_RESULT_OK) {
    rustls_client_config_builder_free(builder);
    SetError(error, result);
    return nullptr;
  }
  rustls_client_config_builder_set_enable_sni(
      builder, options.server_name_indication == ServerNameIndication::kSend);
  rustls_client_config_builder_set_request_ocsp(builder, options.request_ocsp);
  rustls_client_config_builder_set_record_server_cert_verdict(
      builder, options.server_verification == ServerVerification::kRecord);
  const rustls_client_config* config = nullptr;
  result = rustls_client_config_builder_build(builder, &config);
  if (result != RUSTLS_RESULT_OK) {
    SetError(error, result);
    return nullptr;
  }
  if (options.signature_schemes) {
    const rustls_client_config* restricted = nullptr;
    result = rustls_client_config_clone_with_signature_schemes(
        config, options.signature_schemes->data(), options.signature_schemes->size(), &restricted);
    rustls_client_config_free(config);
    if (result != RUSTLS_RESULT_OK) {
      SetError(error, result);
      return nullptr;
    }
    config = restricted;
  }
  {
    const rustls_client_config* restricted = nullptr;
    const uint16_t default_id = 0;
    const uint16_t* ids = options.cert_compression.empty() ? &default_id : options.cert_compression.data();
    result = rustls_client_config_clone_with_cert_compression(
        config, ids, options.cert_compression.size(), &restricted);
    rustls_client_config_free(config);
    if (result != RUSTLS_RESULT_OK) {
      SetError(error, result);
      return nullptr;
    }
    config = restricted;
  }
  return std::unique_ptr<ClientContext>(
      new ClientContext(config, options.server_verification, options.protocol_versions));
}

SessionCore::SessionCore(rustls_connection* connection,
                         ServerVerification server_verification,
                         SessionRole role)
    : connection_(connection), server_verification_(server_verification), role_(role) {}

std::optional<std::vector<uint8_t>> SessionCore::OcspResponse() const {
  rustls_slice_bytes response{};
  if (rustls_connection_get_ocsp_response(connection_, &response) != RUSTLS_RESULT_OK)
    return std::nullopt;
  return std::vector<uint8_t>(response.data, response.data + response.len);
}

bool SessionCore::SetMaxSendFragment(size_t length) {
  return rustls_connection_set_max_send_fragment(connection_, length) == RUSTLS_RESULT_OK;
}

SessionCore::~SessionCore() {
  for (auto& line : key_log_) {
    volatile char* data = line.data();
    for (size_t i = 0; i < line.size(); i++) data[i] = 0;
  }
  rustls_connection_free(connection_);
}

ClientSession::ClientSession(rustls_connection* connection,
                             ServerVerification server_verification)
    : SessionCore(connection, server_verification, SessionRole::kClient) {}

std::unique_ptr<ClientSession> ClientSession::Create(
    const ClientContext& context,
    const ClientSessionOptions& options,
    Error* error) {
  if (options.server_name.find('\0') != std::string::npos) {
    SetError(error, RUSTLS_RESULT_INVALID_DNS_NAME_ERROR);
    return nullptr;
  }
  rustls_connection* connection = nullptr;
  rustls_result result;
  if (options.alpn_protocols.empty()) {
    result = rustls_client_connection_new(
        context.config(), options.server_name.c_str(), &connection);
  } else {
    std::vector<rustls_slice_bytes> protocols;
    protocols.reserve(options.alpn_protocols.size());
    for (const std::string& protocol : options.alpn_protocols) {
      protocols.push_back(
          {reinterpret_cast<const uint8_t*>(protocol.data()), protocol.size()});
    }
    result = rustls_client_connection_new_alpn(context.config(),
                                               options.server_name.c_str(),
                                               protocols.data(),
                                               protocols.size(),
                                               &connection);
  }
  if (result != RUSTLS_RESULT_OK) {
    SetError(error, result);
    return nullptr;
  }
  std::unique_ptr<ClientSession> session(
      new ClientSession(connection, context.server_verification()));
  session->DrainEncrypted();
  return session;
}

bool SessionCore::ReceiveEncrypted(const uint8_t* data, size_t length) {
  if (failed_) return false;
  if (eof_received_ || length == 0) return true;
  incoming_.insert(incoming_.end(), data, data + length);
  Pump();
  return !failed_;
}

void SessionCore::ReceiveEof() {
  if (eof_received_) return;
  eof_received_ = true;
  Pump();
}

bool SessionCore::Pump() {
  bool progress = false;
  size_t consumed = 0;
  while (!failed_ && consumed < incoming_.size()) {
    Cursor cursor{incoming_.data() + consumed, incoming_.size() - consumed, 0};
    size_t count = 0;
    if (rustls_connection_read_tls(
            connection_, ReadFromCursor, &cursor, &count) != 0) {
      break;
    }
    if (count == 0) {
      consumed = incoming_.size();
      break;
    }
    consumed += count;
    progress = true;
    if (!Process()) break;
  }
  incoming_.erase(incoming_.begin(), incoming_.begin() + consumed);
  if (!failed_ && eof_received_ && !eof_delivered_ && incoming_.empty()) {
    size_t count = 0;
    if (rustls_connection_read_tls(connection_, ReadEof, nullptr, &count) == 0) {
      eof_delivered_ = true;
      progress = true;
      Process();
    }
  }
  return progress;
}

uint32_t SessionCore::AcceptServerConnection(rustls_accepted* accepted,
                                                const rustls_server_config* config,
                                                rustls_accepted_alert** alert,
                                                bool (*callback)(void*, bool, const rustls_certified_key*, const rustls_server_config**, const rustls_certified_key**),
                                                void* userdata) {
  KeyLogScope key_log_scope(this);
  if (callback)
    return rustls_accepted_into_connection_with_tls12_callback(
        accepted, config, callback, userdata, &connection_, alert);
  return rustls_accepted_into_connection(accepted, config, &connection_, alert);
}

bool SessionCore::Process() {
  KeyLogScope key_log_scope(this);
  rustls_result result = rustls_connection_process_new_packets(connection_);
  DrainEncrypted();
  if (result != RUSTLS_RESULT_OK) {
    Fail(result);
    return false;
  }
  if (!handshake_done_ && !rustls_connection_is_handshaking(connection_)) {
    handshake_done_ = true;
    const char* marker = std::getenv("GRAVIOLA_SHIM_MARKER");
    if (marker != nullptr && marker[0] != '\0') {
      std::ofstream output(marker, std::ios::app);
      output << (role_ == SessionRole::kClient ? "rustls-client-handshake\n"
                                               : "rustls-server-handshake\n");
    }
  }
  return true;
}

void SessionCore::DrainEncrypted() {
  while (rustls_connection_wants_write(connection_)) {
    size_t before = outgoing_.size();
    size_t count = 0;
    if (rustls_connection_write_tls(
            connection_, AppendChunk, &outgoing_, &count) != 0 ||
        count == 0) {
      outgoing_.resize(before);
      break;
    }
    outgoing_size_ += count;
  }
}

size_t SessionCore::PeekEncrypted(std::span<const uint8_t>* views,
                                    size_t count) const {
  size_t filled = 0;
  size_t offset = outgoing_offset_;
  for (const std::vector<uint8_t>& chunk : outgoing_) {
    if (filled == count) break;
    views[filled++] = std::span<const uint8_t>(chunk).subspan(offset);
    offset = 0;
  }
  return filled;
}

void SessionCore::ConsumeEncrypted(size_t length) {
  length = std::min(length, outgoing_size_);
  outgoing_size_ -= length;
  while (length > 0) {
    size_t available = outgoing_.front().size() - outgoing_offset_;
    if (length < available) {
      outgoing_offset_ += length;
      return;
    }
    length -= available;
    outgoing_.pop_front();
    outgoing_offset_ = 0;
  }
}

bool SessionCore::WritePlaintext(const uint8_t* data,
                                   size_t length,
                                   size_t* accepted) {
  *accepted = 0;
  if (failed_) return false;
  KeyLogScope key_log_scope(this);
  while (*accepted < length) {
    size_t count = 0;
    rustls_result result = rustls_connection_write(
        connection_, data + *accepted, length - *accepted, &count);
    if (result != RUSTLS_RESULT_OK) {
      Fail(result);
      return false;
    }
    DrainEncrypted();
    if (count == 0) break;
    *accepted += count;
  }
  return true;
}

ReadResult SessionCore::ReadPlaintext(uint8_t* buffer,
                                        size_t capacity,
                                        size_t* length) {
  *length = 0;
  if (capacity == 0) return failed_ ? ReadResult::kError : ReadResult::kWantRead;
  for (;;) {
    if (failed_) return ReadResult::kError;
    size_t count = 0;
    rustls_result result =
        rustls_connection_read(connection_, buffer, capacity, &count);
    if (result == RUSTLS_RESULT_OK) {
      if (count == 0) return ReadResult::kClosed;
      *length = count;
      return ReadResult::kData;
    }
    if (result == RUSTLS_RESULT_UNEXPECTED_EOF) return ReadResult::kTruncated;
    if (result != RUSTLS_RESULT_PLAINTEXT_EMPTY) {
      Fail(result);
      return ReadResult::kError;
    }
    if (!Pump()) {
      if (failed_) return ReadResult::kError;
      if (!incoming_.empty() || (eof_received_ && !eof_delivered_)) {
        Fail(RUSTLS_RESULT_IO);
        return ReadResult::kError;
      }
      return ReadResult::kWantRead;
    }
  }
}

std::vector<std::string> SessionCore::TakeKeyLog() {
  return std::exchange(key_log_, {});
}

std::optional<Error> SessionCore::ExportKeyingMaterial(
    std::span<uint8_t> output, std::string_view label,
    std::optional<std::span<const uint8_t>> context) const {
  const auto result = rustls_connection_export_keying_material(
      connection_, output.data(), output.size(),
      reinterpret_cast<const uint8_t*>(label.data()), label.size(),
      context ? context->data() : nullptr, context ? context->size() : 0,
      context.has_value());
  return CheckError(result);
}

void SessionCore::SendCloseNotify() {
  rustls_connection_send_close_notify(connection_);
  DrainEncrypted();
}

bool SessionCore::IsHandshaking() const {
  return rustls_connection_is_handshaking(connection_);
}

bool SessionCore::IsResumed() const {
  return rustls_connection_handshake_kind(connection_) == RUSTLS_HANDSHAKE_KIND_RESUMED;
}

bool SessionCore::TakeHandshakeDone() {
  if (!handshake_done_ || handshake_done_reported_) return false;
  handshake_done_reported_ = true;
  return true;
}

uint16_t SessionCore::ProtocolVersion() const {
  return rustls_connection_get_protocol_version(connection_);
}

std::vector<uint16_t> SessionCore::SharedSignatureSchemes() const {
  std::vector<uint16_t> schemes;
  for (size_t i = 0;; i++) {
    uint16_t scheme = rustls_connection_get_shared_signature_scheme(connection_, i);
    if (scheme == 0) return schemes;
    schemes.push_back(scheme);
  }
}

uint16_t SessionCore::CipherSuite() const {
  return rustls_connection_get_negotiated_ciphersuite(connection_);
}

std::string SessionCore::CipherSuiteName() const {
  rustls_str name =
      rustls_connection_get_negotiated_ciphersuite_name(connection_);
  return std::string(name.data, name.len);
}

std::string SessionCore::KeyExchangeGroupName() const {
  rustls_str group =
      rustls_connection_get_negotiated_key_exchange_group_name(connection_);
  return std::string(group.data, group.len);
}

std::string SessionCore::AlpnProtocol() const {
  const uint8_t* protocol = nullptr;
  size_t length = 0;
  rustls_connection_get_alpn_protocol(connection_, &protocol, &length);
  if (protocol == nullptr) return std::string();
  return std::string(reinterpret_cast<const char*>(protocol), length);
}

std::optional<CertificateVerdict> SessionCore::ServerCertVerdict() const {
  if (!handshake_done_) return std::nullopt;
  if (server_verification_ == ServerVerification::kEnforce)
    return CertificateVerdict{};
  rustls_result chain = RUSTLS_RESULT_OK;
  rustls_result name = RUSTLS_RESULT_OK;
  rustls_result result =
      rustls_connection_get_server_cert_verdict(connection_, &chain, &name);
  if (result != RUSTLS_RESULT_OK) {
    chain = result;
    name = result;
  }
  return CertificateVerdict{CheckError(chain), CheckError(name)};
}

std::vector<std::span<const uint8_t>> SessionCore::PeerCertificates() const {
  std::vector<std::span<const uint8_t>> chain;
  for (size_t i = 0;; i++) {
    const rustls_certificate* certificate =
        rustls_connection_get_peer_certificate(connection_, i);
    if (certificate == nullptr) break;
    const uint8_t* der = nullptr;
    size_t length = 0;
    if (rustls_certificate_get_der(certificate, &der, &length) !=
        RUSTLS_RESULT_OK) {
      std::abort();
    }
    chain.emplace_back(der, length);
  }
  return chain;
}

void SessionCore::Fail(uint32_t code) {
  if (failed_) return;
  failed_ = true;
  error_ = ErrorFromRustls(code);
}

}  // namespace node_rustls
