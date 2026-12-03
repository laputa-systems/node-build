#ifndef NODE_BUILD_TLS_RUSTLS_SERVER_H_
#define NODE_BUILD_TLS_RUSTLS_SERVER_H_

#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "rustls_client.h"

struct rustls_server_config;
struct rustls_acceptor;
struct rustls_accepted;

namespace node_rustls {

class CertifiedIdentity;

class TrustStore;

inline constexpr uint32_t kDefaultServerSessionTimeoutSeconds = 2 * 60 * 60;

enum class ClientCertificateRequirement { kRequired, kOptional, kRecord };

struct ClientAuthentication {
  const TrustStore& roots;
  ClientCertificateRequirement requirement;
  std::vector<std::string_view> crls = {};
  const rustls_crl_directory* crl_directory = nullptr;
};

struct ServerContextCacheKey {
  std::string certificate;
  std::string client_roots;
  std::string session_id_context;
  std::string ocsp_response;
  std::vector<std::string> alpn_protocols;
  std::vector<uint16_t> cipher_suites;
  ProtocolVersions protocol_versions;
  KeyLogging key_logging;
  bool client_authentication;
  bool reject_unauthorized;
  std::optional<uint32_t> session_timeout_seconds;
  bool prefer_server_cipher_order;
  std::vector<std::string> crls = {};
  std::shared_ptr<const rustls_crl_directory> crl_directory = nullptr;
  std::optional<std::vector<uint16_t>> signature_schemes = std::nullopt;
  std::optional<std::vector<uint16_t>> kx_groups = std::nullopt;
  std::vector<uint16_t> cert_compression = {};
  bool allow_partial_chain = false;
  bool operator==(const ServerContextCacheKey&) const = default;
};

struct ServerContextOptions {
  const CertifiedIdentity& identity;
  std::vector<std::string> alpn_protocols;
  ProtocolVersions protocol_versions = ProtocolVersions::kTls12And13;
  std::optional<std::vector<uint16_t>> cipher_suites;
  std::optional<ClientAuthentication> client_authentication = std::nullopt;
  KeyLogging key_logging = KeyLogging::kDisabled;
  std::optional<uint32_t> session_timeout_seconds = kDefaultServerSessionTimeoutSeconds;
  std::string_view ocsp_response = {};
  bool prefer_server_cipher_order = false;
  std::vector<const CertifiedIdentity*> additional_identities = {};
  std::optional<std::vector<uint16_t>> signature_schemes = std::nullopt;
  std::optional<std::vector<uint16_t>> kx_groups = std::nullopt;
  std::vector<uint16_t> cert_compression = {};
};

class ServerContext {
 public:
  static std::unique_ptr<ServerContext> Create(const ServerContextOptions& options,
                                                Error* error);
  ~ServerContext();
  ServerContext(const ServerContext&) = delete;
  ServerContext& operator=(const ServerContext&) = delete;
  std::unique_ptr<ServerContext> WithMaxSendFragment(size_t length, Error* error) const;
  const rustls_server_config* config() const { return config_; }

 private:
  explicit ServerContext(const rustls_server_config* config) : config_(config) {}
  const rustls_server_config* config_;
};

class ServerAcceptor {
 public:
  ServerAcceptor();
  ~ServerAcceptor();
  ServerAcceptor(const ServerAcceptor&) = delete;
  ServerAcceptor& operator=(const ServerAcceptor&) = delete;
  bool Receive(std::span<const uint8_t> input, size_t* consumed, Error* error);
  bool ready() const { return accepted_ != nullptr; }
  std::string ServerName() const;
  bool OffersTls13() const;
  bool RequestsOcsp() const;
  std::vector<std::string> OfferedAlpn() const;
  std::vector<uint8_t> TakeAlert();

 private:
  friend class ServerSession;
  rustls_acceptor* acceptor_;
  rustls_accepted* accepted_ = nullptr;
  std::vector<uint8_t> alert_;
};

class ServerSession final : public SessionCore {
 public:
  static std::unique_ptr<ServerSession> Create(const ServerContext& context, Error* error);
  static std::unique_ptr<ServerSession> CreateAccepted(
      ServerAcceptor& acceptor, const ServerContext& context, Error* error,
      bool (*callback)(void*, bool, const rustls_certified_key*, const rustls_server_config**, const rustls_certified_key**) = nullptr,
      void* userdata = nullptr);
  std::string ServerName() const;
  std::optional<Error> ClientCertificateError() const;

 private:
  explicit ServerSession(rustls_connection* connection)
      : SessionCore(connection, ServerVerification::kEnforce, SessionRole::kServer) {}
};

}

#endif
