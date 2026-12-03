#ifndef NODE_BUILD_TLS_RUSTLS_CLIENT_H_
#define NODE_BUILD_TLS_RUSTLS_CLIENT_H_

#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

struct rustls_client_config;
struct rustls_connection;
struct rustls_crypto_provider;
struct rustls_crl_directory;
struct rustls_accepted;
struct rustls_accepted_alert;
struct rustls_server_config;
struct rustls_certified_key;
struct rustls_str;

namespace node_rustls {

struct Error {
  uint32_t code = 0;
  std::string message;
  bool certificate_error = false;
};

Error ErrorFromRustls(uint32_t code);

enum class ServerVerification {
  // A server certificate that fails chain or name verification aborts the
  // handshake.
  kEnforce,
  // The handshake continues past chain and name failures; the caller reads
  // ClientSession::ServerCertVerdict() and decides. The server's handshake
  // signature is still verified, and sessions are never resumed.
  kRecord,
};

class TrustStore;
class CertifiedIdentity;

enum class ServerNameIndication { kSend, kOmit };
enum class ProtocolVersions { kTls12And13, kTls12, kTls13 };
enum class KeyLogging { kDisabled, kEnabled };

void RecordRustlsKeyLog(rustls_str label, const uint8_t* client_random,
                        size_t client_random_len, const uint8_t* secret, size_t secret_len);

uint32_t ConfigureCryptoProvider(const std::optional<std::vector<uint16_t>>& ciphers,
                                 const std::optional<std::vector<uint16_t>>& groups,
                                 const rustls_crypto_provider** provider);
std::vector<uint16_t> ProtocolVersionList(ProtocolVersions versions);

enum class PrivateKeyEncoding { kPem, kPkcs8Der };

struct EncodedIdentity {
  std::string_view certificate;
  std::string_view private_key;
  PrivateKeyEncoding private_key_encoding = PrivateKeyEncoding::kPem;
};

struct ClientContextOptions {
  const TrustStore& trusted_roots;
  ServerVerification server_verification = ServerVerification::kEnforce;
  ServerNameIndication server_name_indication = ServerNameIndication::kSend;
  ProtocolVersions protocol_versions = ProtocolVersions::kTls12And13;
  std::optional<std::vector<uint16_t>> cipher_suites;
  const CertifiedIdentity* identity = nullptr;
  KeyLogging key_logging = KeyLogging::kDisabled;
  bool request_ocsp = false;
  std::vector<std::string_view> crls = {};
  uint32_t max_send_fragment = 16384;
  const rustls_crl_directory* crl_directory = nullptr;
  std::optional<std::vector<uint16_t>> signature_schemes = std::nullopt;
  std::optional<std::vector<uint16_t>> kx_groups = std::nullopt;
  std::vector<uint16_t> cert_compression = {};
};

class ClientContext {
 public:
  static std::unique_ptr<ClientContext> Create(
      const ClientContextOptions& options, Error* error);
  ~ClientContext();
  ClientContext(const ClientContext&) = delete;
  ClientContext& operator=(const ClientContext&) = delete;

  const rustls_client_config* config() const { return config_; }
  ServerVerification server_verification() const {
    return server_verification_;
  }
  ProtocolVersions protocol_versions() const { return protocol_versions_; }

 private:
  ClientContext(const rustls_client_config* config,
                ServerVerification server_verification,
                ProtocolVersions protocol_versions);
  const rustls_client_config* config_;
  ServerVerification server_verification_;
  ProtocolVersions protocol_versions_;
};

struct ClientSessionOptions {
  std::string server_name;
  std::vector<std::string> alpn_protocols;
};

enum class ReadResult { kData, kWantRead, kClosed, kTruncated, kError };

struct CertificateVerdict {
  // Unset when the chain verified against the trusted roots.
  std::optional<Error> chain_error;
  // Unset when the end-entity certificate is valid for the server name.
  std::optional<Error> name_error;
};

enum class SessionRole { kClient, kServer };

class SessionCore {
 public:
  virtual ~SessionCore();
  SessionCore(const SessionCore&) = delete;
  SessionCore& operator=(const SessionCore&) = delete;

  bool ReceiveEncrypted(const uint8_t* data, size_t length);
  void ReceiveEof();

  size_t PendingEncryptedSize() const { return outgoing_size_; }
  // Views stay valid and unmoved until ConsumeEncrypted() covers them or the
  // session is destroyed, so they can back an in-flight asynchronous write.
  size_t PeekEncrypted(std::span<const uint8_t>* views, size_t count) const;
  void ConsumeEncrypted(size_t length);

  bool WritePlaintext(const uint8_t* data, size_t length, size_t* accepted);
  // `buffer` must point to initialized memory: rustls-ffi reads it as a Rust
  // `&mut [u8]` (rustls_connection_read contract).
  ReadResult ReadPlaintext(uint8_t* buffer, size_t capacity, size_t* length);

  std::optional<Error> ExportKeyingMaterial(
      std::span<uint8_t> output, std::string_view label,
      std::optional<std::span<const uint8_t>> context) const;

  bool SetMaxSendFragment(size_t length);
  void SendCloseNotify();

  bool IsHandshaking() const;
  bool IsResumed() const;
  bool TakeHandshakeDone();
  uint16_t ProtocolVersion() const;
  uint16_t CipherSuite() const;
  std::vector<uint16_t> SharedSignatureSchemes() const;
  std::string CipherSuiteName() const;
  std::string KeyExchangeGroupName() const;
  std::string AlpnProtocol() const;
  // Unset until the handshake completes.
  std::optional<CertificateVerdict> ServerCertVerdict() const;
  std::optional<std::vector<uint8_t>> OcspResponse() const;
  // DER certificates presented by the server, end entity first. Views stay
  // valid until the next call that feeds, writes, reads, or closes.
  std::vector<std::span<const uint8_t>> PeerCertificates() const;

  const Error* error() const { return failed_ ? &error_ : nullptr; }
  void RecordKeyLog(std::string line) { key_log_.push_back(std::move(line)); }
  std::vector<std::string> TakeKeyLog();

 protected:
  SessionCore(rustls_connection* connection,
              ServerVerification server_verification,
              SessionRole role);
  void DrainEncrypted();
  uint32_t AcceptServerConnection(rustls_accepted* accepted,
                                  const rustls_server_config* config,
                                  rustls_accepted_alert** alert,
                                  bool (*callback)(void*, bool, const rustls_certified_key*, const rustls_server_config**, const rustls_certified_key**),
                                  void* userdata);
  rustls_connection* connection_;

 private:
  bool Pump();
  bool Process();
  void Fail(uint32_t code);

  ServerVerification server_verification_;
  SessionRole role_;
  std::vector<uint8_t> incoming_;
  std::deque<std::vector<uint8_t>> outgoing_;
  size_t outgoing_offset_ = 0;
  size_t outgoing_size_ = 0;
  bool eof_received_ = false;
  bool eof_delivered_ = false;
  bool handshake_done_ = false;
  bool handshake_done_reported_ = false;
  bool failed_ = false;
  Error error_;
  std::vector<std::string> key_log_;
};

class ClientSession final : public SessionCore {
 public:
  static std::unique_ptr<ClientSession> Create(
      const ClientContext& context,
      const ClientSessionOptions& options,
      Error* error);

 private:
  ClientSession(rustls_connection* connection,
                ServerVerification server_verification);
};

}  // namespace node_rustls

#endif  // NODE_BUILD_TLS_RUSTLS_CLIENT_H_
