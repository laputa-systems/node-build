#ifndef NODE_BUILD_TLS_RUSTLS_CLIENT_H_
#define NODE_BUILD_TLS_RUSTLS_CLIENT_H_

#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

struct rustls_client_config;
struct rustls_connection;

namespace node_rustls {

struct Error {
  uint32_t code = 0;
  std::string message;
  bool certificate_error = false;
};

struct ClientContextOptions {
  std::string_view trusted_roots_pem;
};

class ClientContext {
 public:
  static std::unique_ptr<ClientContext> Create(
      const ClientContextOptions& options, Error* error);
  ~ClientContext();
  ClientContext(const ClientContext&) = delete;
  ClientContext& operator=(const ClientContext&) = delete;

  const rustls_client_config* config() const { return config_; }

 private:
  explicit ClientContext(const rustls_client_config* config);
  const rustls_client_config* config_;
};

struct ClientSessionOptions {
  std::string server_name;
  std::vector<std::string> alpn_protocols;
};

enum class ReadResult { kData, kWantRead, kClosed, kTruncated, kError };

class ClientSession {
 public:
  static std::unique_ptr<ClientSession> Create(
      const ClientContext& context,
      const ClientSessionOptions& options,
      Error* error);
  ~ClientSession();
  ClientSession(const ClientSession&) = delete;
  ClientSession& operator=(const ClientSession&) = delete;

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

  void SendCloseNotify();

  bool IsHandshaking() const;
  bool TakeHandshakeDone();
  uint16_t ProtocolVersion() const;
  std::string CipherSuiteName() const;
  std::string AlpnProtocol() const;

  const Error* error() const { return failed_ ? &error_ : nullptr; }

 private:
  explicit ClientSession(rustls_connection* connection);

  bool Pump();
  bool Process();
  void DrainEncrypted();
  void Fail(uint32_t code);

  rustls_connection* connection_;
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
};

}  // namespace node_rustls

#endif  // NODE_BUILD_TLS_RUSTLS_CLIENT_H_
