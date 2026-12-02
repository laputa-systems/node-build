#include "rustls_server.h"

#include "rustls_ffi.h"

namespace node_rustls {

ServerContext::~ServerContext() { rustls_server_config_free(config_); }

std::unique_ptr<ServerContext> ServerContext::Create(const ServerContextOptions& options,
                                                      Error* error) {
  const rustls_certified_key* key = nullptr;
  rustls_result result = rustls_certified_key_build(
      reinterpret_cast<const uint8_t*>(options.certificate_pem.data()),
      options.certificate_pem.size(),
      reinterpret_cast<const uint8_t*>(options.private_key_pem.data()),
      options.private_key_pem.size(), &key);
  if (result != RUSTLS_RESULT_OK) {
    if (error) *error = ErrorFromRustls(result);
    return nullptr;
  }
  result = rustls_certified_key_keys_match(key);
  if (result != RUSTLS_RESULT_OK) {
    rustls_certified_key_free(key);
    if (error) *error = ErrorFromRustls(result);
    return nullptr;
  }
  auto* builder = rustls_server_config_builder_new();
  result = rustls_server_config_builder_set_certified_keys(builder, &key, 1);
  rustls_certified_key_free(key);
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

std::string ServerSession::ServerName() const {
  rustls_str name = rustls_server_connection_get_server_name(connection_);
  return name.data ? std::string(name.data, name.len) : std::string();
}

}
