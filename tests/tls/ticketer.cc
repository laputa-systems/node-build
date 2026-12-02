#include <algorithm>
#include <cassert>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "rustls_ffi.h"

std::string Read(const char* path) {
  std::ifstream input(path, std::ios::binary);
  assert(input);
  return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

uint32_t Get(void*, const rustls_slice_bytes*, int, uint8_t*, size_t, size_t*) {
  return RUSTLS_RESULT_NOT_FOUND;
}
uint32_t Put(void*, const rustls_slice_bytes*, const rustls_slice_bytes*) {
  return RUSTLS_RESULT_IO;
}
rustls_io_result Write(void* ctx, const uint8_t* data, size_t length, size_t* out) {
  auto* bytes = static_cast<std::vector<uint8_t>*>(ctx);
  bytes->insert(bytes->end(), data, data + length);
  *out = length;
  return 0;
}
rustls_io_result ReadTls(void* ctx, uint8_t* data, size_t length, size_t* out) {
  auto* bytes = static_cast<std::vector<uint8_t>*>(ctx);
  *out = std::min(length, bytes->size());
  std::copy_n(bytes->begin(), *out, data);
  bytes->erase(bytes->begin(), bytes->begin() + *out);
  return 0;
}
void Transfer(rustls_connection* from, rustls_connection* to) {
  std::vector<uint8_t> wire;
  while (rustls_connection_wants_write(from)) {
    size_t count = 0;
    assert(rustls_connection_write_tls(from, Write, &wire, &count) == 0);
    assert(count != 0);
  }
  while (!wire.empty()) {
    size_t count = 0;
    assert(rustls_connection_read_tls(to, ReadTls, &wire, &count) == 0);
    assert(count != 0);
    assert(rustls_connection_process_new_packets(to) == RUSTLS_RESULT_OK);
  }
}
bool Handshake(const rustls_client_config* cc, const rustls_server_config* sc) {
  rustls_connection* client = nullptr;
  rustls_connection* server = nullptr;
  assert(rustls_client_connection_new(cc, "localhost", &client) == RUSTLS_RESULT_OK);
  assert(rustls_server_connection_new(sc, &server) == RUSTLS_RESULT_OK);
  for (int i = 0; i < 20 && (rustls_connection_is_handshaking(client) ||
                              rustls_connection_is_handshaking(server)); i++) {
    Transfer(client, server);
    Transfer(server, client);
  }
  assert(!rustls_connection_is_handshaking(client) && !rustls_connection_is_handshaking(server));
  Transfer(server, client);
  const auto kind = rustls_connection_handshake_kind(client);
  assert(kind == rustls_connection_handshake_kind(server));
  assert(kind == RUSTLS_HANDSHAKE_KIND_FULL || kind == RUSTLS_HANDSHAKE_KIND_RESUMED ||
         kind == RUSTLS_HANDSHAKE_KIND_FULL_WITH_HELLO_RETRY_REQUEST);
  bool resumed = kind == RUSTLS_HANDSHAKE_KIND_RESUMED;
  rustls_connection_free(client);
  rustls_connection_free(server);
  return resumed;
}
int main(int argc, char** argv) {
  assert(argc == 4);
  auto ca = Read(argv[1]);
  auto cert = Read(argv[2]);
  auto key = Read(argv[3]);
  auto* rb = rustls_root_cert_store_builder_new();
  assert(rustls_root_cert_store_builder_add_pem(rb, reinterpret_cast<const uint8_t*>(ca.data()),
                                                 ca.size(), true) == RUSTLS_RESULT_OK);
  const rustls_root_cert_store* roots = nullptr;
  assert(rustls_root_cert_store_builder_build(rb, &roots) == RUSTLS_RESULT_OK);
  rustls_root_cert_store_builder_free(rb);
  auto* vb = rustls_web_pki_server_cert_verifier_builder_new(roots);
  rustls_root_cert_store_free(roots);
  rustls_server_cert_verifier* verifier = nullptr;
  assert(rustls_web_pki_server_cert_verifier_builder_build(vb, &verifier) == RUSTLS_RESULT_OK);
  rustls_web_pki_server_cert_verifier_builder_free(vb);
  auto* cb = rustls_client_config_builder_new();
  rustls_client_config_builder_set_server_verifier(cb, verifier);
  rustls_server_cert_verifier_free(verifier);
  const rustls_client_config* cc = nullptr;
  assert(rustls_client_config_builder_build(cb, &cc) == RUSTLS_RESULT_OK);
  const rustls_certified_key* identity = nullptr;
  assert(rustls_certified_key_build(reinterpret_cast<const uint8_t*>(cert.data()), cert.size(),
                                    reinterpret_cast<const uint8_t*>(key.data()), key.size(),
                                    &identity) == RUSTLS_RESULT_OK);
  auto* sb = rustls_server_config_builder_new();
  rustls_server_config_builder_set_persistence(sb, Get, Put);
  assert(rustls_server_config_builder_set_certified_keys(sb, &identity, 1) == RUSTLS_RESULT_OK);
  const rustls_server_config* sc = nullptr;
  assert(rustls_server_config_builder_build(sb, &sc) == RUSTLS_RESULT_OK);
  assert(!Handshake(cc, sc));
  assert(Handshake(cc, sc));
  auto* provider = rustls_crypto_provider_default();
  assert(provider);
  for (uint16_t version : {0x0303, 0x0304}) {
    rustls_server_config_builder* disabled = nullptr;
    assert(rustls_server_config_builder_new_custom(provider, &version, 1, &disabled) == RUSTLS_RESULT_OK);
    assert(rustls_server_config_builder_set_certified_keys(disabled, &identity, 1) == RUSTLS_RESULT_OK);
    assert(rustls_server_config_builder_disable_resumption(disabled) == RUSTLS_RESULT_OK);
    const rustls_server_config* full_handshakes = nullptr;
    assert(rustls_server_config_builder_build(disabled, &full_handshakes) == RUSTLS_RESULT_OK);
    assert(!Handshake(cc, full_handshakes));
    assert(!Handshake(cc, full_handshakes));
    rustls_server_config_free(full_handshakes);
  }
  rustls_crypto_provider_free(provider);
  rustls_certified_key_free(identity);
  rustls_client_config_free(cc);
  rustls_server_config_free(sc);
}
