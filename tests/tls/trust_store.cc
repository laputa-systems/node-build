#include <algorithm>
#include <cassert>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>
#include <utility>

#include "rustls_ffi.h"
#include "trust_store.h"

using node_rustls::DefaultCaSource;
using node_rustls::Error;
using node_rustls::TrustSources;
using node_rustls::TrustStore;

std::string Read(const char* path) {
  std::ifstream input(path, std::ios::binary);
  assert(input);
  return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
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

bool Accepts(const TrustStore& roots, const std::string& cert, const std::string& key) {
  auto* vb = rustls_web_pki_server_cert_verifier_builder_new(roots.get());
  rustls_server_cert_verifier* verifier = nullptr;
  auto result = rustls_web_pki_server_cert_verifier_builder_build(vb, &verifier);
  rustls_web_pki_server_cert_verifier_builder_free(vb);
  if (result != RUSTLS_RESULT_OK) return false;
  auto* cb = rustls_client_config_builder_new();
  rustls_client_config_builder_set_server_verifier(cb, verifier);
  rustls_server_cert_verifier_free(verifier);
  const rustls_client_config* client_config = nullptr;
  assert(rustls_client_config_builder_build(cb, &client_config) == RUSTLS_RESULT_OK);
  const rustls_certified_key* identity = nullptr;
  assert(rustls_certified_key_build(reinterpret_cast<const uint8_t*>(cert.data()), cert.size(),
                                    reinterpret_cast<const uint8_t*>(key.data()), key.size(),
                                    &identity) == RUSTLS_RESULT_OK);
  auto* sb = rustls_server_config_builder_new();
  assert(rustls_server_config_builder_set_certified_keys(sb, &identity, 1) == RUSTLS_RESULT_OK);
  rustls_certified_key_free(identity);
  const rustls_server_config* server_config = nullptr;
  assert(rustls_server_config_builder_build(sb, &server_config) == RUSTLS_RESULT_OK);
  rustls_connection* client = nullptr;
  rustls_connection* server = nullptr;
  assert(rustls_client_connection_new(client_config, "localhost", &client) == RUSTLS_RESULT_OK);
  assert(rustls_server_connection_new(server_config, &server) == RUSTLS_RESULT_OK);
  std::vector<uint8_t> wire;
  bool ok = true;
  for (int round = 0; round < 10 && rustls_connection_is_handshaking(client); round++) {
    for (auto pair : {std::pair{client, server}, std::pair{server, client}}) {
      while (rustls_connection_wants_write(pair.first)) {
        size_t count = 0;
        assert(rustls_connection_write_tls(pair.first, Write, &wire, &count) == 0);
      }
      while (!wire.empty()) {
        size_t count = 0;
        assert(rustls_connection_read_tls(pair.second, ReadTls, &wire, &count) == 0);
        if (rustls_connection_process_new_packets(pair.second) != RUSTLS_RESULT_OK) {
          ok = false;
          break;
        }
      }
      if (!ok) break;
    }
    if (!ok) break;
  }
  ok = ok && !rustls_connection_is_handshaking(client);
  rustls_connection_free(client);
  rustls_connection_free(server);
  rustls_client_config_free(client_config);
  rustls_server_config_free(server_config);
  return ok;
}

int main(int argc, char** argv) {
  assert(argc == 7 || argc == 8);
  auto a = Read(argv[1]);
  auto b = Read(argv[2]);
  auto cert_a = Read(argv[3]);
  auto key_a = Read(argv[4]);
  auto cert_b = Read(argv[5]);
  auto key_b = Read(argv[6]);
  TrustSources sources;
  sources.bundled = {a};
  sources.system = {b};
  sources.openssl_paths = {b};
  Error error;
  auto check = [&](bool accepts_a, bool accepts_b) {
    auto store = TrustStore::Build(sources, &error);
    assert(store);
    assert(Accepts(*store, cert_a, key_a) == accepts_a);
    assert(Accepts(*store, cert_b, key_b) == accepts_b);
  };
  check(true, false);
  sources.default_source = DefaultCaSource::kBundledAndSystem;
  check(true, true);
  sources.default_source = DefaultCaSource::kOpenSslPaths;
  check(false, true);
  sources.extra = {a};
  check(true, true);
  sources.user_default_ca = std::vector<std::string_view>{b};
  check(false, true);
  sources.user_default_ca = std::vector<std::string_view>{};
  check(false, false);
  sources.context_ca = std::vector<std::string_view>{a};
  check(true, false);
  sources.context_ca = std::vector<std::string_view>{};
  check(false, false);
  sources.context_ca = std::vector<std::string_view>{"-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n"};
  assert(!TrustStore::Build(sources, &error));
  assert(error.code != 0);
  if (argc == 8) {
    auto pinned = Read(argv[7]);
    TrustSources bundled;
    bundled.bundled = {pinned};
    auto store = TrustStore::Build(bundled, &error);
    assert(store);
    auto* verifier_builder = rustls_web_pki_server_cert_verifier_builder_new(store->get());
    rustls_server_cert_verifier* verifier = nullptr;
    assert(rustls_web_pki_server_cert_verifier_builder_build(verifier_builder, &verifier) ==
           RUSTLS_RESULT_OK);
    rustls_web_pki_server_cert_verifier_builder_free(verifier_builder);
    rustls_server_cert_verifier_free(verifier);
    assert(!Accepts(*store, cert_a, key_a));
    assert(!Accepts(*store, cert_b, key_b));
  }
}
