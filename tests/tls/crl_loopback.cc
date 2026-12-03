#include <cassert>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "rustls_client.h"
#include "rustls_ffi.h"
#include "rustls_server.h"
#include "rustls_identity.h"
#include "trust_store.h"

std::string Read(const std::string& path) {
  std::ifstream input(path, std::ios::binary);
  assert(input);
  return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

int Run(int argc, char** argv, const rustls_crl_directory* directory) {
  assert(argc >= 4);
  const std::string dir = argv[1];
  const std::string mode = argv[2];
  const bool verify_server = mode.starts_with("server");
  const bool record = mode.ends_with("-record");
  const std::string name = argv[3];
  auto ca = Read(dir + "/ca.pem");
  auto direct_ca = name.starts_with("direct") ? Read(dir + "/" + name + ".pem") : std::string();
  auto good_cert = Read(dir + "/good.pem");
  auto good_key = Read(dir + "/good-key.pem");
  auto selected_cert = Read(dir + "/" + name + ".pem");
  auto selected_key = Read(dir + "/" + name + "-key.pem");
  std::vector<std::string> crl_storage;
  for (int i = 4; i < argc; ++i) crl_storage.push_back(Read(argv[i]));
  std::vector<std::string_view> crls;
  for (const auto& crl : crl_storage) crls.push_back(crl);
  node_rustls::TrustSources sources;
  if (!mode.ends_with("-empty-roots")) sources.bundled = {ca};
  if (!direct_ca.empty()) sources.bundled.push_back(direct_ca);
  node_rustls::Error error;
  auto roots = node_rustls::TrustStore::Build(sources, &error);
  assert(roots);
  node_rustls::ClientContextOptions client_options{
      *roots, node_rustls::ServerVerification::kEnforce,
      node_rustls::ServerNameIndication::kSend,
      node_rustls::ProtocolVersions::kTls12And13, std::nullopt};
  auto identity = node_rustls::CertifiedIdentity::Create(
      {verify_server ? selected_cert : good_cert, verify_server ? selected_key : good_key}, &error);
  if (!identity) { std::cout << "config " << error.code << '\n'; return 0; }
  node_rustls::ServerContextOptions server_options{
      identity.get(), {},
      node_rustls::ProtocolVersions::kTls12And13, std::nullopt};
  if (const char* version = std::getenv("NODE_CRL_TLS_VERSION")) {
    auto selected = std::string(version) == "TLSv1.2"
                        ? node_rustls::ProtocolVersions::kTls12
                        : node_rustls::ProtocolVersions::kTls13;
    client_options.protocol_versions = selected;
    server_options.protocol_versions = selected;
  }
  std::unique_ptr<node_rustls::CertifiedIdentity> client_identity;
  if (verify_server) {
    client_options.server_verification = record ? node_rustls::ServerVerification::kRecord
                                                : node_rustls::ServerVerification::kEnforce;
    client_options.crls = crls;
    client_options.crl_directory = directory;
  } else {
    client_identity = node_rustls::CertifiedIdentity::Create({selected_cert, selected_key}, &error);
    if (!client_identity) { std::cout << "config " << error.code << '\n'; return 0; }
    client_options.identity = client_identity.get();
    server_options.client_authentication.emplace(
        *roots, record ? node_rustls::ClientCertificateRequirement::kRecord
                       : node_rustls::ClientCertificateRequirement::kRequired, crls, directory);
  }
  auto client_context = node_rustls::ClientContext::Create(client_options, &error);
  if (!client_context) { std::cout << "config " << error.code << '\n'; return 0; }
  auto server_context = node_rustls::ServerContext::Create(server_options, &error);
  if (!server_context) { std::cout << "config " << error.code << '\n'; return 0; }
  auto client = node_rustls::ClientSession::Create(*client_context, {"localhost", {}}, &error);
  auto server = node_rustls::ServerSession::Create(*server_context, &error);
  assert(client && server);
  for (int round = 0; round < 20 && (client->IsHandshaking() || server->IsHandshaking()); round++) {
    bool progress = false;
    for (auto pair : {std::pair<node_rustls::SessionCore*, node_rustls::SessionCore*>{client.get(), server.get()},
                      {server.get(), client.get()}}) {
      std::span<const uint8_t> chunks[16];
      size_t count = pair.first->PeekEncrypted(chunks, 16);
      size_t size = 0;
      for (size_t i = 0; i < count; i++) {
        if (!pair.second->ReceiveEncrypted(chunks[i].data(), chunks[i].size())) {
          assert(pair.second->error());
          std::cout << "error " << pair.second->error()->code << '\n';
          return 0;
        }
        size += chunks[i].size();
      }
      pair.first->ConsumeEncrypted(size);
      progress = progress || size != 0;
    }
    assert(progress);
  }
  assert(!client->IsHandshaking() && !server->IsHandshaking());
  if (record) {
    client->TakeHandshakeDone();
    std::optional<node_rustls::Error> verdict;
    if (verify_server) {
      auto server_verdict = client->ServerCertVerdict();
      assert(server_verdict);
      verdict = server_verdict->chain_error;
    } else {
      verdict = server->ClientCertificateError();
    }
    if (verdict) { std::cout << "record " << verdict->code << '\n'; return 0; }
  }
  std::cout << "ok\n";
  return 0;
}

int main(int argc, char** argv) {
  const char* path = std::getenv("NODE_CRL_TEST_DIRECTORY");
  const rustls_crl_directory* directory = path == nullptr ? nullptr :
      rustls_crl_directory_new(reinterpret_cast<const uint8_t*>(path), std::strlen(path));
  if (path != nullptr) assert(directory != nullptr);
  if (std::getenv("NODE_CRL_TEST_CACHE") != nullptr) {
    assert(argc >= 4 && path != nullptr);
    const std::filesystem::path fixtures = argv[1];
    const std::filesystem::path target = path;
    Run(argc, argv, directory);
    std::filesystem::copy_file(fixtures / "earlier.pem", target / "6b8544ea.r0");
    Run(argc, argv, directory);
    std::filesystem::copy_file(fixtures / "revoked-crl.pem", target / "6b8544ea.r0",
                               std::filesystem::copy_options::overwrite_existing);
    Run(argc, argv, directory);
    std::filesystem::copy_file(fixtures / "revoked-crl.pem", target / "6b8544ea.r1");
    Run(argc, argv, directory);
  } else {
    Run(argc, argv, directory);
  }
  rustls_crl_directory_free(directory);
}
