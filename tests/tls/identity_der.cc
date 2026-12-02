#include <cassert>
#include <fstream>
#include <iterator>
#include <string>

#include "rustls_identity.h"
#include "rustls_server.h"

static std::string Read(const char* path) {
  std::ifstream input(path, std::ios::binary);
  assert(input);
  return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

int main(int argc, char** argv) {
  assert(argc == 3);
  const auto certificate = Read(argv[1]);
  const auto key = Read(argv[2]);
  node_rustls::Error error;
  node_rustls::EncodedIdentity material{
      certificate, key, node_rustls::PrivateKeyEncoding::kPkcs8Der};
  auto identity = node_rustls::CertifiedIdentity::Create(material, &error);
  assert(identity);
  node_rustls::ServerContextOptions options{*identity, {},
      node_rustls::ProtocolVersions::kTls12And13, std::nullopt};
  assert(node_rustls::ServerContext::Create(options, &error));
  auto wrong = key;
  wrong.back() ^= 1;
  assert(!node_rustls::CertifiedIdentity::Create(
      {certificate, wrong, node_rustls::PrivateKeyEncoding::kPkcs8Der}, &error));
  assert(!node_rustls::CertifiedIdentity::Create(
      {certificate, "invalid", node_rustls::PrivateKeyEncoding::kPkcs8Der}, &error));
  assert(!node_rustls::CertifiedIdentity::Create(
      {"invalid certificate", key, node_rustls::PrivateKeyEncoding::kPkcs8Der}, &error));
}
