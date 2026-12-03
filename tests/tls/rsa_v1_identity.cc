#include <cassert>
#include <fstream>
#include <iterator>
#include <string>

#include "rustls_ffi.h"
#include "rustls_identity.h"

static std::string Read(const char* path) {
  std::ifstream input(path, std::ios::binary);
  assert(input);
  return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

int main(int argc, char** argv) {
  assert(argc == 5);
  auto cert = Read(argv[1]);
  auto pem = Read(argv[2]);
  auto der = Read(argv[3]);
  auto wrong = Read(argv[4]);
  node_rustls::Error error;
  auto identity = node_rustls::CertifiedIdentity::Create(
      {cert, pem, node_rustls::PrivateKeyEncoding::kPem}, &error);
  assert(identity);
  assert(!node_rustls::CertifiedIdentity::Create(
      {cert, wrong, node_rustls::PrivateKeyEncoding::kPem}, &error));
  assert(identity->WithCertificateChain(cert + cert));
  assert(!identity->WithCertificateChain(Read("tests/fixtures/tls/server.pem")));
  rustls_signing_key* key = nullptr;
  assert(rustls_default_crypto_provider_load_pkcs8_der(
      reinterpret_cast<const uint8_t*>(der.data()), der.size(), &key) == RUSTLS_RESULT_OK);
  assert(node_rustls::CertifiedIdentity::Bind(cert, node_rustls::OwnedSigningKey(key)));
}
