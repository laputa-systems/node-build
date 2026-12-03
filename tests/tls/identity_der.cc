#include <cassert>
#include <fstream>
#include <iterator>
#include <string>

#include "rustls_identity.h"
#include "rustls_ffi.h"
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
  auto der = reinterpret_cast<const uint8_t*>(key.data());
  rustls_signing_key* ed25519 = nullptr;
  assert(rustls_default_crypto_provider_load_pkcs8_der(der, key.size(), &ed25519) == RUSTLS_RESULT_OK);
  auto* unchanged_key = ed25519;
  assert(rustls_default_crypto_provider_load_ecdsa_der(der, key.size(), &unchanged_key) ==
         RUSTLS_RESULT_PRIVATE_KEY_PARSE_ERROR);
  assert(unchanged_key == ed25519);
  constexpr auto malformed_chain = "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----";
  assert(!node_rustls::CertifiedIdentity::Bind(malformed_chain, node_rustls::OwnedSigningKey(ed25519)));
  node_rustls::Error error;
  node_rustls::EncodedIdentity material{
      certificate, key, node_rustls::PrivateKeyEncoding::kPkcs8Der};
  auto identity = node_rustls::CertifiedIdentity::Create(material, &error);
  assert(identity);
  node_rustls::ServerContextOptions options{identity.get(), {},
      node_rustls::ProtocolVersions::kTls12And13, std::nullopt};
  assert(node_rustls::ServerContext::Create(options, &error));
  const auto chain = certificate + certificate;
  auto replacement = identity->WithCertificateChain(chain);
  assert(replacement && replacement->certificate_chain() == chain);
  assert(rustls_certified_key_get_certificate(replacement->get(), 1));
  assert(!rustls_certified_key_get_certificate(identity->get(), 1));
  const auto* unchanged = identity->get();
  const uint8_t invalid[] = {0xff};
  assert(rustls_certified_key_with_chain(identity->get(), invalid, sizeof(invalid),
                                         &unchanged) != RUSTLS_RESULT_OK);
  assert(unchanged == identity->get());
  identity.reset();
  node_rustls::ServerContextOptions rebound{replacement.get(), {},
      node_rustls::ProtocolVersions::kTls12And13, std::nullopt};
  assert(node_rustls::ServerContext::Create(rebound, &error));
  auto wrong = key;
  wrong.back() ^= 1;
  assert(!node_rustls::CertifiedIdentity::Create(
      {certificate, wrong, node_rustls::PrivateKeyEncoding::kPkcs8Der}, &error));
  assert(!node_rustls::CertifiedIdentity::Create(
      {certificate, "invalid", node_rustls::PrivateKeyEncoding::kPkcs8Der}, &error));
  assert(!node_rustls::CertifiedIdentity::Create(
      {"invalid certificate", key, node_rustls::PrivateKeyEncoding::kPkcs8Der}, &error));
}
