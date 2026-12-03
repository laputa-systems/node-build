#include <algorithm>
#include <cassert>
#include <fstream>
#include <iterator>
#include <span>
#include <string>
#include <vector>
#include <utility>

#include "rustls_client.h"
#include "rustls_server.h"
#include "rustls_identity.h"
#include "trust_store.h"

std::string Read(const char* path) {
  std::ifstream input(path, std::ios::binary);
  assert(input);
  return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

bool Transfer(node_rustls::SessionCore& from, node_rustls::SessionCore& to) {
  std::span<const uint8_t> chunks[16];
  size_t count = from.PeekEncrypted(chunks, 16);
  size_t size = 0;
  for (size_t i = 0; i < count; i++) {
    assert(to.ReceiveEncrypted(chunks[i].data(), chunks[i].size()));
    size += chunks[i].size();
  }
  from.ConsumeEncrypted(size);
  return size != 0;
}

bool TryHandshake(node_rustls::SessionCore& client, node_rustls::SessionCore& server) {
  for (int round = 0; round < 20 && (client.IsHandshaking() || server.IsHandshaking()); round++) {
    bool progress = false;
    for (auto pair : {std::pair{&client, &server}, std::pair{&server, &client}}) {
      std::span<const uint8_t> chunks[16];
      size_t count = pair.first->PeekEncrypted(chunks, 16);
      size_t size = 0;
      for (size_t i = 0; i < count; i++) {
        if (!pair.second->ReceiveEncrypted(chunks[i].data(), chunks[i].size())) return false;
        size += chunks[i].size();
      }
      pair.first->ConsumeEncrypted(size);
      progress = progress || size != 0;
    }
    if (!progress) return false;
  }
  return !client.IsHandshaking() && !server.IsHandshaking();
}

int main(int argc, char** argv) {
  assert(argc == 8);
  auto ca = Read(argv[1]);
  auto cert = Read(argv[2]);
  auto key = Read(argv[3]);
  auto wrong_key = Read(argv[4]);
  auto client_ca = Read(argv[5]);
  auto client_cert = Read(argv[6]);
  auto client_key = Read(argv[7]);
  node_rustls::TrustSources sources;
  sources.bundled = {ca};
  node_rustls::Error error;
  auto roots = node_rustls::TrustStore::Build(sources, &error);
  assert(roots);
  node_rustls::ClientContextOptions client_options{
      *roots, node_rustls::ServerVerification::kEnforce,
      node_rustls::ServerNameIndication::kSend,
      node_rustls::ProtocolVersions::kTls12And13, std::nullopt};
  client_options.key_logging = node_rustls::KeyLogging::kEnabled;
  auto client_config = node_rustls::ClientContext::Create(client_options, &error);
  assert(!node_rustls::CertifiedIdentity::Create({cert, wrong_key}, &error));
  auto identity = node_rustls::CertifiedIdentity::Create({cert, key}, &error);
  assert(identity);
  node_rustls::ServerContextOptions server_options{
      identity.get(), {"http/1.1"}, node_rustls::ProtocolVersions::kTls13, std::vector<uint16_t>{0x1302}};
  server_options.key_logging = node_rustls::KeyLogging::kEnabled;
  auto server_config = node_rustls::ServerContext::Create(server_options, &error);
  assert(client_config && server_config);
  node_rustls::ServerAcceptor invalid_hello;
  const uint8_t malformed[] = {0x16, 0x03, 0x03, 0x00, 0x04, 0xff, 0x00, 0x00, 0x00};
  size_t malformed_consumed = 0;
  assert(!invalid_hello.Receive(malformed, &malformed_consumed, &error));
  assert(malformed_consumed == sizeof(malformed));
  assert(error.code != 0);
  auto fragmented_client_config = node_rustls::ClientContext::Create(client_options, &error);
  auto fragmented_server_config = node_rustls::ServerContext::Create(server_options, &error);
  assert(fragmented_client_config && fragmented_server_config);
  auto fragmented = node_rustls::ClientSession::Create(
      *fragmented_client_config, {"localhost", {"h2", "http/1.1"}}, &error);
  assert(fragmented);
  std::span<const uint8_t> hello_chunks[16];
  size_t hello_count = fragmented->PeekEncrypted(hello_chunks, 16);
  assert(hello_count != 0);
  node_rustls::ServerAcceptor acceptor;
  size_t hello_size = 0;
  for (size_t i = 0; i < hello_count; i++) {
    for (uint8_t byte : hello_chunks[i]) {
      size_t consumed = 0;
      assert(acceptor.Receive({&byte, 1}, &consumed, &error));
      assert(consumed == 1);
      hello_size++;
    }
  }
  fragmented->ConsumeEncrypted(hello_size);
  assert(acceptor.ready());
  assert(acceptor.OffersTls13());
  assert(acceptor.ServerName() == "localhost");
  assert((acceptor.OfferedAlpn() == std::vector<std::string>{"h2", "http/1.1"}));
  auto accepted = node_rustls::ServerSession::CreateAccepted(acceptor, *fragmented_server_config, &error);
  assert(accepted && TryHandshake(*fragmented, *accepted));
  assert(accepted->AlpnProtocol() == "http/1.1");
  auto fragmented_client_log = fragmented->TakeKeyLog();
  auto fragmented_server_log = accepted->TakeKeyLog();
  std::sort(fragmented_client_log.begin(), fragmented_client_log.end());
  std::sort(fragmented_server_log.begin(), fragmented_server_log.end());
  assert(!fragmented_client_log.empty() && fragmented_client_log == fragmented_server_log);
  node_rustls::ClientContextOptions tls12_options{
      *roots, node_rustls::ServerVerification::kEnforce,
      node_rustls::ServerNameIndication::kSend,
      node_rustls::ProtocolVersions::kTls12, std::nullopt};
  auto tls12_config = node_rustls::ClientContext::Create(tls12_options, &error);
  assert(tls12_config);
  auto tls12_hello = node_rustls::ClientSession::Create(*tls12_config, {"localhost", {}}, &error);
  assert(tls12_hello);
  std::span<const uint8_t> tls12_chunks[16];
  size_t tls12_count = tls12_hello->PeekEncrypted(tls12_chunks, 16);
  assert(tls12_count != 0);
  node_rustls::ServerAcceptor tls12_acceptor;
  for (size_t i = 0; i < tls12_count; i++) {
    size_t consumed = 0;
    assert(tls12_acceptor.Receive(tls12_chunks[i], &consumed, &error));
    assert(consumed == tls12_chunks[i].size());
  }
  assert(tls12_acceptor.ready());
  assert(!tls12_acceptor.OffersTls13());
  auto client = node_rustls::ClientSession::Create(*client_config, {"localhost", {"http/1.1"}}, &error);
  auto server = node_rustls::ServerSession::Create(*server_config, &error);
  assert(client && server);
  for (int i = 0; i < 20 && (client->IsHandshaking() || server->IsHandshaking()); i++) {
    bool progress = Transfer(*client, *server);
    progress = Transfer(*server, *client) || progress;
    assert(progress);
  }
  assert(!client->IsHandshaking() && !server->IsHandshaking());
  assert(server->ServerName() == "localhost");
  assert(server->AlpnProtocol() == "http/1.1");
  assert(server->ProtocolVersion() == 0x0304);
  assert(server->CipherSuiteName() == "TLS13_AES_256_GCM_SHA384");
  assert(client->AlpnProtocol() == "http/1.1");
  auto client_log = client->TakeKeyLog();
  auto server_log = server->TakeKeyLog();
  assert(!client_log.empty() && !server_log.empty());
  std::sort(client_log.begin(), client_log.end());
  std::sort(server_log.begin(), server_log.end());
  assert(client_log == server_log);
  assert(client->TakeKeyLog().empty() && server->TakeKeyLog().empty());
  Transfer(*server, *client);
  auto resumed_client = node_rustls::ClientSession::Create(*client_config, {"localhost", {"http/1.1"}}, &error);
  auto resumed_server = node_rustls::ServerSession::Create(*server_config, &error);
  assert(resumed_client && resumed_server && TryHandshake(*resumed_client, *resumed_server));
  assert(resumed_client->IsResumed() && resumed_server->IsResumed());
  std::string data(100000, 'x');
  size_t written = 0;
  assert(server->WritePlaintext(reinterpret_cast<const uint8_t*>(data.data()), data.size(), &written));
  assert(written == data.size());
  assert(Transfer(*server, *client));
  std::vector<uint8_t> received(data.size());
  size_t total = 0;
  while (total < data.size()) {
    size_t length = 0;
    assert(client->ReadPlaintext(received.data() + total, received.size() - total, &length) ==
           node_rustls::ReadResult::kData);
    total += length;
  }
  assert(std::string(received.begin(), received.end()) == data);
  server->SendCloseNotify();
  assert(Transfer(*server, *client));
  size_t length = 0;
  assert(client->ReadPlaintext(received.data(), received.size(), &length) ==
         node_rustls::ReadResult::kClosed);

  node_rustls::TrustSources client_sources;
  client_sources.bundled = {client_ca};
  auto client_roots = node_rustls::TrustStore::Build(client_sources, &error);
  assert(client_roots);
  node_rustls::ServerContextOptions strict_options{
      identity.get(), {}, node_rustls::ProtocolVersions::kTls12And13, std::nullopt,
      node_rustls::ClientAuthentication{*client_roots,
                                        node_rustls::ClientCertificateRequirement::kRequired}};
  auto strict_server = node_rustls::ServerContext::Create(strict_options, &error);
  assert(strict_server);
  auto client_identity = node_rustls::CertifiedIdentity::Create({client_cert, client_key}, &error);
  assert(client_identity);
  node_rustls::ClientContextOptions with_identity{
      *roots, node_rustls::ServerVerification::kEnforce,
      node_rustls::ServerNameIndication::kSend, node_rustls::ProtocolVersions::kTls12And13,
      std::nullopt, client_identity.get()};
  auto authenticated_client = node_rustls::ClientContext::Create(with_identity, &error);
  assert(authenticated_client);
  auto authenticated = node_rustls::ClientSession::Create(*authenticated_client, {"localhost", {}}, &error);
  auto strict = node_rustls::ServerSession::Create(*strict_server, &error);
  assert(authenticated && strict && TryHandshake(*authenticated, *strict));
  assert(strict->PeerCertificates().size() == 1);
  auto anonymous = node_rustls::ClientSession::Create(*client_config, {"localhost", {}}, &error);
  strict = node_rustls::ServerSession::Create(*strict_server, &error);
  assert(anonymous && strict && !TryHandshake(*anonymous, *strict));

  strict_options.client_authentication.emplace(node_rustls::ClientAuthentication{
      *client_roots, node_rustls::ClientCertificateRequirement::kOptional});
  auto optional_server = node_rustls::ServerContext::Create(strict_options, &error);
  assert(optional_server);
  anonymous = node_rustls::ClientSession::Create(*client_config, {"localhost", {}}, &error);
  auto optional = node_rustls::ServerSession::Create(*optional_server, &error);
  assert(anonymous && optional && TryHandshake(*anonymous, *optional));
  assert(optional->PeerCertificates().empty());
}
