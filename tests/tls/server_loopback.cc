#include <cassert>
#include <fstream>
#include <iterator>
#include <span>
#include <string>
#include <vector>

#include "rustls_client.h"
#include "rustls_server.h"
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

int main(int argc, char** argv) {
  assert(argc == 5);
  auto ca = Read(argv[1]);
  auto cert = Read(argv[2]);
  auto key = Read(argv[3]);
  auto wrong_key = Read(argv[4]);
  node_rustls::TrustSources sources;
  sources.bundled = {ca};
  node_rustls::Error error;
  auto roots = node_rustls::TrustStore::Build(sources, &error);
  assert(roots);
  auto client_config = node_rustls::ClientContext::Create(
      {*roots, node_rustls::ServerVerification::kEnforce,
       node_rustls::ServerNameIndication::kSend,
       node_rustls::ProtocolVersions::kTls12And13, std::nullopt}, &error);
  assert(!node_rustls::ServerContext::Create({cert, wrong_key, {}, node_rustls::ProtocolVersions::kTls12And13, std::nullopt}, &error));
  auto server_config = node_rustls::ServerContext::Create({cert, key, {"http/1.1"}, node_rustls::ProtocolVersions::kTls13, std::vector<uint16_t>{0x1302}}, &error);
  assert(client_config && server_config);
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
}
