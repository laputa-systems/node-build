#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cassert>
#include <chrono>
#include <fstream>
#include <iterator>
#include <span>
#include <string>
#include <thread>

#include "rustls_client.h"
#include "trust_store.h"

std::string Read(const char* path) {
  std::ifstream input(path, std::ios::binary);
  assert(input);
  return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}
void Flush(node_rustls::ClientSession& session, int fd) {
  std::span<const uint8_t> chunks[16];
  size_t count = session.PeekEncrypted(chunks, 16);
  for (size_t i = 0; i < count; i++) {
    size_t sent = 0;
    while (sent < chunks[i].size()) {
      ssize_t n = send(fd, chunks[i].data() + sent, chunks[i].size() - sent, 0);
      assert(n > 0);
      sent += static_cast<size_t>(n);
    }
    session.ConsumeEncrypted(sent);
  }
}
std::string Request(const node_rustls::ClientContext& context, int port, bool resumed) {
  node_rustls::Error error;
  auto session = node_rustls::ClientSession::Create(context, {"localhost", {}}, &error);
  assert(session);
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  assert(fd >= 0);
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_port = htons(port);
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  assert(connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
  bool sent_request = false;
  std::string response;
  for (int i = 0; i < 100; i++) {
    Flush(*session, fd);
    if (!session->IsHandshaking() && !sent_request) {
      assert(session->IsResumed() == resumed);
      const std::string request = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
      size_t accepted = 0;
      assert(session->WritePlaintext(reinterpret_cast<const uint8_t*>(request.data()),
                                     request.size(), &accepted));
      assert(accepted == request.size());
      sent_request = true;
      Flush(*session, fd);
    }
    pollfd ready{fd, POLLIN, 0};
    assert(poll(&ready, 1, 5000) == 1);
    uint8_t encrypted[16384];
    ssize_t n = recv(fd, encrypted, sizeof(encrypted), 0);
    assert(n > 0);
    assert(session->ReceiveEncrypted(encrypted, static_cast<size_t>(n)));
    for (;;) {
      uint8_t plain[16384]{};
      size_t length = 0;
      auto result = session->ReadPlaintext(plain, sizeof(plain), &length);
      if (result == node_rustls::ReadResult::kData) {
        response.append(reinterpret_cast<const char*>(plain), length);
        continue;
      }
      assert(result == node_rustls::ReadResult::kWantRead || result == node_rustls::ReadResult::kClosed);
      break;
    }
    if (response.ends_with(resumed ? "resumed" : "full")) break;
  }
  close(fd);
  return response;
}
int main(int argc, char** argv) {
  assert(argc == 7);
  auto ca = Read(argv[1]);
  node_rustls::TrustSources sources;
  sources.bundled = {ca};
  node_rustls::Error error;
  auto roots = node_rustls::TrustStore::Build(sources, &error);
  assert(roots);
  auto context = node_rustls::ClientContext::Create(
      {*roots, node_rustls::ServerVerification::kEnforce,
       node_rustls::ServerNameIndication::kSend,
       node_rustls::ProtocolVersions::kTls13, std::nullopt}, &error);
  assert(context);
  int port = std::stoi(argv[2]);
  assert(Request(*context, port, false).ends_with("full"));
  assert(Request(*context, port, true).ends_with("resumed"));
  int other_port = std::stoi(argv[3]);
  assert(Request(*context, other_port, false).ends_with("full"));
  int relaxed_port = std::stoi(argv[4]);
  assert(Request(*context, relaxed_port, false).ends_with("full"));
  assert(Request(*context, relaxed_port, false).ends_with("full"));
  int expiry_port = std::stoi(argv[5]);
  for (auto version : {node_rustls::ProtocolVersions::kTls12, node_rustls::ProtocolVersions::kTls13}) {
    auto expiring_context = node_rustls::ClientContext::Create(
        {*roots, node_rustls::ServerVerification::kEnforce,
         node_rustls::ServerNameIndication::kSend, version, std::nullopt}, &error);
    assert(expiring_context);
    assert(Request(*expiring_context, expiry_port, false).ends_with("full"));
    assert(Request(*expiring_context, expiry_port, true).ends_with("resumed"));
    std::this_thread::sleep_for(std::chrono::milliseconds(2200));
    assert(Request(*expiring_context, expiry_port, false).ends_with("full"));
  }
  int default_timeout_port = std::stoi(argv[6]);
  assert(Request(*context, default_timeout_port, false).ends_with("full"));
  std::this_thread::sleep_for(std::chrono::milliseconds(1500));
  assert(Request(*context, default_timeout_port, true).ends_with("resumed"));
}
