#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iterator>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "rustls_client.h"
#include "trust_store.h"

#include "rustls_ffi.h"

namespace {

using Clock = std::chrono::steady_clock;
constexpr auto kTimeout = std::chrono::seconds(15);

struct Arguments {
  std::string ca;
  std::string cert;
  std::string key;
  std::string server_name;
  std::string alpn;
  size_t payload_size = 100000;
  size_t connections = 1;
  bool abrupt_close = false;
  std::optional<std::vector<uint16_t>> cipher_suites;
  bool send_sni = true;
  node_rustls::ProtocolVersions versions = node_rustls::ProtocolVersions::kTls12And13;
  node_rustls::ServerVerification verification =
      node_rustls::ServerVerification::kEnforce;
};

struct ServerReport {
  bool handshake_complete = false;
  std::string server_name;
  bool close_notify = false;
  bool peer_eof = false;
  size_t received = 0;
  uint32_t error_code = 0;
  std::string error;
  std::string harness_error;
};

struct ClientReport {
  bool handshake_complete = false;
  size_t early_accepted = 0;
  size_t largest_feed = 0;
  uint16_t protocol = 0;
  std::string cipher;
  std::string alpn;
  std::vector<uint8_t> received;
  std::string close = "none";
  std::optional<node_rustls::CertificateVerdict> verdict;
  std::vector<std::vector<uint8_t>> peer_certificates;
  std::optional<node_rustls::Error> error;
  std::string socket_error;
  std::string harness_error;
};

[[noreturn]] void Die(const std::string& message) {
  std::fprintf(stderr, "loopback: %s\n", message.c_str());
  std::exit(2);
}

[[noreturn]] void DieErrno(const char* operation) {
  int error = errno;
  Die(std::string(operation) + ": " + std::strerror(error));
}

std::string ReadFile(const std::string& path) {
  std::ifstream stream(path, std::ios::binary);
  if (!stream) Die("cannot read " + path);
  return std::string(std::istreambuf_iterator<char>(stream),
                     std::istreambuf_iterator<char>());
}

Arguments ParseArguments(int argc, char** argv) {
  Arguments arguments;
  for (int i = 1; i < argc; i++) {
    std::string flag = argv[i];
    if (i + 1 >= argc) Die("missing value for " + flag);
    std::string value = argv[++i];
    if (flag == "--ca") {
      arguments.ca = value;
    } else if (flag == "--cert") {
      arguments.cert = value;
    } else if (flag == "--key") {
      arguments.key = value;
    } else if (flag == "--server-name") {
      arguments.server_name = value;
    } else if (flag == "--alpn") {
      arguments.alpn = value;
    } else if (flag == "--server-close") {
      if (value != "notify" && value != "abrupt")
        Die("--server-close takes notify or abrupt");
      arguments.abrupt_close = value == "abrupt";
    } else if (flag == "--payload-size") {
      arguments.payload_size = std::strtoul(value.c_str(), nullptr, 10);
    } else if (flag == "--connections") {
      arguments.connections = std::strtoul(value.c_str(), nullptr, 10);
    } else if (flag == "--cipher") {
      arguments.cipher_suites = std::vector<uint16_t>{
          static_cast<uint16_t>(std::strtoul(value.c_str(), nullptr, 16))};
    } else if (flag == "--versions") {
      if (value == "12") arguments.versions = node_rustls::ProtocolVersions::kTls12;
      else if (value == "13") arguments.versions = node_rustls::ProtocolVersions::kTls13;
      else if (value != "both") Die("--versions takes 12, 13 or both");
    } else if (flag == "--sni") {
      if (value != "send" && value != "omit") Die("--sni takes send or omit");
      arguments.send_sni = value == "send";
    } else if (flag == "--verify") {
      if (value != "enforce" && value != "record")
        Die("--verify takes enforce or record");
      arguments.verification = value == "record"
                                   ? node_rustls::ServerVerification::kRecord
                                   : node_rustls::ServerVerification::kEnforce;
    } else {
      Die("unknown flag " + flag);
    }
  }
  if (arguments.ca.empty() || arguments.cert.empty() || arguments.key.empty() ||
      arguments.server_name.empty() || arguments.payload_size < 2 ||
      arguments.connections < 1) {
    Die("usage: loopback --ca PEM --cert PEM --key PEM --server-name NAME "
        "[--alpn PROTOCOL] [--server-close notify|abrupt] "
        "[--verify enforce|record] [--payload-size N>=2] "
        "[--connections N>=1]");
  }
  return arguments;
}

std::string RustlsErrorText(uint32_t code) {
  char buffer[512];
  size_t length = 0;
  rustls_error(code, buffer, sizeof(buffer), &length);
  return std::string(buffer, length);
}

rustls_io_result ReadFd(void* userdata,
                        uint8_t* buffer,
                        size_t length,
                        size_t* out) noexcept {
  ssize_t count = read(*static_cast<int*>(userdata), buffer, length);
  if (count < 0) return errno;
  *out = static_cast<size_t>(count);
  return 0;
}

rustls_io_result WriteFd(void* userdata,
                         const uint8_t* buffer,
                         size_t length,
                         size_t* out) noexcept {
  ssize_t count = write(*static_cast<int*>(userdata), buffer, length);
  if (count < 0) return errno;
  *out = static_cast<size_t>(count);
  return 0;
}

bool FlushServer(rustls_connection* connection, int fd, ServerReport* report) {
  while (rustls_connection_wants_write(connection)) {
    size_t count = 0;
    int io = rustls_connection_write_tls(connection, WriteFd, &fd, &count);
    if (io != 0) {
      if (report->error.empty())
        report->error = std::string("write: ") + std::strerror(io);
      return false;
    }
  }
  return true;
}

const rustls_server_config* BuildServerConfig(
    const Arguments& arguments,
    std::vector<std::vector<uint8_t>>* presented_chain) {
  std::string chain = ReadFile(arguments.cert);
  std::string key = ReadFile(arguments.key);
  const rustls_certified_key* certified_key = nullptr;
  rustls_result result = rustls_certified_key_build(
      reinterpret_cast<const uint8_t*>(chain.data()), chain.size(),
      reinterpret_cast<const uint8_t*>(key.data()), key.size(),
      &certified_key);
  if (result != RUSTLS_RESULT_OK)
    Die("server certified key: " + RustlsErrorText(result));
  for (size_t i = 0;; i++) {
    const rustls_certificate* certificate =
        rustls_certified_key_get_certificate(certified_key, i);
    if (certificate == nullptr) break;
    const uint8_t* der = nullptr;
    size_t length = 0;
    result = rustls_certificate_get_der(certificate, &der, &length);
    if (result != RUSTLS_RESULT_OK)
      Die("server certificate der: " + RustlsErrorText(result));
    presented_chain->emplace_back(der, der + length);
  }
  rustls_server_config_builder* builder = rustls_server_config_builder_new();
  result = rustls_server_config_builder_set_certified_keys(
      builder, &certified_key, 1);
  rustls_certified_key_free(certified_key);
  if (result != RUSTLS_RESULT_OK)
    Die("server certified keys: " + RustlsErrorText(result));
  if (!arguments.alpn.empty()) {
    rustls_slice_bytes protocol{
        reinterpret_cast<const uint8_t*>(arguments.alpn.data()),
        arguments.alpn.size()};
    result = rustls_server_config_builder_set_alpn_protocols(
        builder, &protocol, 1);
    if (result != RUSTLS_RESULT_OK)
      Die("server alpn: " + RustlsErrorText(result));
  }
  const rustls_server_config* config = nullptr;
  result = rustls_server_config_builder_build(builder, &config);
  if (result != RUSTLS_RESULT_OK)
    Die("server config: " + RustlsErrorText(result));
  return config;
}

void Serve(int listen_fd,
           const rustls_server_config* config,
           const Arguments* arguments,
           ServerReport* report) {
  pollfd ready{listen_fd, POLLIN, 0};
  if (poll(&ready, 1, 10000) != 1) {
    report->harness_error = "accept timed out";
    return;
  }
  int fd = accept(listen_fd, nullptr, nullptr);
  if (fd < 0) {
    int error = errno;
    report->harness_error = std::string("accept: ") + std::strerror(error);
    return;
  }
  timeval receive_timeout{10, 0};
  if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &receive_timeout,
                 sizeof(receive_timeout)) != 0) {
    int error = errno;
    report->harness_error = std::string("setsockopt: ") + std::strerror(error);
    close(fd);
    return;
  }
  rustls_connection* connection = nullptr;
  rustls_result result = rustls_server_connection_new(config, &connection);
  if (result != RUSTLS_RESULT_OK) {
    report->harness_error = "server connection: " + RustlsErrorText(result);
    close(fd);
    return;
  }
  std::vector<uint8_t> plaintext(16384, 0);
  bool done = false;
  while (!done) {
    if (!FlushServer(connection, fd, report)) break;
    size_t count = 0;
    int io = rustls_connection_read_tls(connection, ReadFd, &fd, &count);
    if (io != 0) {
      report->error = std::string("read: ") + std::strerror(io);
      break;
    }
    if (count == 0) {
      report->peer_eof = true;
      break;
    }
    result = rustls_connection_process_new_packets(connection);
    if (result != RUSTLS_RESULT_OK) {
      report->error_code = result;
      report->error = RustlsErrorText(result);
      break;
    }
    if (!rustls_connection_is_handshaking(connection)) {
      report->handshake_complete = true;
      rustls_str name = rustls_server_connection_get_server_name(connection);
      if (name.data != nullptr) report->server_name.assign(name.data, name.len);
    }
    for (;;) {
      size_t received = 0;
      result = rustls_connection_read(
          connection, plaintext.data(), plaintext.size(), &received);
      if (result == RUSTLS_RESULT_PLAINTEXT_EMPTY) break;
      if (result != RUSTLS_RESULT_OK) {
        report->error = RustlsErrorText(result);
        done = true;
        break;
      }
      if (received == 0) {
        report->close_notify = true;
        rustls_connection_send_close_notify(connection);
        done = true;
        break;
      }
      report->received += received;
      size_t echoed = 0;
      while (echoed < received) {
        size_t written = 0;
        result = rustls_connection_write(connection, plaintext.data() + echoed,
                                         received - echoed, &written);
        if (result != RUSTLS_RESULT_OK) {
          report->error = RustlsErrorText(result);
          done = true;
          break;
        }
        echoed += written;
        if (!FlushServer(connection, fd, report)) {
          done = true;
          break;
        }
      }
      if (done) break;
      if (arguments->abrupt_close &&
          report->received >= arguments->payload_size) {
        done = true;
        break;
      }
    }
  }
  FlushServer(connection, fd, report);
  rustls_connection_free(connection);
  close(fd);
}

bool FlushClient(node_rustls::ClientSession* session,
                 int fd,
                 ClientReport* report,
                 bool* blocked) {
  *blocked = false;
  while (session->PendingEncryptedSize() > 0) {
    std::span<const uint8_t> views[8];
    size_t count = session->PeekEncrypted(views, 8);
    iovec vectors[8];
    for (size_t i = 0; i < count; i++) {
      vectors[i].iov_base = const_cast<uint8_t*>(views[i].data());
      vectors[i].iov_len = views[i].size();
    }
    ssize_t written = writev(fd, vectors, static_cast<int>(count));
    if (written > 0) {
      session->ConsumeEncrypted(static_cast<size_t>(written));
      continue;
    }
    int error = errno;
    if (written < 0 && error == EINTR) continue;
    if (written < 0 && (error == EAGAIN || error == EWOULDBLOCK)) {
      *blocked = true;
      return true;
    }
    report->socket_error = std::strerror(error);
    return false;
  }
  return true;
}

std::vector<uint8_t> Payload(size_t size) {
  std::vector<uint8_t> payload(size);
  for (size_t i = 0; i < size; i++)
    payload[i] = static_cast<uint8_t>((i * 131 + 7) & 0xff);
  return payload;
}

void RunClient(int fd,
               const node_rustls::ClientContext& context,
               const Arguments& arguments,
               const std::vector<uint8_t>& payload,
               ClientReport* report) {
  node_rustls::Error error;
  node_rustls::ClientSessionOptions options;
  options.server_name = arguments.server_name;
  if (!arguments.alpn.empty()) options.alpn_protocols.push_back(arguments.alpn);
  std::unique_ptr<node_rustls::ClientSession> session =
      node_rustls::ClientSession::Create(context, options, &error);
  if (!session) {
    report->error = error;
    return;
  }

  size_t written = 0;
  session->WritePlaintext(payload.data(), payload.size() / 2, &written);
  report->early_accepted = written;

  std::vector<uint8_t> plaintext(16384, 0);
  std::vector<uint8_t> incoming(65536);
  std::vector<uint8_t> batch;
  bool batch_fed = false;
  auto feed = [&](const uint8_t* data, size_t length) {
    report->largest_feed = std::max(report->largest_feed, length);
    session->ReceiveEncrypted(data, length);
  };
  bool close_sent = false;
  bool reading = true;
  auto deadline = Clock::now() + kTimeout;
  for (;;) {
    auto now = Clock::now();
    if (now >= deadline) {
      report->harness_error = "client timed out";
      break;
    }
    if (session->TakeHandshakeDone()) report->handshake_complete = true;
    if (report->handshake_complete && written < payload.size() &&
        !session->error()) {
      size_t accepted = 0;
      if (session->WritePlaintext(payload.data() + written,
                                  payload.size() - written, &accepted)) {
        written += accepted;
      }
    }
    while (reading && !session->error()) {
      size_t length = 0;
      node_rustls::ReadResult result =
          session->ReadPlaintext(plaintext.data(), plaintext.size(), &length);
      if (result == node_rustls::ReadResult::kData) {
        report->received.insert(report->received.end(), plaintext.begin(),
                                plaintext.begin() + length);
        continue;
      }
      if (result == node_rustls::ReadResult::kClosed) {
        report->close = "clean";
        reading = false;
      } else if (result == node_rustls::ReadResult::kTruncated) {
        report->close = "truncated";
        reading = false;
      }
      break;
    }
    if (session->TakeHandshakeDone()) report->handshake_complete = true;
    if (!close_sent && reading && !session->error() &&
        report->received.size() >= payload.size()) {
      session->SendCloseNotify();
      close_sent = true;
    }
    bool blocked = false;
    bool socket_ok = FlushClient(session.get(), fd, report, &blocked);
    bool finished = session->error() != nullptr || !reading;
    if (!socket_ok || (finished && session->PendingEncryptedSize() == 0)) break;

    auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline - now);
    pollfd ready{fd, static_cast<short>(POLLIN | (blocked ? POLLOUT : 0)), 0};
    int polled = poll(&ready, 1, static_cast<int>(remaining.count()));
    int poll_error = errno;
    if (polled < 0 && poll_error != EINTR) {
      report->harness_error = std::string("poll: ") + std::strerror(poll_error);
      break;
    }
    if (polled <= 0 || !(ready.revents & (POLLIN | POLLHUP | POLLERR)))
      continue;
    ssize_t count = read(fd, incoming.data(), incoming.size());
    int read_error = errno;
    if (count > 0) {
      if (!report->handshake_complete || batch_fed) {
        feed(incoming.data(), static_cast<size_t>(count));
        continue;
      }
      batch.insert(batch.end(), incoming.begin(), incoming.begin() + count);
      if (arguments.abrupt_close || batch.size() < payload.size()) continue;
      feed(batch.data(), batch.size());
      batch_fed = true;
      continue;
    }
    if (count < 0 &&
        (read_error == EAGAIN || read_error == EWOULDBLOCK ||
         read_error == EINTR)) {
      continue;
    }
    if (count < 0) report->socket_error = std::strerror(read_error);
    if (!batch.empty() && !batch_fed) {
      feed(batch.data(), batch.size());
      batch_fed = true;
    }
    session->ReceiveEof();
  }
  if (session->error()) report->error = *session->error();
  report->protocol = session->ProtocolVersion();
  report->cipher = session->CipherSuiteName();
  report->alpn = session->AlpnProtocol();
  report->verdict = session->ServerCertVerdict();
  for (std::span<const uint8_t> certificate : session->PeerCertificates())
    report->peer_certificates.emplace_back(certificate.begin(),
                                           certificate.end());
}

int Listen(uint16_t* port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) DieErrno("socket");
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = 0;
  if (bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0)
    DieErrno("bind");
  if (listen(fd, 1) != 0) DieErrno("listen");
  socklen_t length = sizeof(address);
  if (getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) != 0)
    DieErrno("getsockname");
  *port = ntohs(address.sin_port);
  return fd;
}

int Connect(uint16_t port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) DieErrno("socket");
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = htons(port);
  if (connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0)
    DieErrno("connect");
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0)
    DieErrno("fcntl");
  return fd;
}

std::string OneLine(const std::string& text) {
  std::string out;
  for (char c : text) out += (c == '\n' || c == '\r') ? ' ' : c;
  return out;
}

std::string CheckText(const std::optional<node_rustls::Error>& error) {
  return error ? std::to_string(error->code) : "ok";
}

void WriteReport(std::ostringstream& out,
                 const std::string& client_prefix,
                 const std::string& server_prefix,
                 const ClientReport& client,
                 const ServerReport& server,
                 const std::vector<uint8_t>& payload,
                 const std::vector<std::vector<uint8_t>>& presented_chain) {
  out << client_prefix << "handshake="
      << (client.handshake_complete ? "complete" : "failed") << "\n";
  char protocol[8];
  std::snprintf(protocol, sizeof(protocol), "0x%04x", client.protocol);
  out << client_prefix << "protocol=" << protocol << "\n";
  out << client_prefix << "cipher=" << client.cipher << "\n";
  out << client_prefix << "alpn=" << client.alpn << "\n";
  out << client_prefix << "early_accepted=" << client.early_accepted << "\n";
  out << client_prefix << "largest_feed=" << client.largest_feed << "\n";
  out << client_prefix << "received=" << client.received.size() << "\n";
  out << client_prefix << "echo="
      << (client.received == payload ? "match" : "mismatch") << "\n";
  out << client_prefix << "close=" << client.close << "\n";
  out << client_prefix << "verdict_chain="
      << (client.verdict ? CheckText(client.verdict->chain_error)
                         : "unavailable")
      << "\n";
  out << client_prefix << "verdict_name="
      << (client.verdict ? CheckText(client.verdict->name_error)
                         : "unavailable")
      << "\n";
  out << client_prefix << "peer_chain="
      << (client.peer_certificates.empty()
              ? "absent"
              : client.peer_certificates == presented_chain ? "match"
                                                             : "mismatch")
      << "\n";
  if (client.error) {
    out << client_prefix << "error_code=" << client.error->code << "\n";
    out << client_prefix << "error_cert="
        << (client.error->certificate_error ? 1 : 0) << "\n";
    out << client_prefix << "error=" << OneLine(client.error->message) << "\n";
  }
  if (!client.socket_error.empty())
    out << client_prefix << "socket_error=" << OneLine(client.socket_error)
        << "\n";
  out << server_prefix << "handshake="
      << (server.handshake_complete ? "complete" : "failed") << "\n";
  out << server_prefix << "server_name=" << server.server_name << "\n";
  out << server_prefix << "received=" << server.received << "\n";
  out << server_prefix << "close_notify=" << (server.close_notify ? 1 : 0)
      << "\n";
  out << server_prefix << "peer_eof=" << (server.peer_eof ? 1 : 0) << "\n";
  if (server.error_code != 0)
    out << server_prefix << "error_code=" << server.error_code << "\n";
  if (!server.error.empty())
    out << server_prefix << "error=" << OneLine(server.error) << "\n";
}

}  // namespace

int main(int argc, char** argv) {
  if (std::signal(SIGPIPE, SIG_IGN) == SIG_ERR) Die("cannot ignore SIGPIPE");
  Arguments arguments = ParseArguments(argc, argv);
  std::vector<std::vector<uint8_t>> presented_chain;
  const rustls_server_config* server_config =
      BuildServerConfig(arguments, &presented_chain);
  std::vector<uint8_t> payload = Payload(arguments.payload_size);

  node_rustls::Error context_error;
  std::string roots = ReadFile(arguments.ca);
  node_rustls::TrustSources sources;
  sources.bundled = {roots};
  auto trust_store = node_rustls::TrustStore::Build(sources, &context_error);
  std::unique_ptr<node_rustls::ClientContext> context;
  if (trust_store)
    context = node_rustls::ClientContext::Create(
        {*trust_store, arguments.verification,
         arguments.send_sni ? node_rustls::ServerNameIndication::kSend
                            : node_rustls::ServerNameIndication::kOmit,
         arguments.versions, arguments.cipher_suites},
        &context_error);

  uint16_t port = 0;
  int listen_fd = Listen(&port);
  std::vector<ServerReport> servers(arguments.connections);
  std::vector<ClientReport> clients(arguments.connections);
  std::thread server_thread([&] {
    for (ServerReport& server : servers)
      Serve(listen_fd, server_config, &arguments, &server);
  });
  for (ClientReport& client : clients) {
    int fd = Connect(port);
    if (context) {
      RunClient(fd, *context, arguments, payload, &client);
    } else {
      client.error = context_error;
    }
    close(fd);
  }
  server_thread.join();
  close(listen_fd);
  context.reset();
  rustls_server_config_free(server_config);

  std::ostringstream out;
  for (size_t i = 0; i < clients.size(); i++) {
    std::string suffix = i == 0 ? "" : std::to_string(i + 1);
    WriteReport(out, "client" + suffix + ".", "server" + suffix + ".",
                clients[i], servers[i], payload, presented_chain);
  }
  std::fputs(out.str().c_str(), stdout);

  for (const ClientReport& client : clients)
    if (!client.harness_error.empty()) Die(client.harness_error);
  for (const ServerReport& server : servers)
    if (!server.harness_error.empty()) Die(server.harness_error);
  return 0;
}
