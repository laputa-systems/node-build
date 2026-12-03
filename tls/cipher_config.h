#ifndef NODE_BUILD_TLS_CIPHER_CONFIG_H_
#define NODE_BUILD_TLS_CIPHER_CONFIG_H_

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string_view>
#include <utility>
#include <vector>

namespace node_rustls {

class CipherConfig {
 public:
  CipherConfig() : tls12_({0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc02b, 0xc02f}),
                   tls13_({0x1302, 0x1303, 0x1301}) {}

  static std::string_view Tls12Name(uint16_t id) {
    for (const auto& suite : tls12_names_) if (suite.first == id) return suite.second;
    return {};
  }

  bool SetTls12(std::string_view expression) {
    std::vector<uint16_t> order{0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc02b, 0xc02f};
    std::vector<uint16_t> active;
    bool first_rule = true;
    while (!expression.empty()) {
      auto end = expression.find(':');
      auto token = expression.substr(0, end);
      expression = end == std::string_view::npos ? std::string_view{} : expression.substr(end + 1);
      if (token.empty()) continue;
      char op = token.front();
      if (op == '!' || op == '-' || op == '+') token.remove_prefix(1);
      else op = 0;
      if (token.empty() || (token.find("DEFAULT") != std::string_view::npos &&
                            (token != "DEFAULT" || !first_rule || op != 0))) return false;
      first_rule = false;
      std::vector<uint16_t> matches;
      bool first = true;
      while (true) {
        auto plus = token.find('+');
        auto part = token.substr(0, plus);
        auto group = Select(part);
        if (!group || (part == "DEFAULT" && !first)) return false;
        if (first) { matches = std::move(*group); first = false; }
        else {
          std::erase_if(matches, [&](auto id) { return !Contains(*group, id); });
        }
        if (plus == std::string_view::npos) break;
        token.remove_prefix(plus + 1);
      }
      std::vector<uint16_t> moved;
      for (auto id : order) {
        if (!Contains(matches, id)) continue;
        if (op == '!' || (op == '-' && Contains(active, id)) ||
            (op == '+' && Contains(active, id)) ||
            (op == 0 && !Contains(active, id))) moved.push_back(id);
      }
      std::erase_if(order, [&](auto id) { return Contains(moved, id); });
      if (op == '!') {
        std::erase_if(active, [&](auto id) { return Contains(moved, id); });
      } else if (op == '-') {
        std::erase_if(active, [&](auto id) { return Contains(moved, id); });
        order.insert(order.begin(), moved.begin(), moved.end());
      } else {
        order.insert(order.end(), moved.begin(), moved.end());
        if (op == 0) active.insert(active.end(), moved.begin(), moved.end());
      }
    }
    std::vector<uint16_t> selected;
    for (auto id : order) if (Contains(active, id)) selected.push_back(id);
    tls12_ = std::move(selected);
    return true;
  }

  bool SetTls13(std::string_view expression) {
    std::vector<uint16_t> selected;
    while (!expression.empty()) {
      auto end = expression.find(':');
      auto token = expression.substr(0, end);
      expression = end == std::string_view::npos ? std::string_view{} : expression.substr(end + 1);
      uint16_t id = token == "TLS_AES_256_GCM_SHA384" ? 0x1302 :
                    token == "TLS_CHACHA20_POLY1305_SHA256" ? 0x1303 :
                    token == "TLS_AES_128_GCM_SHA256" ? 0x1301 : 0;
      if (!id) return false;
      if (!Contains(selected, id)) selected.push_back(id);
    }
    tls13_ = std::move(selected);
    return true;
  }

  bool tls12_empty() const { return tls12_.empty(); }

  std::vector<uint16_t> suites() const {
    auto result = tls13_;
    result.insert(result.end(), tls12_.begin(), tls12_.end());
    return result;
  }

 private:
  static constexpr std::pair<uint16_t, std::string_view> tls12_names_[] = {
      {0xc02c, "ECDHE-ECDSA-AES256-GCM-SHA384"},
      {0xc030, "ECDHE-RSA-AES256-GCM-SHA384"},
      {0xcca9, "ECDHE-ECDSA-CHACHA20-POLY1305"},
      {0xcca8, "ECDHE-RSA-CHACHA20-POLY1305"},
      {0xc02b, "ECDHE-ECDSA-AES128-GCM-SHA256"},
      {0xc02f, "ECDHE-RSA-AES128-GCM-SHA256"},
  };
  static bool Contains(const std::vector<uint16_t>& values, uint16_t value) {
    return std::find(values.begin(), values.end(), value) != values.end();
  }
  static std::optional<std::vector<uint16_t>> Select(std::string_view name) {
    const std::vector<uint16_t> all{0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc02b, 0xc02f};
    if (name == "HIGH" || name == "DEFAULT" || name == "ALL" || name == "ECDHE" || name == "kEECDH") return all;
    if (name == "AESGCM" || name == "AES") return std::vector<uint16_t>{0xc02c, 0xc030, 0xc02b, 0xc02f};
    if (name == "AES128") return std::vector<uint16_t>{0xc02b, 0xc02f};
    if (name == "AES256") return std::vector<uint16_t>{0xc02c, 0xc030};
    if (name == "CHACHA20") return std::vector<uint16_t>{0xcca9, 0xcca8};
    if (name == "aRSA") return std::vector<uint16_t>{0xc030, 0xcca8, 0xc02f};
    if (name == "aECDSA") return std::vector<uint16_t>{0xc02c, 0xcca9, 0xc02b};
    for (const auto& [id, cipher] : tls12_names_)
      if (name == cipher) return std::vector<uint16_t>{id};
    if (name == "aNULL" || name == "eNULL" || name == "EXPORT" || name == "DES" || name == "RC4" || name == "MD5" || name == "PSK" || name == "SRP" || name == "CAMELLIA" || name == "DHE-RSA-AES128-GCM-SHA256" || name == "ECDHE-RSA-AES128-SHA256" || name == "DHE-RSA-AES128-SHA256" || name == "ECDHE-RSA-AES256-SHA384" || name == "DHE-RSA-AES256-SHA384" || name == "ECDHE-RSA-AES256-SHA256" || name == "DHE-RSA-AES256-SHA256") return std::vector<uint16_t>{};
    return std::nullopt;
  }
  std::vector<uint16_t> tls12_;
  std::vector<uint16_t> tls13_;
};

}

#endif
