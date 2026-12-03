#ifndef NODE_BUILD_TLS_CIPHER_CONFIG_H_
#define NODE_BUILD_TLS_CIPHER_CONFIG_H_

#include <algorithm>
#include <cstdint>
#include <iterator>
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

  bool SetTls12(std::string_view expression, bool* stock_match = nullptr) {
    std::vector<uint16_t> order{0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc02b, 0xc02f};
    std::vector<uint16_t> active;
    std::vector<uint64_t> stock_available(std::begin(stock_classes_), std::end(stock_classes_));
    std::vector<uint64_t> stock_active;
    const bool empty_expression = expression.empty();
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
      uint64_t required_stock_selectors = 0;
      bool is_default = token == "DEFAULT";
      bool first = true;
      while (true) {
        auto plus = token.find('+');
        auto part = token.substr(0, plus);
        auto group = Select(part);
        auto stock_index = StockSelectorIndex(part);
        if (!group || !stock_index || (part == "DEFAULT" && !first)) return false;
        required_stock_selectors |= uint64_t{1} << *stock_index;
        if (first) { matches = std::move(*group); first = false; }
        else {
          std::erase_if(matches, [&](auto id) { return !Contains(*group, id); });
        }
        if (plus == std::string_view::npos) break;
        token.remove_prefix(plus + 1);
      }
      if (is_default) {
        std::erase_if(stock_available, [&](auto item) {
          return (item & required_stock_selectors) != required_stock_selectors;
        });
      }
      for (auto item : stock_available) {
        if ((item & required_stock_selectors) != required_stock_selectors) continue;
        auto at = std::find(stock_active.begin(), stock_active.end(), item);
        if (op == '!' || op == '-') {
          if (at != stock_active.end()) stock_active.erase(at);
        } else if (op == 0 && at == stock_active.end()) {
          stock_active.push_back(item);
        }
      }
      if (op == '!') {
        std::erase_if(stock_available, [&](auto item) {
          return (item & required_stock_selectors) == required_stock_selectors;
        });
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
    if (stock_match) *stock_match = empty_expression || !stock_active.empty();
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

  std::vector<uint16_t> suites() const {
    auto result = tls13_;
    result.insert(result.end(), tls12_.begin(), tls12_.end());
    return result;
  }

 private:
  // Each class represents stock suites that are indistinguishable under the
  // supported selectors. Bit positions correspond to selectors_.
  struct Selector { std::string_view name; uint8_t supported; };
  static constexpr Selector selectors_[] = {
      {"HIGH", 0x3f},
      {"DEFAULT", 0x3f},
      {"ALL", 0x3f},
      {"ECDHE", 0x3f},
      {"kEECDH", 0x3f},
      {"AESGCM", 0x33},
      {"AES", 0x33},
      {"AES128", 0x30},
      {"AES256", 0x03},
      {"CHACHA20", 0x0c},
      {"aRSA", 0x2a},
      {"aECDSA", 0x15},
      {"aNULL", 0x00},
      {"eNULL", 0x00},
      {"EXPORT", 0x00},
      {"DES", 0x00},
      {"RC4", 0x00},
      {"MD5", 0x00},
      {"PSK", 0x00},
      {"SRP", 0x00},
      {"CAMELLIA", 0x00},
      {"DHE-RSA-AES128-GCM-SHA256", 0x00},
      {"ECDHE-RSA-AES128-SHA256", 0x00},
      {"DHE-RSA-AES128-SHA256", 0x00},
      {"ECDHE-RSA-AES256-SHA384", 0x00},
      {"DHE-RSA-AES256-SHA384", 0x00},
      {"ECDHE-RSA-AES256-SHA256", 0x00},
      {"DHE-RSA-AES256-SHA256", 0x00},
      {"ECDHE-ECDSA-AES256-GCM-SHA384", 0x01},
      {"ECDHE-RSA-AES256-GCM-SHA384", 0x02},
      {"ECDHE-ECDSA-CHACHA20-POLY1305", 0x04},
      {"ECDHE-RSA-CHACHA20-POLY1305", 0x08},
      {"ECDHE-ECDSA-AES128-GCM-SHA256", 0x10},
      {"ECDHE-RSA-AES128-GCM-SHA256", 0x20},
  };
  static constexpr uint64_t stock_classes_[] = {
      0x000000005ULL,
      0x0000000c5ULL,
      0x0000000e5ULL,
      0x000000145ULL,
      0x000000165ULL,
      0x000000405ULL,
      0x00000041dULL,
      0x0000004c4ULL,
      0x0000004c5ULL,
      0x0000004c7ULL,
      0x0000004dfULL,
      0x0000004e7ULL,
      0x000000544ULL,
      0x000000545ULL,
      0x000000547ULL,
      0x00000055fULL,
      0x000000567ULL,
      0x000000607ULL,
      0x00000081dULL,
      0x0000008dcULL,
      0x0000008ddULL,
      0x0000008dfULL,
      0x00000095cULL,
      0x00000095dULL,
      0x00000095fULL,
      0x0000010c5ULL,
      0x0000010d5ULL,
      0x0000010e5ULL,
      0x000001145ULL,
      0x000001155ULL,
      0x000001165ULL,
      0x000002400ULL,
      0x000002418ULL,
      0x000002818ULL,
      0x000003010ULL,
      0x000022400ULL,
      0x000040005ULL,
      0x0000400c4ULL,
      0x0000400c5ULL,
      0x0000400c7ULL,
      0x0000400e7ULL,
      0x000040144ULL,
      0x000040145ULL,
      0x000040147ULL,
      0x000040167ULL,
      0x000040207ULL,
      0x000040405ULL,
      0x0000404c7ULL,
      0x0000404e7ULL,
      0x000040547ULL,
      0x000040567ULL,
      0x000040607ULL,
      0x000042000ULL,
      0x000042400ULL,
      0x0000800c5ULL,
      0x0000800c7ULL,
      0x000080145ULL,
      0x000080147ULL,
      0x0000804c7ULL,
      0x000080547ULL,
      0x000100005ULL,
      0x000100405ULL,
      0x00010041dULL,
      0x00010081dULL,
      0x000101005ULL,
      0x000140005ULL,
      0x000140405ULL,
      0x0002004e7ULL,
      0x0004004dfULL,
      0x0008004c7ULL,
      0x00100055fULL,
      0x008000547ULL,
      0x01000097fULL,
      0x02000057fULL,
      0x040000a1fULL,
      0x08000061fULL,
      0x1000008ffULL,
      0x2000004ffULL,
  };
  static std::optional<size_t> StockSelectorIndex(std::string_view name) {
    for (size_t i = 0; i < std::size(selectors_); i++)
      if (selectors_[i].name == name) return i;
    return std::nullopt;
  }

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
    auto index = StockSelectorIndex(name);
    if (!index) return std::nullopt;
    std::vector<uint16_t> result;
    for (size_t i = 0; i < std::size(tls12_names_); i++)
      if (selectors_[*index].supported & (uint8_t{1} << i)) result.push_back(tls12_names_[i].first);
    return result;
  }
  std::vector<uint16_t> tls12_;
  std::vector<uint16_t> tls13_;
};

}

#endif
