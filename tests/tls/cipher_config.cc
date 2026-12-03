#include <cassert>
#include <cstdint>
#include <vector>
#include "cipher_config.h"

using node_rustls::CipherConfig;

int main() {
  CipherConfig config;
  assert(config.SetTls12("ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:HIGH:!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5:!PSK:!SRP:!CAMELLIA"));
  assert(config.SetTls13("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"));
  assert(config.suites() == (std::vector<uint16_t>{0x1302, 0x1303, 0x1301, 0xc02f, 0xc02b, 0xc02c, 0xc030, 0xcca9, 0xcca8}));
  assert(config.SetTls12("HIGH:!AES128:AES128"));
  assert(config.suites() == (std::vector<uint16_t>{0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0xcca9, 0xcca8}));
  assert(config.SetTls12("HIGH:-AES128:AES128"));
  assert(config.suites() == (std::vector<uint16_t>{0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc02b, 0xc02f}));
  assert(config.SetTls12("ECDHE+aECDSA:+AES256"));
  assert(config.suites() == (std::vector<uint16_t>{0x1302, 0x1303, 0x1301, 0xcca9, 0xc02b, 0xc02c}));
  assert(config.SetTls12("!CHACHA20:AES128:-ALL:AES"));
  assert(config.suites() == (std::vector<uint16_t>{0x1302, 0x1303, 0x1301, 0xc02b, 0xc02f, 0xc02c, 0xc030}));
  bool stock_match = false;
  assert(config.SetTls12("aNULL", &stock_match));
  assert(stock_match);
  assert(config.suites() == (std::vector<uint16_t>{0x1302, 0x1303, 0x1301}));
  assert(config.SetTls12("HIGH:!HIGH", &stock_match));
  assert(!stock_match);
  assert(config.SetTls12("DEFAULT:-ALL:aNULL", &stock_match));
  assert(!stock_match);
  assert(config.SetTls12("DEFAULT:-ALL:SRP", &stock_match));
  assert(stock_match);
  assert(!config.SetTls12("aNULL:INVALID", &stock_match));
  assert(stock_match);
  assert(config.SetTls12("HIGH:-AES128:AES128"));
  const auto saved = config.suites();
  assert(!config.SetTls12("HIGH:@STRENGTH"));
  assert(!config.SetTls12("HIGH:DEFAULT"));
  assert(config.suites() == saved);
  assert(!config.SetTls13("TLS_AES_128_GCM_SHA256:unknown"));
  assert(config.suites() == saved);
  assert(config.SetTls12(""));
  assert(config.suites() == (std::vector<uint16_t>{0x1302, 0x1303, 0x1301}));
}
