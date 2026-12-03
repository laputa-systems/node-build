#ifndef NODE_BUILD_TLS_SIGNATURE_SCHEMES_H_
#define NODE_BUILD_TLS_SIGNATURE_SCHEMES_H_

#include <array>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace node_rustls {

struct SignatureSchemeName {
  std::string_view openssl;
  std::string_view iana;
  uint16_t id;
};

inline constexpr std::array kSignatureSchemeNames{
    SignatureSchemeName{"RSA-PSS+SHA256", "rsa_pss_rsae_sha256", 0x0804},
    SignatureSchemeName{"RSA-PSS+SHA384", "rsa_pss_rsae_sha384", 0x0805},
    SignatureSchemeName{"RSA-PSS+SHA512", "rsa_pss_rsae_sha512", 0x0806},
    SignatureSchemeName{"RSA+SHA256", "rsa_pkcs1_sha256", 0x0401},
    SignatureSchemeName{"RSA+SHA384", "rsa_pkcs1_sha384", 0x0501},
    SignatureSchemeName{"RSA+SHA512", "rsa_pkcs1_sha512", 0x0601},
    SignatureSchemeName{"ECDSA+SHA256", "ecdsa_secp256r1_sha256", 0x0403},
    SignatureSchemeName{"ECDSA+SHA384", "ecdsa_secp384r1_sha384", 0x0503},
    SignatureSchemeName{"Ed25519", "ed25519", 0x0807},
};

inline std::optional<std::vector<uint16_t>> ParseSignatureSchemes(std::string_view input) {
  std::vector<uint16_t> schemes;
  while (!input.empty()) {
    auto delimiter = input.find(':');
    auto name = input.substr(0, delimiter);
    bool matched = false;
    for (const auto& scheme : kSignatureSchemeNames) {
      if (name == scheme.openssl || name == scheme.iana ||
          (name == "ED25519" && scheme.id == 0x0807)) {
        schemes.push_back(scheme.id);
        matched = true;
        break;
      }
    }
    if (!matched) return std::nullopt;
    if (delimiter == std::string_view::npos) break;
    input.remove_prefix(delimiter + 1);
    if (input.empty()) return std::nullopt;
  }
  if (schemes.empty()) return std::nullopt;
  return schemes;
}

inline std::string_view SignatureSchemeDisplayName(uint16_t id) {
  for (const auto& scheme : kSignatureSchemeNames) {
    if (scheme.id == id) return id == 0x0807 ? "Ed25519+UNDEF" : scheme.openssl;
  }
  return {};
}

}

#endif
