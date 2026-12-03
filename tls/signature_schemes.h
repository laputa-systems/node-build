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

enum class SignatureListValidity { kValid, kInvalid, kNoAlgorithms };

inline bool EqualAsciiCaseInsensitive(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (size_t i = 0; i < a.size(); i++) {
    auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c; };
    if (lower(a[i]) != lower(b[i])) return false;
  }
  return true;
}

// The pinned stock provider's built-in names include schemes the rustls
// provider does not implement. Recognize them before reporting unsupported.
inline bool IsStockSignatureScheme(std::string_view name) {
  for (const auto& scheme : kSignatureSchemeNames) {
    if (EqualAsciiCaseInsensitive(name, scheme.iana)) return true;
  }
  constexpr std::string_view other_names[] = {
      "ed448", "mldsa44", "mldsa65", "mldsa87",
      "ecdsa_secp521r1_sha512", "ecdsa_sha224", "ecdsa_sha1",
      "ecdsa_brainpoolP256r1tls13_sha256", "ecdsa_brainpoolP384r1tls13_sha384",
      "ecdsa_brainpoolP512r1tls13_sha512", "ecdsa_brainpoolP256r1_sha256",
      "ecdsa_brainpoolP384r1_sha384", "ecdsa_brainpoolP512r1_sha512",
      "rsa_pss_pss_sha256", "rsa_pss_pss_sha384", "rsa_pss_pss_sha512",
      "rsa_pkcs1_sha224", "rsa_pkcs1_sha1", "dsa_sha1", "dsa_sha224",
      "dsa_sha256", "dsa_sha384", "dsa_sha512",
  };
  for (auto other : other_names)
    if (EqualAsciiCaseInsensitive(name, other)) return true;
  auto plus = name.find('+');
  if (plus == std::string_view::npos || name.find('+', plus + 1) != std::string_view::npos)
    return false;
  auto first = name.substr(0, plus);
  auto second = name.substr(plus + 1);
  auto is_sign = [](std::string_view part) {
    return EqualAsciiCaseInsensitive(part, "RSA") || EqualAsciiCaseInsensitive(part, "RSA-PSS") ||
           EqualAsciiCaseInsensitive(part, "PSS") || EqualAsciiCaseInsensitive(part, "ECDSA") ||
           EqualAsciiCaseInsensitive(part, "DSA");
  };
  if (!is_sign(first) && is_sign(second)) std::swap(first, second);
  if (!is_sign(first)) return false;
  bool pss = EqualAsciiCaseInsensitive(first, "PSS") || EqualAsciiCaseInsensitive(first, "RSA-PSS");
  auto hash = [second](std::string_view upper, std::string_view lower) {
    return second == upper || second == lower;
  };
  return hash("SHA256", "sha256") || hash("SHA384", "sha384") || hash("SHA512", "sha512") ||
         (!pss && (hash("SHA1", "sha1") || hash("SHA224", "sha224")));
}

inline SignatureListValidity ValidateStockSignatureList(std::string_view input) {
  input = input.substr(0, input.find('\0'));
  bool found = false;
  while (true) {
    auto end = input.find(':');
    auto token = input.substr(0, end);
    auto space = [](char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'; };
    while (!token.empty() && space(token.front())) token.remove_prefix(1);
    while (!token.empty() && space(token.back())) token.remove_suffix(1);
    if (token.empty()) return SignatureListValidity::kInvalid;
    bool optional = token.front() == '?';
    if (optional) token.remove_prefix(1);
    if (token.size() >= 40) return SignatureListValidity::kInvalid;
    if (IsStockSignatureScheme(token)) found = true;
    else if (!optional) return SignatureListValidity::kInvalid;
    if (end == std::string_view::npos) break;
    input.remove_prefix(end + 1);
  }
  return found ? SignatureListValidity::kValid : SignatureListValidity::kNoAlgorithms;
}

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
