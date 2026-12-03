#include <cassert>
#include <string>
#include <vector>

#include "trust_state.h"

using node_rustls::CertificateTrust;
using node_rustls::ContextTrust;

int main() {
  ContextTrust defaults;
  defaults.AddCertificate("bundled", CertificateTrust::kUnrestricted);
  defaults.AddCertificate("extra", CertificateTrust::kUnrestricted);
  ContextTrust explicit_ca;
  explicit_ca.AddCertificate("explicit", CertificateTrust::kUnrestricted);
  assert(explicit_ca.certificates() == std::vector<std::string_view>{"explicit"});
  ContextTrust inherited = defaults;
  assert(!defaults.allow_partial_chain());
  inherited.AllowPartialChain();
  assert(inherited.allow_partial_chain());
  assert(!defaults.allow_partial_chain());
  inherited.AddCertificate("explicit", CertificateTrust::kUnrestricted);
  inherited.AddCertificate("explicit", CertificateTrust::kAuxiliaryRestrictions);
  assert(inherited.certificates() == (std::vector<std::string_view>{"bundled", "extra", "explicit"}));
  assert(inherited.has_auxiliary_restrictions());
  ContextTrust restricted;
  restricted.AddCertificate("restricted", CertificateTrust::kAuxiliaryRestrictions);
  assert(restricted.has_auxiliary_restrictions());
  inherited.SetDefaultCrls(std::vector<std::string>{"default"});
  assert(!inherited.has_crls());
  inherited.AddCrl("crl");
  inherited.AddCrl("default");
  assert(inherited.has_crls());
  assert(!defaults.has_crls());
  assert(inherited.crls() == (std::vector<std::string>{"default", "crl"}));
  ContextTrust invalid_default;
  invalid_default.SetDefaultCrls(std::nullopt);
  assert(!invalid_default.encoding_failed());
  invalid_default.AddCrl("explicit");
  assert(invalid_default.encoding_failed());
  inherited.SetOpenSslPaths("first:second", nullptr);
  assert(inherited.openssl_directories() == "first:second");
  assert(!defaults.openssl_directories());
  inherited.FailEncoding();
  assert(inherited.encoding_failed());
  assert(!defaults.encoding_failed());
  inherited = explicit_ca;
  assert(!inherited.has_crls());
  assert(!inherited.openssl_directories());
  assert(!inherited.encoding_failed());
}
