#ifndef NODE_BUILD_TLS_NODE_PEER_CERTIFICATE_H_
#define NODE_BUILD_TLS_NODE_PEER_CERTIFICATE_H_

#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "v8.h"

namespace node {
class Environment;
namespace crypto {

v8::MaybeLocal<v8::Object> RustlsPeerX509Certificate(
    Environment* env, const std::vector<std::span<const uint8_t>>& chain);

int RustlsUnknownIssuerError(const std::vector<std::span<const uint8_t>>& chain);

v8::MaybeLocal<v8::Value> RustlsPeerCertificate(
    Environment* env,
    const std::vector<std::span<const uint8_t>>& chain,
    bool detailed,
    const std::vector<std::string>& roots = {});

}
}

#endif
