#include <node_api.h>
#include <openssl/crypto.h>

namespace {
napi_value InitHeap(napi_env env, napi_callback_info) {
  napi_value result;
  napi_get_boolean(env, CRYPTO_secure_malloc_init(32768, 16) == 1, &result);
  return result;
}
napi_value Used(napi_env env, napi_callback_info) {
  napi_value result;
  napi_create_double(env, static_cast<double>(CRYPTO_secure_used()), &result);
  return result;
}
napi_value Done(napi_env env, napi_callback_info) {
  napi_value result;
  napi_get_boolean(env, CRYPTO_secure_malloc_done() == 1, &result);
  return result;
}
napi_value IsSecure(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
  napi_typedarray_type type;
  size_t length;
  void* data;
  napi_value buffer;
  size_t offset;
  napi_value result;
  if (argc != 1 || napi_get_typedarray_info(env, argv[0], &type, &length, &data, &buffer, &offset) != napi_ok) {
    napi_throw_type_error(env, nullptr, "expected a typed array");
    return nullptr;
  }
  napi_get_boolean(env, CRYPTO_secure_allocated(data) == 1, &result);
  return result;
}
napi_value Initialize(napi_env env, napi_value exports) {
  const napi_property_descriptor methods[] = {
      {"init", nullptr, InitHeap, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"used", nullptr, Used, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"done", nullptr, Done, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"isSecure", nullptr, IsSecure, nullptr, nullptr, nullptr, napi_default, nullptr},
  };
  napi_define_properties(env, exports, sizeof(methods) / sizeof(methods[0]), methods);
  return exports;
}
}  // namespace
NAPI_MODULE(NODE_GYP_MODULE_NAME, Initialize)
