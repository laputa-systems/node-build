#include <node.h>
#include <openssl/ssl.h>

namespace {
int app_data_sentinel;

SSL_CTX* Context(v8::Isolate* isolate, v8::Local<v8::Value> value) {
  if (value->IsExternal()) {
    return static_cast<SSL_CTX*>(
        value.As<v8::External>()->Value(v8::kExternalPointerTypeTagDefault));
  }
  return node::crypto::GetSSLCtx(isolate->GetCurrentContext(), value);
}

bool HasLegacyDefaults(SSL_CTX* context) {
  if (context == nullptr) return false;
  uint64_t options = SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3;
#if OPENSSL_VERSION_MAJOR >= 3
  options |= SSL_OP_ALLOW_CLIENT_RENEGOTIATION;
#endif
  const int cache = SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_SERVER |
                    SSL_SESS_CACHE_NO_INTERNAL | SSL_SESS_CACHE_NO_AUTO_CLEAR;
  return (SSL_CTX_get_options(context) & options) == options &&
         (SSL_CTX_get_mode(context) & SSL_MODE_NO_AUTO_CHAIN) == 0 &&
         SSL_CTX_get_session_cache_mode(context) == cache &&
         SSL_CTX_get_app_data(context) != nullptr;
}

void GetContext(const v8::FunctionCallbackInfo<v8::Value>& args) {
  v8::Isolate* isolate = args.GetIsolate();
  SSL_CTX* context = node::crypto::GetSSLCtx(isolate->GetCurrentContext(), args[0]);
  if (context == nullptr) {
    args.GetReturnValue().Set(v8::Null(isolate));
    return;
  }
  args.GetReturnValue().Set(v8::External::New(
      isolate, context, v8::kExternalPointerTypeTagDefault));
}

void HasDefaults(const v8::FunctionCallbackInfo<v8::Value>& args) {
  args.GetReturnValue().Set(v8::Boolean::New(
      args.GetIsolate(), HasLegacyDefaults(Context(args.GetIsolate(), args[0]))));
}

void MutateContext(const v8::FunctionCallbackInfo<v8::Value>& args) {
  v8::Isolate* isolate = args.GetIsolate();
  SSL_CTX* context = Context(isolate, args[0]);
  if (context == nullptr) {
    isolate->ThrowException(v8::Exception::Error(
        v8::String::NewFromUtf8Literal(isolate, "SSL_CTX is closed")));
    return;
  }

  SSL_CTX_clear_options(context, SSL_OP_NO_SSLv3);
  SSL_CTX_set_mode(context, SSL_MODE_NO_AUTO_CHAIN);
  SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_OFF);
  SSL_CTX_set_app_data(context, &app_data_sentinel);
}

uint32_t MutationMask(SSL_CTX* context) {
  if (context == nullptr) return 0;
  const uint64_t options = SSL_CTX_get_options(context);
  uint32_t mask = 0;
  if (SSL_OP_NO_SSLv2 == 0 || (options & SSL_OP_NO_SSLv2) != 0) mask |= 1;
  if ((options & SSL_OP_NO_SSLv3) == 0) mask |= 2;
  if ((SSL_CTX_get_mode(context) & SSL_MODE_NO_AUTO_CHAIN) != 0) mask |= 4;
  if (SSL_CTX_get_session_cache_mode(context) == SSL_SESS_CACHE_OFF) mask |= 8;
  if (SSL_CTX_get_app_data(context) == &app_data_sentinel) mask |= 16;
  return mask;
}

void HasMutations(const v8::FunctionCallbackInfo<v8::Value>& args) {
  SSL_CTX* context = Context(args.GetIsolate(), args[0]);
  args.GetReturnValue().Set(MutationMask(context) == 31);
}

void GetMutationMask(const v8::FunctionCallbackInfo<v8::Value>& args) {
  SSL_CTX* context = Context(args.GetIsolate(), args[0]);
  args.GetReturnValue().Set(v8::Integer::New(args.GetIsolate(), MutationMask(context)));
}

void IsNull(const v8::FunctionCallbackInfo<v8::Value>& args) {
  SSL_CTX* context = Context(args.GetIsolate(), args[0]);
  args.GetReturnValue().Set(context == nullptr);
}

void Initialize(v8::Local<v8::Object> exports) {
  NODE_SET_METHOD(exports, "getContext", GetContext);
  NODE_SET_METHOD(exports, "hasDefaults", HasDefaults);
  NODE_SET_METHOD(exports, "mutate", MutateContext);
  NODE_SET_METHOD(exports, "hasMutations", HasMutations);
  NODE_SET_METHOD(exports, "mutationMask", GetMutationMask);
  NODE_SET_METHOD(exports, "isNull", IsNull);
}
NODE_MODULE(NODE_GYP_MODULE_NAME, Initialize)
}  // namespace
