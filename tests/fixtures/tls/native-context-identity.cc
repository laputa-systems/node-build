#include <node.h>
#include <openssl/ssl.h>

namespace {
void Install(const v8::FunctionCallbackInfo<v8::Value>& args) {
  v8::Isolate* isolate = args.GetIsolate();
  SSL_CTX* context = args[0]->IsExternal()
      ? static_cast<SSL_CTX*>(args[0].As<v8::External>()->Value(v8::kExternalPointerTypeTagDefault))
      : node::crypto::GetSSLCtx(isolate->GetCurrentContext(), args[0]);
  v8::String::Utf8Value cert(isolate, args[1]);
  v8::String::Utf8Value key(isolate, args[2]);
  if (!context || !*cert || !*key ||
      SSL_CTX_use_certificate_chain_file(context, *cert) != 1 ||
      SSL_CTX_use_PrivateKey_file(context, *key, SSL_FILETYPE_PEM) != 1) {
    isolate->ThrowException(v8::Exception::Error(
        v8::String::NewFromUtf8Literal(isolate, "Cannot install addon identity")));
    return;
  }
}

void InstallKey(const v8::FunctionCallbackInfo<v8::Value>& args) {
  v8::Isolate* isolate = args.GetIsolate();
  SSL_CTX* context = args[0]->IsExternal()
      ? static_cast<SSL_CTX*>(args[0].As<v8::External>()->Value(v8::kExternalPointerTypeTagDefault))
      : node::crypto::GetSSLCtx(isolate->GetCurrentContext(), args[0]);
  v8::String::Utf8Value key(isolate, args[1]);
  if (!context || !*key || SSL_CTX_use_PrivateKey_file(context, *key, SSL_FILETYPE_PEM) != 1)
    isolate->ThrowException(v8::Exception::Error(
        v8::String::NewFromUtf8Literal(isolate, "Cannot install addon key")));
}

void AddChainCertificate(const v8::FunctionCallbackInfo<v8::Value>& args) {
  v8::Isolate* isolate = args.GetIsolate();
  SSL_CTX* context = args[0]->IsExternal()
      ? static_cast<SSL_CTX*>(args[0].As<v8::External>()->Value(v8::kExternalPointerTypeTagDefault))
      : node::crypto::GetSSLCtx(isolate->GetCurrentContext(), args[0]);
  v8::String::Utf8Value path(isolate, args[1]);
  BIO* input = *path ? BIO_new_file(*path, "r") : nullptr;
  X509* cert = input ? PEM_read_bio_X509(input, nullptr, nullptr, nullptr) : nullptr;
  const bool ok = context && cert && SSL_CTX_add1_chain_cert(context, cert) == 1;
  X509_free(cert);
  BIO_free(input);
  if (!ok) isolate->ThrowException(v8::Exception::Error(
      v8::String::NewFromUtf8Literal(isolate, "Cannot add addon chain certificate")));
}

void ChangeSerial(const v8::FunctionCallbackInfo<v8::Value>& args) {
  v8::Isolate* isolate = args.GetIsolate();
  SSL_CTX* context = args[0]->IsExternal()
      ? static_cast<SSL_CTX*>(args[0].As<v8::External>()->Value(v8::kExternalPointerTypeTagDefault))
      : node::crypto::GetSSLCtx(isolate->GetCurrentContext(), args[0]);
  X509* cert = context ? SSL_CTX_get0_certificate(context) : nullptr;
  EVP_PKEY* key = context ? SSL_CTX_get0_privatekey(context) : nullptr;
  ASN1_INTEGER* serial = ASN1_INTEGER_new();
  const bool ok = cert && key && serial && ASN1_INTEGER_set(serial, 42) == 1 &&
                  X509_set_serialNumber(cert, serial) == 1 && X509_sign(cert, key, EVP_sha256()) > 0;
  ASN1_INTEGER_free(serial);
  if (!ok) isolate->ThrowException(v8::Exception::Error(
      v8::String::NewFromUtf8Literal(isolate, "Cannot mutate addon certificate")));
}

void Initialize(v8::Local<v8::Object> exports) {
  NODE_SET_METHOD(exports, "install", Install);
  NODE_SET_METHOD(exports, "changeSerial", ChangeSerial);
  NODE_SET_METHOD(exports, "installKey", InstallKey);
  NODE_SET_METHOD(exports, "addChainCertificate", AddChainCertificate);
}
NODE_MODULE(NODE_GYP_MODULE_NAME, Initialize)
}
