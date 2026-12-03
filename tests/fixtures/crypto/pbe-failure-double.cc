#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>

struct gshim_pbe_encrypted_key;

extern "C" gshim_pbe_encrypted_key* test_pbe_encrypt_pkcs8(
    const uint8_t*, size_t, int cipher, const uint8_t*, size_t) {
  static int handles[2] = {2, 3};
  if (cipher == 1) {
    std::fputs("pbe-null-handle\n", stderr);
    return nullptr;
  }
  if (cipher == 2 || cipher == 3)
    return reinterpret_cast<gshim_pbe_encrypted_key*>(&handles[cipher - 2]);
  return nullptr;
}

struct gshim_ed25519_key;
struct gshim_x25519_key;

extern "C" gshim_pbe_encrypted_key* test_ed25519_export_encrypted(
    const gshim_ed25519_key*, int cipher, const uint8_t* password, size_t length) {
  return test_pbe_encrypt_pkcs8(nullptr, 0, cipher, password, length);
}

extern "C" gshim_pbe_encrypted_key* test_x25519_export_encrypted(
    const gshim_x25519_key*, int cipher, const uint8_t* password, size_t length) {
  return test_pbe_encrypt_pkcs8(nullptr, 0, cipher, password, length);
}

extern "C" const uint8_t* test_pbe_encrypted_data(
    const gshim_pbe_encrypted_key* encoded, size_t* length) {
  static const uint8_t empty = 0;
  const int mode = *reinterpret_cast<const int*>(encoded);
  if (mode == 2) {
    std::fputs("pbe-null-data\n", stderr);
    *length = 1;
    return nullptr;
  }
  std::fputs("pbe-empty-data\n", stderr);
  *length = 0;
  return &empty;
}

extern "C" void test_pbe_encrypted_free(gshim_pbe_encrypted_key*) {}

#ifdef TEST_NEEDS_TRADITIONAL_STUB
extern "C" gshim_pbe_encrypted_key* gshim_pbe_encrypt_traditional(
    const uint8_t*, size_t, int, const uint8_t*, size_t) {
  std::abort();
}
#endif
