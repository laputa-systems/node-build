#include <errno.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

static int test_entropy(void* buffer, size_t length) {
  if (getenv("NODE_TEST_DENY_MLKEM_ENTROPY") != NULL) {
    errno = EIO;
    return -1;
  }
  memset(buffer, 0x42, length);
  return 0;
}

__attribute__((used)) static const struct {
  const void* replacement;
  const void* replacee;
} interpose __attribute__((section("__DATA,__interpose"))) = {
    (const void*)test_entropy, (const void*)getentropy};
