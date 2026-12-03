#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
extern int getentropy(void*, size_t);
static int fail_getentropy(void *buffer, size_t length) {
  if (getenv("NODE_PRIME_TEST_ENTROPY_FAIL")) { errno = EIO; return -1; }
  return getentropy(buffer, length);
}
__attribute__((used)) static struct { const void* replacement; const void* replacee; }
  entry __attribute__((section("__DATA,__interpose"))) = { (const void*)fail_getentropy, (const void*)getentropy };
