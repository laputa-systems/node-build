#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <sys/random.h>

static int deny_one_byte(void* buffer, size_t length) {
  if (length == 1) {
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
    (const void*)deny_one_byte, (const void*)getentropy};
