#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    void* library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!library) { fputs(dlerror(), stderr); return 3; }
    ptrdiff_t (*segment)(const uint16_t*, size_t, uint32_t*, size_t) = dlsym(library, "node_icu4x_grapheme_boundaries");
    if (!segment) return 4;
    const uint16_t input[] = {0x61, 0xd83d, 0xde00, 0xd800};
    uint32_t output[5] = {0};
    ptrdiff_t count = segment(input, 4, output, 5);
    if (count != 4 || output[0] != 0 || output[1] != 1 || output[2] != 3 || output[3] != 4) return 5;
    if (segment(input, 4, output, 3) != -1) return 6;
    dlclose(library);
    return 0;
}
