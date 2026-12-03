#include "../node-icu4x.h"

ptrdiff_t node_icu4x_grapheme_boundaries(const uint16_t* input, size_t len,
                                         uint32_t* output, size_t capacity) {
    if ((len && !input) || !output || capacity < (len ? 2 : 1)) return -1;
    output[0] = 0;
    if (len) output[1] = (uint32_t)len;
    return len ? 2 : 1;
}
