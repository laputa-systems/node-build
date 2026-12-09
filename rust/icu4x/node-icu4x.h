#ifndef NODE_ICU4X_H_
#define NODE_ICU4X_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Writes UTF-16 boundaries, including 0 and len. Requires len + 1 output slots.
 * Input and output must not overlap. Returns the count, or -1 on failure. */
ptrdiff_t node_icu4x_grapheme_boundaries(const uint16_t* input, size_t len,
                                        uint32_t* output, size_t capacity);

#ifdef __cplusplus
}
#endif
#endif
