#ifndef NODE_ICU4X_H_
#define NODE_ICU4X_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

ptrdiff_t node_icu4x_grapheme_boundaries(const uint16_t* input, size_t len,
                                         uint32_t* output, size_t capacity);

#ifdef __cplusplus
}
#endif
#endif  // NODE_ICU4X_H_
