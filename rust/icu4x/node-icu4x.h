#ifndef NODE_ICU4X_H_
#define NODE_ICU4X_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  NODE_ICU4X_GRAPHEME = 0,
  NODE_ICU4X_WORD = 1,
  NODE_ICU4X_SENTENCE = 2,
  NODE_ICU4X_SENTENCE_GREEK = 3,
};

#define NODE_ICU4X_WORD_LIKE UINT32_C(0x80000000)

/* Writes UTF-16 boundaries, including 0 and len. The high bit marks the end
 * of a word-like segment. Requires len + 1 output slots.
 * Input and output must not overlap. Returns the count, or -1 on failure. */
ptrdiff_t node_icu4x_segment_boundaries(uint32_t granularity,
                                       const uint16_t* input, size_t len,
                                       uint32_t* output, size_t capacity);

#ifdef __cplusplus
}
#endif
#endif
