#ifndef NODE_ICU4X_H_
#define NODE_ICU4X_H_

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  NODE_ICU4X_GRAPHEME = 0,
  NODE_ICU4X_WORD = 1,
  NODE_ICU4X_SENTENCE = 2,
  NODE_ICU4X_SENTENCE_GREEK = 3,
  NODE_ICU4X_LINE = 4,
  NODE_ICU4X_LEGACY_WORD = 5,
};

#define NODE_ICU4X_WORD_LIKE UINT32_C(0x80000000)

enum {
  NODE_ICU4X_WORD_NONE,
  NODE_ICU4X_WORD_NUMBER,
  NODE_ICU4X_WORD_LETTER,
  NODE_ICU4X_WORD_KANA,
  NODE_ICU4X_WORD_IDEO,
};

uint8_t node_icu4x_currency_digits(uint8_t first, uint8_t second, uint8_t third);

typedef struct {
  uint8_t minimum_integer_digits;
  uint8_t minimum_fraction_digits;
  uint8_t maximum_fraction_digits;
  uint8_t minimum_significant_digits;
  uint8_t maximum_significant_digits;
  uint8_t rounding_type;
  uint8_t rounding_mode;
  bool strip_if_integer;
  uint16_t increment;
  bool percent;
  uint8_t exponent_interval;
} node_icu4x_digit_options;

typedef struct {
  uint8_t style;
  uint8_t notation;
  uint8_t compact_display;
  uint8_t currency_display;
  uint8_t currency_sign;
  uint8_t unit_display;
  uint8_t currency[3];
  uint8_t unit_len;
  uint8_t unit[64];
} node_icu4x_style_options;

enum {
  NODE_ICU4X_NUMBER_LITERAL,
  NODE_ICU4X_NUMBER_INTEGER,
  NODE_ICU4X_NUMBER_GROUP,
  NODE_ICU4X_NUMBER_DECIMAL,
  NODE_ICU4X_NUMBER_FRACTION,
  NODE_ICU4X_NUMBER_PLUS_SIGN,
  NODE_ICU4X_NUMBER_MINUS_SIGN,
  NODE_ICU4X_NUMBER_PERCENT_SIGN,
  NODE_ICU4X_NUMBER_EXPONENT_SEPARATOR,
  NODE_ICU4X_NUMBER_EXPONENT_MINUS_SIGN,
  NODE_ICU4X_NUMBER_EXPONENT_INTEGER,
  NODE_ICU4X_NUMBER_NAN,
  NODE_ICU4X_NUMBER_INFINITY,
  NODE_ICU4X_NUMBER_APPROXIMATELY_SIGN,
  NODE_ICU4X_NUMBER_COMPACT,
  NODE_ICU4X_NUMBER_CURRENCY,
  NODE_ICU4X_NUMBER_UNIT,
};

typedef struct NodeIcu4xNumber NodeIcu4xNumber;
typedef struct {
  const char* text;
  size_t text_len;
  double numeric;
  bool is_number;
} node_icu4x_number_input;
enum {
  NODE_ICU4X_NUMBER_TEXT,
  NODE_ICU4X_NUMBER_PARTS,
};
typedef void (*node_icu4x_number_part)(void*, uint8_t, uint8_t, const char*, size_t);

NodeIcu4xNumber* node_icu4x_number_new(
    const char* locale, size_t locale_len, const node_icu4x_digit_options* digits,
    const node_icu4x_style_options* style, uint8_t grouping, uint8_t sign);
void node_icu4x_number_drop(NodeIcu4xNumber* formatter);
bool node_icu4x_number_format(
    const NodeIcu4xNumber* formatter, const node_icu4x_number_input* input,
    const node_icu4x_number_input* end, uint8_t output,
    node_icu4x_number_part emit, void* context);

typedef void (*node_icu4x_datetime_part)(void*, const char*, size_t,
                                        const char*, size_t);
bool node_icu4x_format_datetime(
    const char* locale, size_t locale_len, const char* pattern,
    size_t pattern_len, const char* zone, size_t zone_len, int32_t offset,
    int64_t milliseconds, node_icu4x_datetime_part emit, void* context);
typedef void (*node_icu4x_datetime_range_part)(void*, uint8_t, const char*,
                                              size_t, const char*, size_t);
bool node_icu4x_format_datetime_range(
    const char* locale, size_t locale_len, const char* pattern,
    size_t pattern_len, const char* zone, size_t zone_len, int32_t start_offset,
    int64_t start, int32_t end_offset, int64_t end,
    node_icu4x_datetime_range_part emit, void* context);

/* Returns required UTF-8 bytes, or -1 for an invalid tag. */
ptrdiff_t node_icu4x_canonicalize_locale(const uint8_t* input, size_t len,
                                        uint8_t* output, size_t capacity);
ptrdiff_t node_icu4x_locale_likely_subtags(const uint8_t* input, size_t len,
                                         uint8_t* output, size_t capacity,
                                         bool remove);

enum {
  NODE_ICU4X_ASCII,
  NODE_ICU4X_LATIN1,
  NODE_ICU4X_UTF8,
  NODE_ICU4X_UTF16LE,
};

/* Returns the number of output bytes, or -1 on failure. */
ptrdiff_t node_icu4x_transcode(uint32_t from, uint32_t to, const uint8_t* input,
                               size_t len, uint8_t* output, size_t capacity);

typedef struct {
  uint16_t lead;
  int16_t byte;
  bool bom_seen;
} node_icu4x_utf16_decoder;

/* Initialize state to {0, -1, false}. Output needs len / 2 + 2 UTF-16 units. */
ptrdiff_t node_icu4x_decode_utf16(node_icu4x_utf16_decoder* state,
                                 const uint8_t* input, size_t len,
                                 uint16_t* output, bool big_endian, bool flush,
                                 bool fatal, bool ignore_bom);

enum {
  NODE_ICU4X_ROUND_RETRY_EXACT = -2,
  NODE_ICU4X_ROUND_INEXACT = -1,
  NODE_ICU4X_ROUND_TOWARD_ZERO = 0,
  NODE_ICU4X_ROUND_AWAY_FROM_ZERO = 1,
};

int32_t node_icu4x_rounding_direction(
    uint32_t mode, bool negative, bool nickel, uint8_t trailing, uint8_t leading,
    bool uniform, bool approximate, bool trusted);

enum {
  NODE_ICU4X_ID_START = 0,
  NODE_ICU4X_ID_CONTINUE = 1,
  NODE_ICU4X_SPACE_SEPARATOR = 2,
  NODE_ICU4X_UPPERCASE_LETTER = 3,
  NODE_ICU4X_LETTER = 4,
};

/* Returns 0/1 for a known predicate, or -1 if unavailable. */
int32_t node_icu4x_has_property(uint32_t property, uint32_t codepoint);

enum {
  NODE_ICU4X_WIDTH_WIDE = 1,
  NODE_ICU4X_WIDTH_AMBIGUOUS = 2,
  NODE_ICU4X_WIDTH_NEUTRAL = 4,
  NODE_ICU4X_WIDTH_ZERO_CATEGORY = 8,
  NODE_ICU4X_EMOJI_PRESENTATION = 16,
  NODE_ICU4X_EMOJI_MODIFIER = 32,
};

/* Returns the terminal width property flags, or -1 if unavailable. */
int32_t node_icu4x_width_properties(uint32_t codepoint);

enum {
  NODE_ICU4X_NFC = 0,
  NODE_ICU4X_NFD = 1,
  NODE_ICU4X_NFKC = 2,
  NODE_ICU4X_NFKD = 3,
  NODE_ICU4X_NORMALIZED = -2,
};

/* Returns -1 on failure, NODE_ICU4X_NORMALIZED if unchanged, or the
 * required UTF-16 length. Writes only if capacity is sufficient.
 * Input and output must not overlap. */
ptrdiff_t node_icu4x_normalize(uint32_t form, const uint16_t* input, size_t len,
                              uint16_t* output, size_t capacity);

enum {
  NODE_ICU4X_CASE_ROOT = 0,
  NODE_ICU4X_CASE_TR = 1,
  NODE_ICU4X_CASE_EL = 2,
  NODE_ICU4X_CASE_LT = 3,
  NODE_ICU4X_CASE_AZ = 4,
};

/* Returns the required UTF-16 length, or -1 on failure. Writes only if
 * capacity is sufficient. Input and output must not overlap. */
ptrdiff_t node_icu4x_case(uint32_t upper, uint32_t locale,
                         const uint16_t* input, size_t len,
                         uint16_t* output, size_t capacity);

/* Writes UTF-16 boundaries, including 0 and len. The high bit marks the end
 * of a word-like segment. Requires len + 1 output slots.
 * Input and output must not overlap. Returns the count, or -1 on failure. */
ptrdiff_t node_icu4x_segment_boundaries(uint32_t granularity,
                                       const uint16_t* input, size_t len,
                                       uint32_t* output, size_t capacity);

/* Maps one legacy word segment to NODE_ICU4X_WORD_*. */
uint8_t node_icu4x_legacy_word_status(const uint16_t* input, size_t len);

typedef struct NodeIcu4xList NodeIcu4xList;
typedef struct {
  const uint16_t* data;
  size_t length;
} NodeIcu4xListElement;

/* A null literal denotes an element index; otherwise size is the UTF-8 length.
 * The literal is valid only for the duration of the callback. */
typedef void (*NodeIcu4xListPart)(void* context, const char* literal, size_t size);

const char* node_icu4x_list_locales(size_t* length);
NodeIcu4xList* node_icu4x_list_new(const char* locale, size_t length,
                                  uint32_t type, uint32_t style);
void node_icu4x_list_drop(NodeIcu4xList* list);
bool node_icu4x_list_format(const NodeIcu4xList* list,
                           const NodeIcu4xListElement* elements, size_t count,
                           NodeIcu4xListPart part, void* context);

typedef struct NodeIcu4xPluralRules NodeIcu4xPluralRules;
typedef double NodeIcu4xPluralOperands[7];

NodeIcu4xPluralRules* node_icu4x_plural_new(const char* locale, size_t length,
                                          bool ordinal);
void node_icu4x_plural_drop(NodeIcu4xPluralRules* rules);
uint32_t node_icu4x_plural_categories(const NodeIcu4xPluralRules* rules);
uint32_t node_icu4x_plural_select(const NodeIcu4xPluralRules* rules,
                                 const NodeIcu4xPluralOperands* first,
                                 const NodeIcu4xPluralOperands* second);

typedef struct NodeIcu4xRelativeTime NodeIcu4xRelativeTime;
typedef void (*NodeIcu4xRelativePart)(void* context, uint32_t kind,
                                    const char* text, size_t length);

const char* node_icu4x_relative_locales(size_t* length);
NodeIcu4xRelativeTime* node_icu4x_relative_new(const char* locale, size_t length,
                                             uint32_t style);
void node_icu4x_relative_drop(NodeIcu4xRelativeTime* format);
bool node_icu4x_relative_numbering_system(const NodeIcu4xRelativeTime* format,
                                         char (*output)[9]);
bool node_icu4x_relative_format(const NodeIcu4xRelativeTime* format,
                              uint32_t unit, double offset, bool numeric_auto,
                              const NodeIcu4xPluralOperands* operands,
                              const char* digits, size_t length,
                              NodeIcu4xRelativePart part, void* context);

typedef struct {
  const char* data;
  size_t length;
} NodeIcu4xDisplayField;

/* Returns static UTF-8, or {NULL, 0} for invalid input. */
NodeIcu4xDisplayField node_icu4x_display_field(
    const char* locale, size_t locale_len, const char* field, size_t field_len,
    uint32_t width);

typedef struct {
  const char* data;
  size_t length;
} NodeIcu4xDisplayLocaleName;

enum {
  NODE_ICU4X_DISPLAY_REGION,
  NODE_ICU4X_DISPLAY_CALENDAR,
  NODE_ICU4X_DISPLAY_SCRIPT,
  NODE_ICU4X_DISPLAY_CURRENCY,
};

/* Returns static UTF-8, or {NULL, 0} for missing or invalid input. */
NodeIcu4xDisplayLocaleName node_icu4x_display_locale_name(
    const char* locale, size_t locale_len, const char* code, size_t code_len,
    uint32_t kind, bool short_style);

typedef void (*NodeIcu4xDisplayLanguageSink)(void*, const char*, size_t);

bool node_icu4x_display_language(
    const char* locale, size_t locale_len, const char* id, size_t id_len,
    bool short_style, bool dialect, bool fallback, bool has_language_data,
    bool has_region_data, NodeIcu4xDisplayLanguageSink sink, void* context);

#ifdef __cplusplus
}
#endif
#endif
