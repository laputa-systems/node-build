#include "node-icu4x.h"

#include <fstream>
#include <iostream>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

static bool Matches(const std::vector<uint16_t>& units,
                    const std::vector<uint32_t>& expected,
                    uint32_t mode = NODE_ICU4X_GRAPHEME) {
  std::vector<uint32_t> actual(units.size() + 1);
  const ptrdiff_t count = node_icu4x_segment_boundaries(
      mode, units.data(), units.size(), actual.data(), actual.size());
  if (count < 0 || static_cast<size_t>(count) > actual.size()) return false;
  actual.resize(count);
  return actual == expected;
}

static bool CanonicalLocaleMatches(std::string_view input,
                                   std::string_view expected) {
  const auto* bytes = reinterpret_cast<const uint8_t*>(input.data());
  uint8_t short_output = 99;
  const ptrdiff_t required =
      node_icu4x_canonicalize_locale(bytes, input.size(), &short_output, 1);
  if (required < 0 || static_cast<size_t>(required) != expected.size() ||
      short_output != 99) {
    return false;
  }
  std::string output(required, '\0');
  return node_icu4x_canonicalize_locale(
             bytes, input.size(), reinterpret_cast<uint8_t*>(output.data()),
             output.size()) == required &&
         output == expected;
}

using RelativeParts = std::vector<std::pair<uint32_t, std::string>>;

static bool RelativeNumberMatches(std::string_view locale,
                                  const RelativeParts& expected) {
  auto* formatter = node_icu4x_relative_new(locale.data(), locale.size(), 0);
  if (!formatter) return false;
  constexpr std::string_view digits = "1234.5";
  const NodeIcu4xPluralOperands operands = {1234.5, 1234, 1, 1, 5, 5, 0};
  RelativeParts parts;
  const bool ok = node_icu4x_relative_format(
      formatter, 0, 1234.5, false, &operands, digits.data(), digits.size(),
      [](void* context, uint32_t kind, const char* text, size_t size) {
        static_cast<RelativeParts*>(context)->emplace_back(
            kind, std::string(text, size));
      },
      &parts);
  node_icu4x_relative_drop(formatter);
  return ok && parts == expected;
}

int main(int argc, char** argv) {
  if (argc != 2) return 2;
  if (!RelativeNumberMatches("en-u-nu-mathbold",
          {{0, "in "}, {1, "𝟏"}, {2, ","}, {1, "𝟐𝟑𝟒"}, {3, "."},
           {4, "𝟓"}, {0, " seconds"}}) ||
      !RelativeNumberMatches("fr-CH-u-nu-fullwide",
          {{0, "dans "}, {1, "１"}, {2, "'"}, {1, "２３４"}, {3, ","},
           {4, "５"}, {0, " secondes"}}) ||
      !RelativeNumberMatches("sd-u-nu-fullwide",
          {{1, "１"}, {2, ","}, {1, "２３４"}, {3, "."}, {4, "５"},
           {0, " سيڪنڊن ۾"}})) {
    std::cerr << "RelativeTimeFormat numbering system ABI witness failed\n";
    return 1;
  }
  if (!CanonicalLocaleMatches("IW-il", "he-IL") ||
      !CanonicalLocaleMatches("en-u-ca-islamicc", "en-u-ca-islamic-civil") ||
      !CanonicalLocaleMatches("en-US-posix", "en-US-u-va-posix") ||
      !CanonicalLocaleMatches("en-t-iw-il-h0-hybrid", "en-t-he-il-h0-hybrid") ||
      !CanonicalLocaleMatches("en-t-en-us-m0-names", "en-t-en-us-m0-prprname") ||
      !CanonicalLocaleMatches("en-t-en-us-h0-hybrid-h0-foo", "en-t-en-us-h0-hybrid")) {
    std::cerr << "Locale canonicalization ABI witness failed\n";
    return 1;
  }
  std::cout << "Locale canonicalization ABI passed\n";

  const std::string_view zh = "zh-Hant-TW-u-kn";
  const auto* zh_bytes = reinterpret_cast<const uint8_t*>(zh.data());
  uint8_t minimized[16] = {};
  const ptrdiff_t length = node_icu4x_locale_likely_subtags(
      zh_bytes, zh.size(), minimized, sizeof(minimized), true);
  if (length != 10 ||
      std::string_view(reinterpret_cast<const char*>(minimized), length) !=
          "zh-TW-u-kn") {
    std::cerr << "Locale likely-subtags ABI witness failed\n";
    return 1;
  }
  std::cout << "Locale likely-subtags ABI passed\n";

  const uint8_t malformed[] = {0xff};
  uint8_t transcoded[3] = {};
  if (node_icu4x_transcode(NODE_ICU4X_UTF8, NODE_ICU4X_UTF8,
                          malformed, 0, transcoded, 0) != 0 ||
      node_icu4x_transcode(NODE_ICU4X_UTF8, NODE_ICU4X_UTF8,
                          malformed, sizeof(malformed), transcoded, 2) != -1 ||
      node_icu4x_transcode(NODE_ICU4X_UTF8, NODE_ICU4X_UTF8,
                          malformed, std::numeric_limits<size_t>::max(),
                          transcoded, sizeof(transcoded)) != -1 ||
      node_icu4x_transcode(NODE_ICU4X_UTF8, NODE_ICU4X_UTF8,
                          malformed, sizeof(malformed), transcoded,
                          sizeof(transcoded)) != 3 ||
      transcoded[0] != 0xef || transcoded[1] != 0xbf ||
      transcoded[2] != 0xbd) {
    std::cerr << "Buffer transcoding ABI witness failed\n";
    return 1;
  }
  std::cout << "Buffer transcoding ABI passed\n";

  uint32_t output = 99;
  const uint16_t input = 'a';
  if (node_icu4x_segment_boundaries(NODE_ICU4X_GRAPHEME, &input, 1, &output, 1) != -1 ||
      node_icu4x_segment_boundaries(NODE_ICU4X_GRAPHEME, nullptr, 1, &output, 2) != -1 ||
      node_icu4x_segment_boundaries(NODE_ICU4X_GRAPHEME, nullptr, 0, nullptr, 1) != -1 ||
      output != 99 || !Matches({}, {0}) ||
      !Matches({'x', 0xd800, 'y', 0xdc00, 'z', 0xd83d, 0xde00},
               {0, 1, 2, 3, 4, 5, 7})) {
    std::cerr << "UTF-16 ABI witness failed\n";
    return 1;
  }

  constexpr uint32_t word = NODE_ICU4X_WORD_LIKE;
  if (!Matches({0x4eca, 0x65e5, 0x306f, 0x5929, 0x6c17},
               {0, word | 2, word | 3, word | 5}, NODE_ICU4X_WORD) ||
      !Matches({'a', '!', ' ', '2'}, {0, word | 1, 2, 3, word | 4},
               NODE_ICU4X_WORD) ||
      !Matches({'a', 0x0301, '!'}, {0, word | 2, 3}, NODE_ICU4X_WORD) ||
      !Matches({'_', 0x0301, ' ', '_', '_', ' ', '_', 'a'},
               {0, 2, 3, word | 5, 6, word | 8}, NODE_ICU4X_WORD) ||
      !Matches({'a', ';', ' ', 'b'}, {0, 4}, NODE_ICU4X_SENTENCE) ||
      !Matches({'a', ';', ' ', 'b'}, {0, 3, 4}, NODE_ICU4X_SENTENCE_GREEK) ||
      !Matches({}, {0}, NODE_ICU4X_WORD) ||
      !Matches({}, {0}, NODE_ICU4X_SENTENCE)) {
    std::cerr << "Word/sentence ABI witness failed\n";
    return 1;
  }

  const uint16_t digit = '2';
  const uint16_t kana = 0x30ab;
  const uint16_t ideograph = 0x4eca;
  if (!Matches({'H', 'e', ' ', 'i', 's', '.'}, {0, 3, 6}, NODE_ICU4X_LINE) ||
      !Matches({'a', ' ', '2'}, {0, word | 1, 2, word | 3}, NODE_ICU4X_LEGACY_WORD) ||
      node_icu4x_legacy_word_status(&input, 1) != NODE_ICU4X_WORD_LETTER ||
      node_icu4x_legacy_word_status(&digit, 1) != NODE_ICU4X_WORD_NUMBER ||
      node_icu4x_legacy_word_status(&kana, 1) != NODE_ICU4X_WORD_IDEO ||
      node_icu4x_legacy_word_status(&ideograph, 1) != NODE_ICU4X_WORD_IDEO) {
    std::cerr << "Legacy line/word ABI witness failed\n";
    return 1;
  }
  std::cout << "Legacy line/word ABI passed\n";

  const uint16_t decomposed[] = {'e', 0x0301, 0xd800};
  uint16_t normalized[] = {99, 99};
  if (node_icu4x_normalize(NODE_ICU4X_NFC, nullptr, 0, nullptr, 0) != NODE_ICU4X_NORMALIZED ||
      node_icu4x_normalize(NODE_ICU4X_NFC, nullptr, 1, normalized, 2) != -1 ||
      node_icu4x_normalize(NODE_ICU4X_NFC, decomposed, std::numeric_limits<size_t>::max(), normalized, 2) != -1 ||
      node_icu4x_normalize(99, decomposed, 3, normalized, 2) != -1 ||
      node_icu4x_normalize(NODE_ICU4X_NFC, decomposed, 3, normalized, 1) != 2 ||
      normalized[0] != 99 ||
      node_icu4x_normalize(NODE_ICU4X_NFC, decomposed, 3, normalized, 2) != 2 ||
      normalized[0] != 0x00e9 || normalized[1] != 0xd800) {
    std::cerr << "Normalization ABI witness failed\n";
    return 1;
  }
  std::cout << "Normalization UTF-16 ABI passed\n";

  const uint16_t sharp_s[] = {0x00df, 0xd800, 'i'};
  uint16_t mapped[] = {99, 99, 99, 99};
  if (node_icu4x_case(1, NODE_ICU4X_CASE_TR, nullptr, 0, nullptr, 0) != 0 ||
      node_icu4x_case(2, NODE_ICU4X_CASE_TR, sharp_s, 3, mapped, 4) != -1 ||
      node_icu4x_case(1, 99, sharp_s, 3, mapped, 4) != -1 ||
      node_icu4x_case(1, NODE_ICU4X_CASE_TR, sharp_s, 3, mapped, 3) != 4 ||
      mapped[0] != 99 ||
      node_icu4x_case(1, NODE_ICU4X_CASE_TR, sharp_s, 3, mapped, 4) != 4 ||
      mapped[0] != 'S' || mapped[1] != 'S' || mapped[2] != 0xd800 ||
      mapped[3] != 0x0130) {
    std::cerr << "Casing ABI witness failed\n";
    return 1;
  }
  std::cout << "Casing UTF-16 ABI passed\n";

  if (node_icu4x_has_property(99, 'a') != -1 ||
      node_icu4x_has_property(NODE_ICU4X_ID_START, 0x2118) != 1 ||
      node_icu4x_has_property(NODE_ICU4X_ID_START, 0x00b7) != 0 ||
      node_icu4x_has_property(NODE_ICU4X_ID_CONTINUE, 0x00b7) != 1 ||
      node_icu4x_has_property(NODE_ICU4X_SPACE_SEPARATOR, 0x202f) != 1 ||
      node_icu4x_has_property(NODE_ICU4X_UPPERCASE_LETTER, 0x10400) != 1 ||
      node_icu4x_has_property(NODE_ICU4X_UPPERCASE_LETTER, 0x2160) != 0 ||
      node_icu4x_has_property(NODE_ICU4X_LETTER, 0x2160) != 0 ||
      node_icu4x_has_property(NODE_ICU4X_LETTER, 0x10428) != 1 ||
      node_icu4x_width_properties(0x0301) !=
          (NODE_ICU4X_WIDTH_AMBIGUOUS | NODE_ICU4X_WIDTH_ZERO_CATEGORY) ||
      node_icu4x_width_properties(0x1f3fb) !=
          (NODE_ICU4X_WIDTH_WIDE | NODE_ICU4X_EMOJI_PRESENTATION |
           NODE_ICU4X_EMOJI_MODIFIER) ||
      node_icu4x_width_properties(0xd800) != NODE_ICU4X_WIDTH_NEUTRAL) {
    std::cerr << "Unicode properties ABI witness failed\n";
    return 1;
  }
  std::cout << "Unicode properties ABI passed\n";

  const auto region = node_icu4x_display_locale_name(
      "en", 2, "GB", 2, NODE_ICU4X_DISPLAY_REGION, true);
  const auto calendar = node_icu4x_display_locale_name(
      "en", 2, "gregorian", 9, NODE_ICU4X_DISPLAY_CALENDAR, false);
  const auto missing = [](NodeIcu4xDisplayLocaleName name) {
    return name.data == nullptr && name.length == 0;
  };
  if (!region.data || std::string_view(region.data, region.length) != "UK" ||
      !calendar.data ||
      std::string_view(calendar.data, calendar.length) != "Gregorian Calendar" ||
      !missing(node_icu4x_display_locale_name("en", 2, "999", 3, NODE_ICU4X_DISPLAY_REGION, false)) ||
      !missing(node_icu4x_display_locale_name(nullptr, 2, "GB", 2, NODE_ICU4X_DISPLAY_REGION, true)) ||
      !missing(node_icu4x_display_locale_name("en", 2, "\xff", 1, NODE_ICU4X_DISPLAY_REGION, true))) {
    std::cerr << "DisplayNames region/calendar ABI witness failed\n";
    return 1;
  }
  std::cout << "DisplayNames region/calendar ABI passed\n";

  const auto script = node_icu4x_display_locale_name(
      "en", 2, "Saur", 4, NODE_ICU4X_DISPLAY_SCRIPT, false);
  const auto currency = node_icu4x_display_locale_name(
      "en", 2, "USD", 3, NODE_ICU4X_DISPLAY_CURRENCY, true);
  if (!script.data || std::string_view(script.data, script.length) != "Sourashtra" ||
      !currency.data || std::string_view(currency.data, currency.length) != "US Dollar") {
    std::cerr << "DisplayNames script/currency ABI witness failed\n";
    return 1;
  }
  std::cout << "DisplayNames script/currency ABI passed\n";

  std::string language;
  const auto save_language = [](void* context, const char* data, size_t size) {
    static_cast<std::string*>(context)->assign(data, size);
  };
  if (!node_icu4x_display_language(
          "en", 2, "de_CH_1901", 10, false, true, false, true, true,
          save_language, &language) ||
      language != "Swiss High German (Traditional German orthography)" ||
      node_icu4x_display_language(
          "en", 2, "de_CH_1901", 10, false, true, false, false, false,
          save_language, &language)) {
    std::cerr << "DisplayNames language ABI witness failed\n";
    return 1;
  }
  std::cout << "DisplayNames language ABI passed\n";

  std::ifstream corpus(argv[1]);
  if (!corpus) return 2;
  std::string line;
  unsigned cases = 0;
  for (unsigned number = 1; std::getline(corpus, line); ++number) {
    if (const auto comment = line.find('#'); comment != std::string::npos)
      line.erase(comment);
    std::istringstream fields(line);
    std::vector<uint16_t> units;
    std::vector<uint32_t> expected;
    for (std::string token; fields >> token;) {
      if (token == "÷") {
        expected.push_back(units.size());
      } else if (token != "×") {
        auto cp = std::stoul(token, nullptr, 16);
        if (cp <= 0xffff) {
          units.push_back(cp);
        } else {
          cp -= 0x10000;
          units.push_back(0xd800 + (cp >> 10));
          units.push_back(0xdc00 + (cp & 0x3ff));
        }
      }
    }
    if (expected.empty()) continue;
    if (!Matches(units, expected)) {
      std::cerr << "GraphemeBreakTest failed at line " << number << '\n';
      return 1;
    }
    ++cases;
  }
  if (!corpus.eof() || cases == 0) return 1;
  std::cout << "UTF-16 ABI (grapheme, word, sentence) and " << cases
            << " grapheme cases passed\n";
}
