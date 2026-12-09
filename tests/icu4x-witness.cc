#include "node-icu4x.h"

#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

static bool Matches(const std::vector<uint16_t>& units,
                    const std::vector<uint32_t>& expected) {
  std::vector<uint32_t> actual(units.size() + 1);
  const ptrdiff_t count = node_icu4x_grapheme_boundaries(
      units.data(), units.size(), actual.data(), actual.size());
  if (count < 0 || static_cast<size_t>(count) > actual.size()) return false;
  actual.resize(count);
  return actual == expected;
}

int main(int argc, char** argv) {
  if (argc != 2) return 2;
  uint32_t output = 99;
  const uint16_t input = 'a';
  if (node_icu4x_grapheme_boundaries(&input, 1, &output, 1) != -1 ||
      node_icu4x_grapheme_boundaries(nullptr, 1, &output, 2) != -1 ||
      node_icu4x_grapheme_boundaries(nullptr, 0, nullptr, 1) != -1 ||
      output != 99 || !Matches({}, {0}) ||
      !Matches({'x', 0xd800, 'y', 0xdc00, 'z', 0xd83d, 0xde00},
               {0, 1, 2, 3, 4, 5, 7})) {
    std::cerr << "UTF-16 ABI witness failed\n";
    return 1;
  }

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
  std::cout << "UTF-16 ABI and " << cases << " Unicode grapheme cases passed\n";
}
