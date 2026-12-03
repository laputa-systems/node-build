#include <cassert>
#include <climits>
#include <memory>

#include "src/objects/icu4x-break-iterator.h"
#include "unicode/locid.h"
#include "unicode/unistr.h"
#include "unicode/utext.h"

int main(int argc, char** argv) {
  assert(argc == 2);
  UErrorCode status = U_ZERO_ERROR;
  std::unique_ptr<icu::BreakIterator> original(
      icu::BreakIterator::createCharacterInstance(icu::Locale::getEnglish(), status));
  assert(U_SUCCESS(status) && original);
  auto boundaries = v8::internal::LoadIcu4xBoundaries(argv[1]);
  assert(boundaries);
  v8::internal::Icu4xGraphemeIterator iterator(std::move(original), boundaries);
  const char16_t text[] = {u'a', 0xd83d, 0xde00, 0xd800};
  iterator.setText(icu::UnicodeString(text, 4));
  assert(iterator.first() == 0);
  assert(iterator.next() == 1);
  std::unique_ptr<icu::BreakIterator> copy(iterator.clone());
  assert(copy->next() == 3);
  assert(iterator.current() == 1);
  assert(iterator.following(1) == 3);
  assert(iterator.preceding(3) == 1);
  assert(!iterator.isBoundary(2));
  assert(iterator.current() == 3);
  assert(iterator.next() == 4);
  assert(iterator.next() == icu::BreakIterator::DONE);
  assert(copy->next() == 4);
  assert(copy->next() == icu::BreakIterator::DONE);
  assert(iterator.next(INT_MIN) == icu::BreakIterator::DONE);
  assert(iterator.current() == 0);
  assert(iterator.next(INT_MAX) == icu::BreakIterator::DONE);
  assert(iterator.current() == 4);
  iterator.setText(icu::UnicodeString());
  assert(iterator.first() == 0);
  assert(iterator.last() == 0);
  assert(iterator.next() == icu::BreakIterator::DONE);
  assert(iterator.previous() == icu::BreakIterator::DONE);
  UText input = UTEXT_INITIALIZER;
  utext_openUTF8(&input, "abc", 3, &status);
  assert(U_SUCCESS(status));
  iterator.setText(&input, status);
  assert(status == U_UNSUPPORTED_ERROR);
  utext_close(&input);
}
