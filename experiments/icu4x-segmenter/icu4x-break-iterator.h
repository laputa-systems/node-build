#ifndef V8_OBJECTS_ICU4X_BREAK_ITERATOR_H_
#define V8_OBJECTS_ICU4X_BREAK_ITERATOR_H_

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <dlfcn.h>
#include <memory>
#include <vector>

#include "src/objects/node-icu4x.h"
#include "unicode/brkiter.h"
#include "unicode/chariter.h"
#include "unicode/unistr.h"

namespace v8::internal {

class Icu4xGraphemeIterator final : public icu::BreakIterator {
 public:
  using Boundaries = decltype(&node_icu4x_grapheme_boundaries);

  Icu4xGraphemeIterator(std::unique_ptr<icu::BreakIterator> delegate,
                        Boundaries boundaries)
      : delegate_(std::move(delegate)), boundaries_(boundaries), offsets_{0} {}

  Icu4xGraphemeIterator(const Icu4xGraphemeIterator& other)
      : icu::BreakIterator(other), delegate_(other.delegate_->clone()),
        boundaries_(other.boundaries_), offsets_(other.offsets_),
        position_(other.position_) {}

  bool operator==(const icu::BreakIterator& other) const override {
    if (other.getDynamicClassID() != getDynamicClassID()) return false;
    const auto& rhs = static_cast<const Icu4xGraphemeIterator&>(other);
    return *delegate_ == *rhs.delegate_ && offsets_ == rhs.offsets_ &&
           position_ == rhs.position_;
  }
  Icu4xGraphemeIterator* clone() const override {
    return new Icu4xGraphemeIterator(*this);
  }
  UClassID getDynamicClassID() const override {
    static char id = 0;
    return &id;
  }
  icu::CharacterIterator& getText() const override { return delegate_->getText(); }
  UText* getUText(UText* fill, UErrorCode& status) const override {
    return delegate_->getUText(fill, status);
  }
  void setText(const icu::UnicodeString& text) override {
    delegate_->setText(text);
    reset(text);
  }
  void setText(UText* text, UErrorCode& status) override {
    static_cast<void>(text);
    if (U_SUCCESS(status)) status = U_UNSUPPORTED_ERROR;
  }
  void adoptText(icu::CharacterIterator* text) override {
    delegate_->adoptText(text);
    reset_from_delegate();
  }
  int32_t first() override { position_ = 0; return current(); }
  int32_t last() override { position_ = offsets_.size() - 1; return current(); }
  int32_t previous() override {
    if (position_ == 0) return DONE;
    --position_;
    return current();
  }
  int32_t next() override {
    if (position_ + 1 >= offsets_.size()) return DONE;
    ++position_;
    return current();
  }
  int32_t current() const override { return offsets_[position_]; }
  int32_t following(int32_t offset) override {
    auto it = std::upper_bound(offsets_.begin(), offsets_.end(), offset);
    if (it == offsets_.end()) { last(); return DONE; }
    position_ = static_cast<size_t>(it - offsets_.begin());
    return current();
  }
  int32_t preceding(int32_t offset) override {
    auto it = std::lower_bound(offsets_.begin(), offsets_.end(), offset);
    if (it == offsets_.begin()) { first(); return DONE; }
    position_ = static_cast<size_t>((it - offsets_.begin()) - 1);
    return current();
  }
  UBool isBoundary(int32_t offset) override {
    auto it = std::lower_bound(offsets_.begin(), offsets_.end(), offset);
    if (it == offsets_.end()) { last(); return false; }
    position_ = static_cast<size_t>(it - offsets_.begin());
    return *it == offset;
  }
  int32_t next(int32_t count) override {
    const int64_t target = static_cast<int64_t>(position_) + count;
    if (target < 0) { first(); return DONE; }
    if (static_cast<uint64_t>(target) >= offsets_.size()) { last(); return DONE; }
    position_ = static_cast<size_t>(target);
    return current();
  }
#ifndef U_FORCE_HIDE_DEPRECATED_API
  icu::BreakIterator* createBufferClone(void*, int32_t& size,
                                        UErrorCode& status) override {
    if (U_FAILURE(status)) return nullptr;
    if (size == 0) { size = static_cast<int32_t>(sizeof(Icu4xGraphemeIterator)); return nullptr; }
    status = U_SAFECLONE_ALLOCATED_WARNING;
    return clone();
  }
#endif
  icu::BreakIterator& refreshInputText(UText* input, UErrorCode& status) override {
    static_cast<void>(input);
    if (U_SUCCESS(status)) status = U_UNSUPPORTED_ERROR;
    return *this;
  }

 private:
  void reset_from_delegate() {
    icu::UnicodeString text;
    delegate_->getText().getText(text);
    reset(text);
  }
  void reset(const icu::UnicodeString& text) {
    std::vector<uint32_t> result(static_cast<size_t>(text.length()) + 1);
    ptrdiff_t count = boundaries_(reinterpret_cast<const uint16_t*>(text.getBuffer()),
                                  static_cast<size_t>(text.length()), result.data(), result.size());
    if (count < 1 || static_cast<size_t>(count) > result.size()) std::abort();
    const size_t length = static_cast<size_t>(count);
    if (result[0] != 0 || result[length - 1] != static_cast<uint32_t>(text.length())) std::abort();
    for (size_t i = 1; i < length; ++i) {
      if (result[i] <= result[i - 1]) std::abort();
    }
    offsets_.assign(result.begin(), result.begin() + count);
    position_ = 0;
  }
  std::unique_ptr<icu::BreakIterator> delegate_;
  Boundaries boundaries_;
  std::vector<int32_t> offsets_;
  size_t position_ = 0;
};

class ProcessLifetimeIcu4xLibrary final {
 public:
  explicit ProcessLifetimeIcu4xLibrary(const char* path) {
    if (!path || !*path) return;
    handle_ = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!handle_) return;
    boundaries_ = reinterpret_cast<Icu4xGraphemeIterator::Boundaries>(
        dlsym(handle_, "node_icu4x_grapheme_boundaries"));
    if (!boundaries_) { dlclose(handle_); handle_ = nullptr; }
  }
  ProcessLifetimeIcu4xLibrary(const ProcessLifetimeIcu4xLibrary&) = delete;
  ProcessLifetimeIcu4xLibrary& operator=(const ProcessLifetimeIcu4xLibrary&) = delete;
  Icu4xGraphemeIterator::Boundaries boundaries() const { return boundaries_; }

 private:
  void* handle_ = nullptr;
  Icu4xGraphemeIterator::Boundaries boundaries_ = nullptr;
};

inline Icu4xGraphemeIterator::Boundaries LoadIcu4xBoundaries(const char* path) {
  static const ProcessLifetimeIcu4xLibrary library(path);
  return library.boundaries();
}

}
#endif
