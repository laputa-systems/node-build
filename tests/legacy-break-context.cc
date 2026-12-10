#include "node.h"
#include "v8.h"

NODE_MODULE_INIT() {
  auto* isolate = v8::Isolate::GetCurrent();
  auto raw = v8::Context::New(isolate);
  v8::Context::Scope enter(raw);
  const auto source = v8::String::NewFromUtf8Literal(
      isolate, "Intl.v8BreakIterator");
  auto constructor = v8::Script::Compile(raw, source)
                         .ToLocalChecked()->Run(raw).ToLocalChecked();
  exports->Set(context, v8::String::NewFromUtf8Literal(isolate, "Iterator"),
               constructor).Check();
}
