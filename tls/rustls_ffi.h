#ifndef NODE_BUILD_TLS_RUSTLS_FFI_H_
#define NODE_BUILD_TLS_RUSTLS_FFI_H_

// rustls-ffi 0.15.7's rustls.h is C-only: outside C23 it declares both
// `enum rustls_result` and `typedef uint32_t rustls_result`, which C++ rejects
// as a redefinition. Its C23 branch gives the enum a fixed uint32_t underlying
// type (the same ABI) and is valid C++, so select it for this include only.
#if defined(__STDC_VERSION__)
#error "rustls_ffi.h is for C++ translation units"
#endif
#define __STDC_VERSION__ 202311L
extern "C" {
#include "rustls.h"
}
#undef __STDC_VERSION__

#endif  // NODE_BUILD_TLS_RUSTLS_FFI_H_
