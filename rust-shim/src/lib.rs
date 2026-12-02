// Prototype Graviola SHA-256 C ABI for the node-build OpenSSL spike.
//
// Caller contract: init, then zero or more updates, then exactly one final.
// Buffers are caller-owned. All entry points return 1 on success, 0 on
// failure (null pointers, use-after-final). No panics cross the FFI
// boundary on valid input; hardening (catch_unwind, zeroization) is an
// explicit follow-up, not this prototype.
use graviola::hashing::hmac::Hmac;
use graviola::hashing::{Hash, HashContext, HashOutput, Sha256};

/// Streaming SHA-256 context; named via the public `Hash` trait because the
/// concrete context type is not re-exported.
type Ctx = <Sha256 as Hash>::Context;
/// Streaming HMAC-SHA-256; `Hmac` derives `Clone`, so copy works natively.
type HmacCtx = Hmac<Sha256>;

/// Opaque SHA-256 streaming context. Sized generously; the compile-time
/// asserts below fail the build if Graviola's context outgrows it.
#[repr(C, align(8))]
pub struct GSha256Ctx {
    opaque: [u8; 256],
}

const _: () = assert!(core::mem::size_of::<Option<Ctx>>() <= 256);
const _: () = assert!(core::mem::align_of::<Option<Ctx>>() <= 8);

fn slot(raw: *mut GSha256Ctx) -> Option<*mut Option<Ctx>> {
    if raw.is_null() {
        return None;
    }
    // SAFETY: non-null per check; 256-byte opaque area outlives the call by
    // caller contract; alignment asserted above.
    Some(unsafe { (*raw).opaque.as_mut_ptr() as *mut Option<Ctx> })
}

/// Proof-of-service marker for the spike: when GRAVIOLA_SHIM_MARKER names a
/// path, every successful init appends one line. The smoke suite passes the
/// marker through the environment; presence of the file proves the digest
/// came from this shim, not OpenSSL.
fn mark(tag: &str) {
    let Ok(path) = std::env::var("GRAVIOLA_SHIM_MARKER") else {
        return;
    };
    if path.is_empty() {
        return;
    }
    if let Ok(file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        use std::io::Write;
        let _ = writeln!(&file, "{tag}");
    }
}

#[no_mangle]
pub extern "C" fn g_sha256_init(ctx: *mut GSha256Ctx) -> i32 {
    let Some(slot) = slot(ctx) else { return 0 };
    // SAFETY: slot is valid per slot(); write a live context.
    unsafe { slot.write(Some(Sha256::new())) };
    mark("sha256");
    1
}

#[no_mangle]
pub extern "C" fn g_sha256_update(ctx: *mut GSha256Ctx, data: *const u8, len: usize) -> i32 {
    let Some(slot) = slot(ctx) else { return 0 };
    if len == 0 {
        return 1;
    }
    if data.is_null() {
        return 0;
    }
    // SAFETY: non-null data with len bytes readable by caller contract.
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    // SAFETY: slot is valid; None (uninitialized or consumed) is a failure.
    let Some(state) = (unsafe { (*slot).as_mut() }) else {
        return 0;
    };
    state.update(bytes);
    1
}

/// Opaque streaming HMAC-SHA-256 context. HMAC holds two hash contexts plus
/// no key material after init, so 512 bytes is ample; asserted below.
#[repr(C, align(8))]
pub struct GHmacCtx {
    opaque: [u8; 512],
}

const _: () = assert!(core::mem::size_of::<Option<HmacCtx>>() <= 512);
const _: () = assert!(core::mem::align_of::<Option<HmacCtx>>() <= 8);

fn hslot(raw: *mut GHmacCtx) -> Option<*mut Option<HmacCtx>> {
    if raw.is_null() {
        return None;
    }
    // SAFETY: same contract as `slot`.
    Some(unsafe { (*raw).opaque.as_mut_ptr() as *mut Option<HmacCtx> })
}

#[no_mangle]
pub extern "C" fn g_hmac_sha256_init(
    ctx: *mut GHmacCtx,
    key: *const u8,
    key_len: usize,
) -> i32 {
    let Some(slot) = hslot(ctx) else { return 0 };
    if key_len > 0 && key.is_null() {
        return 0;
    }
    // SAFETY: key readable for key_len bytes per caller contract (len 0
    // skips the slice entirely).
    let key_bytes = if key_len == 0 {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(key, key_len) }
    };
    unsafe { slot.write(Some(HmacCtx::new(key_bytes))) };
    mark("hmac-sha256");
    1
}

#[no_mangle]
pub extern "C" fn g_hmac_sha256_update(
    ctx: *mut GHmacCtx,
    data: *const u8,
    len: usize,
) -> i32 {
    let Some(slot) = hslot(ctx) else { return 0 };
    if len == 0 {
        return 1;
    }
    if data.is_null() {
        return 0;
    }
    // SAFETY: data readable for len bytes per caller contract.
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    let Some(state) = (unsafe { (*slot).as_mut() }) else {
        return 0;
    };
    state.update(bytes);
    1
}

#[no_mangle]
pub extern "C" fn g_hmac_sha256_clone(dst: *mut GHmacCtx, src: *const GHmacCtx) -> i32 {
    let (Some(d), Some(s)) = (hslot(dst), hslot(src as *mut GHmacCtx)) else {
        return 0;
    };
    // SAFETY: both slots valid; clone the live source state into dst.
    let Some(state) = (unsafe { (*s).as_ref() }) else {
        return 0;
    };
    unsafe { d.write(Some(state.clone())) };
    1
}

#[no_mangle]
pub extern "C" fn g_hmac_sha256_final(ctx: *mut GHmacCtx, out32: *mut u8) -> i32 {
    let Some(slot) = hslot(ctx) else { return 0 };
    if out32.is_null() {
        return 0;
    }
    // SAFETY: take() leaves None so a second final fails.
    let taken = unsafe { (*slot).take() };
    let Some(state) = taken else { return 0 };
    match state.finish() {
        HashOutput::Sha256(bytes) => {
            // SAFETY: out32 points to >= 32 writable bytes by caller contract.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out32, 32) };
            1
        }
        _ => 0,
    }
}

#[no_mangle]
pub extern "C" fn g_sha256_clone(dst: *mut GSha256Ctx, src: *const GSha256Ctx) -> i32 {
    let (Some(d), Some(s)) = (slot(dst), slot(src as *mut GSha256Ctx)) else {
        return 0;
    };
    // SAFETY: both slots valid; clone the live source state into dst.
    let Some(state) = (unsafe { (*s).as_ref() }) else {
        return 0;
    };
    unsafe { d.write(Some(state.clone())) };
    1
}

#[no_mangle]
pub extern "C" fn g_sha256_final(ctx: *mut GSha256Ctx, out32: *mut u8) -> i32 {
    let Some(slot) = slot(ctx) else { return 0 };
    if out32.is_null() {
        return 0;
    }
    // SAFETY: slot is valid; take() leaves None so a second final fails.
    let taken = unsafe { (*slot).take() };
    let Some(state) = taken else { return 0 };
    match state.finish() {
        HashOutput::Sha256(bytes) => {
            // SAFETY: out32 points to >= 32 writable bytes by caller contract.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out32, 32) };
            1
        }
        _ => 0,
    }
}
