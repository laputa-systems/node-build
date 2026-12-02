// Prototype Graviola SHA-256 C ABI for the node-build OpenSSL spike.
//
// Caller contract: init, then zero or more updates, then exactly one final.
// Buffers are caller-owned. All entry points return 1 on success, 0 on
// failure (null pointers, use-after-final). No panics cross the FFI
// boundary on valid input; hardening (catch_unwind, zeroization) is an
// explicit follow-up, not this prototype.
use graviola::hashing::hmac::Hmac;
use graviola::hashing::sha3::{Sha3_256Context, Sha3_512Context};
use graviola::hashing::{Hash, HashContext, HashOutput, Sha256, Sha384, Sha512};

/// Streaming SHA-2 contexts; named via the public `Hash` trait because the
/// concrete context types are not re-exported.
type Ctx = <Sha256 as Hash>::Context;
type Ctx384 = <Sha384 as Hash>::Context;
type Ctx512 = <Sha512 as Hash>::Context;
/// Streaming HMAC-SHA-2; `Hmac` derives `Clone`, so copy works natively.
type HmacCtx = Hmac<Sha256>;
type Hmac384Ctx = Hmac<Sha384>;
type Hmac512Ctx = Hmac<Sha512>;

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

// --- AES-256-GCM -----------------------------------------------------------
// Node's cipher interface is streaming (AAD, then data updates, then final)
// while Graviola's `AesGcm` is one-shot. The shim buffers AAD and data and
// runs one encrypt/decrypt at final. Unbounded buffering is an explicit
// spike limitation, not a production design.

use graviola::aead::{AesGcm, ChaCha20Poly1305};

/// AEAD backend selected at init. Both providers expose the same one-shot
/// encrypt/decrypt shape over 12-byte nonces and 16-byte tags.
enum Backend {
    Aes(AesGcm),
    Cha(ChaCha20Poly1305),
}

struct AesGcmState {
    enc: Backend,
    nonce: [u8; 12],
    encrypt: bool,
    aad: Vec<u8>,
    data: Vec<u8>,
    tag: [u8; 16],
    has_tag: bool,
}

impl AesGcmState {
    fn encrypt_inout(&self, buf: &mut [u8], tag_out: &mut [u8; 16]) {
        match &self.enc {
            Backend::Aes(enc) => enc.encrypt(&self.nonce, &self.aad, buf, tag_out),
            Backend::Cha(enc) => enc.encrypt(&self.nonce, &self.aad, buf, tag_out),
        }
    }

    fn decrypt_inout(&self, buf: &mut [u8], tag: &[u8]) -> bool {
        let ok = match &self.enc {
            Backend::Aes(enc) => enc.decrypt(&self.nonce, &self.aad, buf, tag),
            Backend::Cha(enc) => enc.decrypt(&self.nonce, &self.aad, buf, tag),
        };
        ok.is_ok()
    }
}

/// Handle; null means uninitialized. Freed by reset; final keeps it alive
/// for tag retrieval.
#[repr(C)]
pub struct GAesGcmCtx {
    state: *mut AesGcmState,
}

// --- Random ---------------------------------------------------------------
// Single choke point behind node:crypto::randomBytes (see CSPRNG in
// ncrypto.cc). Graviola's SystemRandom draws from the OS; no seeding step
// exists to skip.

use graviola::random;

#[no_mangle]
pub extern "C" fn g_random_fill(out: *mut u8, len: usize) -> i32 {
    if len == 0 {
        return 1;
    }
    if out.is_null() {
        return 0;
    }
    // SAFETY: out writable for len bytes per caller contract.
    let bytes = unsafe { core::slice::from_raw_parts_mut(out, len) };
    match random::fill(bytes) {
        Ok(()) => {
            mark("random");
            1
        }
        Err(_) => 0,
    }
}

fn aes_slot(raw: *mut GAesGcmCtx) -> Option<*mut AesGcmState> {
    if raw.is_null() {
        return None;
    }
    // SAFETY: non-null per check; handle owned by the caller context.
    let handle = unsafe { (*raw).state };
    if handle.is_null() {
        return None;
    }
    Some(handle)
}

/// `alg`: 1 = AES-GCM (16- or 32-byte key), 2 = ChaCha20-Poly1305
/// (32-byte key). Anything else fails closed.
#[no_mangle]
pub extern "C" fn g_aesgcm_init(
    ctx: *mut GAesGcmCtx,
    key: *const u8,
    key_len: usize,
    nonce12: *const u8,
    encrypt: i32,
    alg: i32,
) -> i32 {
    if ctx.is_null() || key.is_null() || nonce12.is_null() {
        return 0;
    }
    if key_len == 0 {
        return 0;
    }
    // SAFETY: key readable for key_len and nonce for 12 bytes per contract.
    let (key_bytes, nonce) = unsafe {
        (
            core::slice::from_raw_parts(key, key_len),
            core::slice::from_raw_parts(nonce12, 12),
        )
    };
    let Ok(nonce): Result<[u8; 12], _> = nonce.try_into() else {
        return 0;
    };
    let enc = match alg {
        1 if key_len == 16 || key_len == 32 => Backend::Aes(AesGcm::new(key_bytes)),
        2 if key_len == 32 => {
            let Ok(key32): Result<[u8; 32], _> = key_bytes.try_into() else {
                return 0;
            };
            Backend::Cha(ChaCha20Poly1305::new(key32))
        }
        _ => return 0,
    };
    let state = Box::new(AesGcmState {
        enc,
        nonce,
        encrypt: encrypt != 0,
        aad: Vec::new(),
        data: Vec::new(),
        tag: [0u8; 16],
        has_tag: false,
    });
    unsafe { (*ctx).state = Box::into_raw(state) };
    mark(if alg == 2 { "chacha20-poly1305" } else { "aes-gcm" });
    1
}

#[no_mangle]
pub extern "C" fn g_aesgcm_aad(ctx: *mut GAesGcmCtx, aad: *const u8, len: usize) -> i32 {
    let Some(handle) = aes_slot(ctx) else { return 0 };
    if len == 0 {
        return 1;
    }
    if aad.is_null() {
        return 0;
    }
    // SAFETY: aad readable for len bytes per caller contract.
    let bytes = unsafe { core::slice::from_raw_parts(aad, len) };
    unsafe { (*handle).aad.extend_from_slice(bytes) };
    1
}

#[no_mangle]
pub extern "C" fn g_aesgcm_update(ctx: *mut GAesGcmCtx, data: *const u8, len: usize) -> i32 {
    let Some(handle) = aes_slot(ctx) else { return 0 };
    if len == 0 {
        return 1;
    }
    if data.is_null() {
        return 0;
    }
    // SAFETY: data readable for len bytes per caller contract.
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    unsafe { (*handle).data.extend_from_slice(bytes) };
    1
}

#[no_mangle]
pub extern "C" fn g_aesgcm_set_tag(ctx: *mut GAesGcmCtx, tag16: *const u8) -> i32 {
    let Some(handle) = aes_slot(ctx) else { return 0 };
    if tag16.is_null() {
        return 0;
    }
    // SAFETY: 16 tag bytes readable per caller contract.
    let tag = unsafe { core::slice::from_raw_parts(tag16, 16) };
    unsafe {
        (*handle).tag.copy_from_slice(tag);
        (*handle).has_tag = true;
    }
    1
}

#[no_mangle]
pub extern "C" fn g_aesgcm_final(
    ctx: *mut GAesGcmCtx,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    let Some(handle) = aes_slot(ctx) else { return 0 };
    if out.is_null() || out_len.is_null() {
        return 0;
    }
    // SAFETY: handle valid per aes_slot; fields owned by this state.
    let st = unsafe { &mut *handle };
    if out_cap < st.data.len() {
        return 0;
    }
    // SAFETY: out writable for data.len() bytes (capacity checked above).
    let out_buf = unsafe { core::slice::from_raw_parts_mut(out, st.data.len()) };
    out_buf.copy_from_slice(&st.data);
    let ok = if st.encrypt {
        let mut tag = [0u8; 16];
        st.encrypt_inout(out_buf, &mut tag);
        st.tag = tag;
        st.has_tag = true;
        true
    } else {
        if !st.has_tag {
            return 0;
        }
        st.decrypt_inout(out_buf, &st.tag)
    };
    if !ok {
        return 0;
    }
    unsafe { *out_len = st.data.len() };
    1
}

#[no_mangle]
pub extern "C" fn g_aesgcm_get_tag(ctx: *mut GAesGcmCtx, out16: *mut u8) -> i32 {
    let Some(handle) = aes_slot(ctx) else { return 0 };
    if out16.is_null() {
        return 0;
    }
    // SAFETY: handle valid; tag only meaningful after a final.
    let st = unsafe { &*handle };
    if !st.has_tag {
        return 0;
    }
    unsafe { core::ptr::copy_nonoverlapping(st.tag.as_ptr(), out16, 16) };
    1
}

#[no_mangle]
pub extern "C" fn g_aesgcm_reset(ctx: *mut GAesGcmCtx) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: null checked; dropping a null handle is skipped.
    let handle = unsafe { (*ctx).state };
    if !handle.is_null() {
        unsafe { drop(Box::from_raw(handle)) };
        unsafe { (*ctx).state = core::ptr::null_mut() };
    }
}

/// Buffered plaintext/ciphertext length, for sizing the final output.
/// Returns 0 for a null or uninitialized context.
#[no_mangle]
pub extern "C" fn g_aesgcm_pending(ctx: *mut GAesGcmCtx) -> usize {
    let Some(handle) = aes_slot(ctx) else { return 0 };
    // SAFETY: handle valid per aes_slot.
    unsafe { (*handle).data.len() }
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

// --- SHA-384 (explicit parallel of the SHA-256 block) -----------------------

#[repr(C, align(8))]
pub struct GSha384Ctx {
    opaque: [u8; 256],
}

const _: () = assert!(core::mem::size_of::<Option<Ctx384>>() <= 256);
const _: () = assert!(core::mem::align_of::<Option<Ctx384>>() <= 8);

fn slot384(raw: *mut GSha384Ctx) -> Option<*mut Option<Ctx384>> {
    if raw.is_null() {
        return None;
    }
    Some(unsafe { (*raw).opaque.as_mut_ptr() as *mut Option<Ctx384> })
}

#[no_mangle]
pub extern "C" fn g_sha384_init(ctx: *mut GSha384Ctx) -> i32 {
    let Some(slot) = slot384(ctx) else { return 0 };
    unsafe { slot.write(Some(Sha384::new())) };
    mark("sha384");
    1
}

#[no_mangle]
pub extern "C" fn g_sha384_update(ctx: *mut GSha384Ctx, data: *const u8, len: usize) -> i32 {
    let Some(slot) = slot384(ctx) else { return 0 };
    if len == 0 {
        return 1;
    }
    if data.is_null() {
        return 0;
    }
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    let Some(state) = (unsafe { (*slot).as_mut() }) else {
        return 0;
    };
    state.update(bytes);
    1
}

#[no_mangle]
pub extern "C" fn g_sha384_clone(dst: *mut GSha384Ctx, src: *const GSha384Ctx) -> i32 {
    let (Some(d), Some(s)) = (slot384(dst), slot384(src as *mut GSha384Ctx)) else {
        return 0;
    };
    let Some(state) = (unsafe { (*s).as_ref() }) else {
        return 0;
    };
    unsafe { d.write(Some(state.clone())) };
    1
}

#[no_mangle]
pub extern "C" fn g_sha384_final(ctx: *mut GSha384Ctx, out48: *mut u8) -> i32 {
    let Some(slot) = slot384(ctx) else { return 0 };
    if out48.is_null() {
        return 0;
    }
    let taken = unsafe { (*slot).take() };
    let Some(state) = taken else { return 0 };
    match state.finish() {
        HashOutput::Sha384(bytes) => {
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out48, 48) };
            1
        }
        _ => 0,
    }
}

// --- SHA-512 (explicit parallel of the SHA-256 block) -----------------------

#[repr(C, align(8))]
pub struct GSha512Ctx {
    opaque: [u8; 256],
}

const _: () = assert!(core::mem::size_of::<Option<Ctx512>>() <= 256);
const _: () = assert!(core::mem::align_of::<Option<Ctx512>>() <= 8);

fn slot512(raw: *mut GSha512Ctx) -> Option<*mut Option<Ctx512>> {
    if raw.is_null() {
        return None;
    }
    Some(unsafe { (*raw).opaque.as_mut_ptr() as *mut Option<Ctx512> })
}

#[no_mangle]
pub extern "C" fn g_sha512_init(ctx: *mut GSha512Ctx) -> i32 {
    let Some(slot) = slot512(ctx) else { return 0 };
    unsafe { slot.write(Some(Sha512::new())) };
    mark("sha512");
    1
}

#[no_mangle]
pub extern "C" fn g_sha512_update(ctx: *mut GSha512Ctx, data: *const u8, len: usize) -> i32 {
    let Some(slot) = slot512(ctx) else { return 0 };
    if len == 0 {
        return 1;
    }
    if data.is_null() {
        return 0;
    }
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    let Some(state) = (unsafe { (*slot).as_mut() }) else {
        return 0;
    };
    state.update(bytes);
    1
}

#[no_mangle]
pub extern "C" fn g_sha512_clone(dst: *mut GSha512Ctx, src: *const GSha512Ctx) -> i32 {
    let (Some(d), Some(s)) = (slot512(dst), slot512(src as *mut GSha512Ctx)) else {
        return 0;
    };
    let Some(state) = (unsafe { (*s).as_ref() }) else {
        return 0;
    };
    unsafe { d.write(Some(state.clone())) };
    1
}

#[no_mangle]
pub extern "C" fn g_sha512_final(ctx: *mut GSha512Ctx, out64: *mut u8) -> i32 {
    let Some(slot) = slot512(ctx) else { return 0 };
    if out64.is_null() {
        return 0;
    }
    let taken = unsafe { (*slot).take() };
    let Some(state) = taken else { return 0 };
    match state.finish() {
        HashOutput::Sha512(bytes) => {
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out64, 64) };
            1
        }
        _ => 0,
    }
}

// --- HMAC-SHA-384 (explicit parallel of the HMAC-SHA-256 block) -------------

#[repr(C, align(8))]
pub struct GHmac384Ctx {
    opaque: [u8; 512],
}

const _: () = assert!(core::mem::size_of::<Option<Hmac384Ctx>>() <= 512);
const _: () = assert!(core::mem::align_of::<Option<Hmac384Ctx>>() <= 8);

fn hslot384(raw: *mut GHmac384Ctx) -> Option<*mut Option<Hmac384Ctx>> {
    if raw.is_null() {
        return None;
    }
    Some(unsafe { (*raw).opaque.as_mut_ptr() as *mut Option<Hmac384Ctx> })
}

#[no_mangle]
pub extern "C" fn g_hmac_sha384_init(ctx: *mut GHmac384Ctx, key: *const u8, key_len: usize) -> i32 {
    let Some(slot) = hslot384(ctx) else { return 0 };
    if key_len > 0 && key.is_null() {
        return 0;
    }
    let key_bytes = if key_len == 0 {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(key, key_len) }
    };
    unsafe { slot.write(Some(Hmac384Ctx::new(key_bytes))) };
    mark("hmac-sha384");
    1
}

#[no_mangle]
pub extern "C" fn g_hmac_sha384_update(ctx: *mut GHmac384Ctx, data: *const u8, len: usize) -> i32 {
    let Some(slot) = hslot384(ctx) else { return 0 };
    if len == 0 {
        return 1;
    }
    if data.is_null() {
        return 0;
    }
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    let Some(state) = (unsafe { (*slot).as_mut() }) else {
        return 0;
    };
    state.update(bytes);
    1
}

#[no_mangle]
pub extern "C" fn g_hmac_sha384_clone(dst: *mut GHmac384Ctx, src: *const GHmac384Ctx) -> i32 {
    let (Some(d), Some(s)) = (hslot384(dst), hslot384(src as *mut GHmac384Ctx)) else {
        return 0;
    };
    let Some(state) = (unsafe { (*s).as_ref() }) else {
        return 0;
    };
    unsafe { d.write(Some(state.clone())) };
    1
}

#[no_mangle]
pub extern "C" fn g_hmac_sha384_final(ctx: *mut GHmac384Ctx, out48: *mut u8) -> i32 {
    let Some(slot) = hslot384(ctx) else { return 0 };
    if out48.is_null() {
        return 0;
    }
    let taken = unsafe { (*slot).take() };
    let Some(state) = taken else { return 0 };
    match state.finish() {
        HashOutput::Sha384(bytes) => {
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out48, 48) };
            1
        }
        _ => 0,
    }
}

// --- HMAC-SHA-512 (explicit parallel of the HMAC-SHA-256 block) -------------

#[repr(C, align(8))]
pub struct GHmac512Ctx {
    opaque: [u8; 1024],
}

const _: () = assert!(core::mem::size_of::<Option<Hmac512Ctx>>() <= 1024);
const _: () = assert!(core::mem::align_of::<Option<Hmac512Ctx>>() <= 8);

fn hslot512(raw: *mut GHmac512Ctx) -> Option<*mut Option<Hmac512Ctx>> {
    if raw.is_null() {
        return None;
    }
    Some(unsafe { (*raw).opaque.as_mut_ptr() as *mut Option<Hmac512Ctx> })
}

#[no_mangle]
pub extern "C" fn g_hmac_sha512_init(ctx: *mut GHmac512Ctx, key: *const u8, key_len: usize) -> i32 {
    let Some(slot) = hslot512(ctx) else { return 0 };
    if key_len > 0 && key.is_null() {
        return 0;
    }
    let key_bytes = if key_len == 0 {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(key, key_len) }
    };
    unsafe { slot.write(Some(Hmac512Ctx::new(key_bytes))) };
    mark("hmac-sha512");
    1
}

#[no_mangle]
pub extern "C" fn g_hmac_sha512_update(ctx: *mut GHmac512Ctx, data: *const u8, len: usize) -> i32 {
    let Some(slot) = hslot512(ctx) else { return 0 };
    if len == 0 {
        return 1;
    }
    if data.is_null() {
        return 0;
    }
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    let Some(state) = (unsafe { (*slot).as_mut() }) else {
        return 0;
    };
    state.update(bytes);
    1
}

#[no_mangle]
pub extern "C" fn g_hmac_sha512_clone(dst: *mut GHmac512Ctx, src: *const GHmac512Ctx) -> i32 {
    let (Some(d), Some(s)) = (hslot512(dst), hslot512(src as *mut GHmac512Ctx)) else {
        return 0;
    };
    let Some(state) = (unsafe { (*s).as_ref() }) else {
        return 0;
    };
    unsafe { d.write(Some(state.clone())) };
    1
}

#[no_mangle]
pub extern "C" fn g_hmac_sha512_final(ctx: *mut GHmac512Ctx, out64: *mut u8) -> i32 {
    let Some(slot) = hslot512(ctx) else { return 0 };
    if out64.is_null() {
        return 0;
    }
    let taken = unsafe { (*slot).take() };
    let Some(state) = taken else { return 0 };
    match state.finish() {
        HashOutput::Sha512(bytes) => {
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out64, 64) };
            1
        }
        _ => 0,
    }
}

// --- SHA3-256 (same streaming shape; no Clone: copy fails closed) ----------

#[repr(C, align(8))]
pub struct GSha3_256Ctx {
    opaque: [u8; 512],
}

const _: () = assert!(core::mem::size_of::<Option<Sha3_256Context>>() <= 512);
const _: () = assert!(core::mem::align_of::<Option<Sha3_256Context>>() <= 8);

fn slot3_256(raw: *mut GSha3_256Ctx) -> Option<*mut Option<Sha3_256Context>> {
    if raw.is_null() {
        return None;
    }
    Some(unsafe { (*raw).opaque.as_mut_ptr() as *mut Option<Sha3_256Context> })
}

#[no_mangle]
pub extern "C" fn g_sha3_256_init(ctx: *mut GSha3_256Ctx) -> i32 {
    let Some(slot) = slot3_256(ctx) else { return 0 };
    unsafe { slot.write(Some(Sha3_256Context::new())) };
    mark("sha3-256");
    1
}

#[no_mangle]
pub extern "C" fn g_sha3_256_update(ctx: *mut GSha3_256Ctx, data: *const u8, len: usize) -> i32 {
    let Some(slot) = slot3_256(ctx) else { return 0 };
    if len == 0 {
        return 1;
    }
    if data.is_null() {
        return 0;
    }
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    let Some(state) = (unsafe { (*slot).as_mut() }) else {
        return 0;
    };
    state.update(bytes);
    1
}

#[no_mangle]
pub extern "C" fn g_sha3_256_final(ctx: *mut GSha3_256Ctx, out32: *mut u8) -> i32 {
    let Some(slot) = slot3_256(ctx) else { return 0 };
    if out32.is_null() {
        return 0;
    }
    let taken = unsafe { (*slot).take() };
    let Some(state) = taken else { return 0 };
    let bytes = state.finish();
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out32, 32) };
    1
}

// --- SHA3-512 (same shape and copy limitation as SHA3-256) ------------------

#[repr(C, align(8))]
pub struct GSha3_512Ctx {
    opaque: [u8; 512],
}

const _: () = assert!(core::mem::size_of::<Option<Sha3_512Context>>() <= 512);
const _: () = assert!(core::mem::align_of::<Option<Sha3_512Context>>() <= 8);

fn slot3_512(raw: *mut GSha3_512Ctx) -> Option<*mut Option<Sha3_512Context>> {
    if raw.is_null() {
        return None;
    }
    Some(unsafe { (*raw).opaque.as_mut_ptr() as *mut Option<Sha3_512Context> })
}

#[no_mangle]
pub extern "C" fn g_sha3_512_init(ctx: *mut GSha3_512Ctx) -> i32 {
    let Some(slot) = slot3_512(ctx) else { return 0 };
    unsafe { slot.write(Some(Sha3_512Context::new())) };
    mark("sha3-512");
    1
}

#[no_mangle]
pub extern "C" fn g_sha3_512_update(ctx: *mut GSha3_512Ctx, data: *const u8, len: usize) -> i32 {
    let Some(slot) = slot3_512(ctx) else { return 0 };
    if len == 0 {
        return 1;
    }
    if data.is_null() {
        return 0;
    }
    let bytes = unsafe { core::slice::from_raw_parts(data, len) };
    let Some(state) = (unsafe { (*slot).as_mut() }) else {
        return 0;
    };
    state.update(bytes);
    1
}

#[no_mangle]
pub extern "C" fn g_sha3_512_final(ctx: *mut GSha3_512Ctx, out64: *mut u8) -> i32 {
    let Some(slot) = slot3_512(ctx) else { return 0 };
    if out64.is_null() {
        return 0;
    }
    let taken = unsafe { (*slot).take() };
    let Some(state) = taken else { return 0 };
    let bytes = state.finish();
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out64, 64) };
    1
}

// --- KDFs (one-shot; RustCrypto per the adopted policy) ---------------------
// PBKDF2/scrypt/HKDF have no Graviola provider. The RustCrypto crates are
// vetted upstream implementations also used by python-build's backend.
// All entry points fail closed (return 0) on any invalid input; the C++
// side maps that to Node's existing error paths.

use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use scrypt::{Params as ScryptParams, scrypt as scrypt_kdf};
use sha2::{Sha256 as RSha256, Sha384 as RSha384, Sha512 as RSha512};

fn bytes_or_empty<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: non-null with len readable bytes per caller contract.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// PBKDF2-HMAC-SHA-2. `prf`: 1 = SHA-256, 2 = SHA-384, 3 = SHA-512.
#[no_mangle]
pub extern "C" fn g_pbkdf2(
    prf: i32,
    pass: *const u8,
    pass_len: usize,
    salt: *const u8,
    salt_len: usize,
    iterations: u32,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let (Some(password), Some(salt)) = (bytes_or_empty(pass, pass_len), bytes_or_empty(salt, salt_len)) else {
        return 0;
    };
    if out.is_null() || out_len == 0 || iterations == 0 {
        return 0;
    }
    // SAFETY: out writable for out_len bytes per caller contract.
    let out_buf = unsafe { core::slice::from_raw_parts_mut(out, out_len) };
    match prf {
        1 => pbkdf2_hmac::<RSha256>(password, salt, iterations, out_buf),
        2 => pbkdf2_hmac::<RSha384>(password, salt, iterations, out_buf),
        3 => pbkdf2_hmac::<RSha512>(password, salt, iterations, out_buf),
        _ => return 0,
    }
    mark("pbkdf2");
    1
}

/// scrypt. The C++ caller pre-checks the RFC 7914 memory bound
/// (128·N·r·p ≤ maxmem) so the unconditional RustCrypto allocation below
/// cannot OOM on hostile parameters; this is re-checked here defensively.
#[no_mangle]
pub extern "C" fn g_scrypt(
    pass: *const u8,
    pass_len: usize,
    salt: *const u8,
    salt_len: usize,
    n: u64,
    r: u64,
    p: u64,
    maxmem: u64,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let (Some(password), Some(salt)) = (bytes_or_empty(pass, pass_len), bytes_or_empty(salt, salt_len)) else {
        return 0;
    };
    if out.is_null() || out_len == 0 {
        return 0;
    }
    // N must be an exact power of two fitting the u8 log factor.
    if n < 2 || (n & (n - 1)) != 0 || n > (1 << 63) {
        return 0;
    }
    if r == 0 || p == 0 || r > u32::MAX as u64 || p > u32::MAX as u64 {
        return 0;
    }
    let log_n = 63 - n.leading_zeros() as u8;
    let need = (n as u128) * (r as u128) * (p as u128) * 128;
    if need > maxmem as u128 {
        return 0;
    }
    let params = match ScryptParams::new(log_n, r as u32, p as u32, out_len) {
        Ok(params) => params,
        Err(_) => return 0,
    };
    // SAFETY: out writable for out_len bytes per caller contract.
    let out_buf = unsafe { core::slice::from_raw_parts_mut(out, out_len) };
    if scrypt_kdf(password, salt, &params, out_buf).is_err() {
        return 0;
    }
    mark("scrypt");
    1
}

/// HKDF extract-and-expand. `hash`: 1 = SHA-256, 2 = SHA-384, 3 = SHA-512.
#[no_mangle]
pub extern "C" fn g_hkdf(
    hash: i32,
    ikm: *const u8,
    ikm_len: usize,
    salt: *const u8,
    salt_len: usize,
    info: *const u8,
    info_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let (Some(ikm), Some(salt), Some(info)) = (
        bytes_or_empty(ikm, ikm_len),
        bytes_or_empty(salt, salt_len),
        bytes_or_empty(info, info_len),
    ) else {
        return 0;
    };
    if out.is_null() || out_len == 0 {
        return 0;
    }
    // SAFETY: out writable for out_len bytes per caller contract.
    let out_buf = unsafe { core::slice::from_raw_parts_mut(out, out_len) };
    let salt_opt = if salt.is_empty() { None } else { Some(salt) };
    let ok = match hash {
        1 => Hkdf::<RSha256>::new(salt_opt, ikm).expand(info, out_buf).is_ok(),
        2 => Hkdf::<RSha384>::new(salt_opt, ikm).expand(info, out_buf).is_ok(),
        3 => Hkdf::<RSha512>::new(salt_opt, ikm).expand(info, out_buf).is_ok(),
        _ => false,
    };
    if !ok {
        return 0;
    }
    mark("hkdf");
    1
}
