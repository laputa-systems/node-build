mod keys;

use rustls_ffi as _;
use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;

use graviola::aead::{AesGcm, ChaCha20Poly1305};
use graviola::hashing::hmac::Hmac;
use graviola::hashing::sha3::{Sha3_256Context, Sha3_512Context};
use graviola::hashing::{Hash, HashContext, Sha256, Sha384, Sha512};

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

fn record_service(service: &str) {
    static MARKER: OnceLock<Option<PathBuf>> = OnceLock::new();
    let marker = MARKER.get_or_init(|| {
        std::env::var_os("GRAVIOLA_SHIM_MARKER")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    });
    let Some(path) = marker else { return };
    let line = format!("{service}\n");
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = file.write_all(line.as_bytes());
    }
}

/// # Safety
/// When `len` is nonzero, `ptr` must point to `len` readable bytes that stay
/// valid and unmodified for `'a`.
unsafe fn input<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() || len > isize::MAX as usize {
        return None;
    }
    // SAFETY: non-null, nonzero length within isize::MAX; readability is the caller's precondition.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// # Safety
/// When `len` is nonzero, `ptr` must point to `len` writable bytes that no
/// other reference aliases for `'a`.
unsafe fn output<'a>(ptr: *mut u8, len: usize) -> Option<&'a mut [u8]> {
    if len == 0 {
        return Some(&mut []);
    }
    if ptr.is_null() || len > isize::MAX as usize {
        return None;
    }
    // SAFETY: non-null, nonzero length within isize::MAX; writability and exclusivity are the caller's precondition.
    Some(unsafe { core::slice::from_raw_parts_mut(ptr, len) })
}

/// # Safety
/// `ptr` must be null or a live handle from the matching `*_new` function
/// that nothing else references for `'a`.
unsafe fn handle<'a, T>(ptr: *mut T) -> Option<&'a mut T> {
    // SAFETY: null maps to None; a non-null pointer is a live, unaliased Box allocation by precondition.
    unsafe { ptr.as_mut() }
}

/// # Safety
/// `ptr` must be null or a live handle from the matching `*_new` function.
unsafe fn shared<'a, T>(ptr: *const T) -> Option<&'a T> {
    // SAFETY: null maps to None; a non-null pointer is a live Box allocation by precondition.
    unsafe { ptr.as_ref() }
}

/// # Safety
/// `ptr` must be null or come from `Box::into_raw` in the matching `*_new`
/// function and not have been released before; this call releases it.
unsafe fn release<T>(ptr: *mut T) {
    if !ptr.is_null() {
        // SAFETY: the pointer came from Box::into_raw and is released exactly once.
        drop(unsafe { Box::from_raw(ptr) });
    }
}

fn status(ok: bool) -> i32 {
    i32::from(ok)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DigestAlg {
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_512,
}

impl DigestAlg {
    fn from_id(id: i32) -> Option<Self> {
        match id {
            1 => Some(Self::Sha256),
            2 => Some(Self::Sha384),
            3 => Some(Self::Sha512),
            4 => Some(Self::Sha3_256),
            5 => Some(Self::Sha3_512),
            _ => None,
        }
    }

    fn size(self) -> usize {
        match self {
            Self::Sha256 | Self::Sha3_256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 | Self::Sha3_512 => 64,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
            Self::Sha3_256 => "sha3-256",
            Self::Sha3_512 => "sha3-512",
        }
    }
}

#[derive(Clone, Copy)]
enum Sha2Alg {
    Sha256,
    Sha384,
    Sha512,
}

impl Sha2Alg {
    fn from_id(id: i32) -> Option<Self> {
        match DigestAlg::from_id(id)? {
            DigestAlg::Sha256 => Some(Self::Sha256),
            DigestAlg::Sha384 => Some(Self::Sha384),
            DigestAlg::Sha512 => Some(Self::Sha512),
            DigestAlg::Sha3_256 | DigestAlg::Sha3_512 => None,
        }
    }

    fn size(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }
}

enum DigestState {
    Sha256(<Sha256 as Hash>::Context),
    Sha384(<Sha384 as Hash>::Context),
    Sha512(<Sha512 as Hash>::Context),
    Sha3_256(Sha3_256Context),
    Sha3_512(Sha3_512Context),
}

impl DigestState {
    fn new(alg: DigestAlg) -> Self {
        match alg {
            DigestAlg::Sha256 => Self::Sha256(Sha256::new()),
            DigestAlg::Sha384 => Self::Sha384(Sha384::new()),
            DigestAlg::Sha512 => Self::Sha512(Sha512::new()),
            DigestAlg::Sha3_256 => Self::Sha3_256(Sha3_256Context::new()),
            DigestAlg::Sha3_512 => Self::Sha3_512(Sha3_512Context::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(ctx) => ctx.update(data),
            Self::Sha384(ctx) => ctx.update(data),
            Self::Sha512(ctx) => ctx.update(data),
            Self::Sha3_256(ctx) => ctx.update(data),
            Self::Sha3_512(ctx) => ctx.update(data),
        }
    }

    fn finish_into(self, out: &mut [u8]) {
        match self {
            Self::Sha256(ctx) => out.copy_from_slice(ctx.finish().as_ref()),
            Self::Sha384(ctx) => out.copy_from_slice(ctx.finish().as_ref()),
            Self::Sha512(ctx) => out.copy_from_slice(ctx.finish().as_ref()),
            Self::Sha3_256(ctx) => out.copy_from_slice(&ctx.finish()),
            Self::Sha3_512(ctx) => out.copy_from_slice(&ctx.finish()),
        }
    }

    fn duplicate(&self) -> Option<Self> {
        match self {
            Self::Sha256(ctx) => Some(Self::Sha256(ctx.clone())),
            Self::Sha384(ctx) => Some(Self::Sha384(ctx.clone())),
            Self::Sha512(ctx) => Some(Self::Sha512(ctx.clone())),
            Self::Sha3_256(_) | Self::Sha3_512(_) => None,
        }
    }
}

pub struct DigestHandle {
    alg: DigestAlg,
    state: Option<DigestState>,
}

#[unsafe(no_mangle)]
pub extern "C" fn gshim_digest_new(alg: i32) -> *mut DigestHandle {
    let Some(alg) = DigestAlg::from_id(alg) else {
        return core::ptr::null_mut();
    };
    record_service(alg.name());
    Box::into_raw(Box::new(DigestHandle { alg, state: Some(DigestState::new(alg)) }))
}

/// # Safety
/// `graviola_shim.h` contract: a live handle and `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_digest_update(digest: *mut DigestHandle, data: *const u8, len: usize) -> i32 {
    // SAFETY: the caller passes null or a live, unaliased digest handle.
    let Some(digest) = (unsafe { handle(digest) }) else { return 0 };
    // SAFETY: the caller passes `len` readable bytes.
    let Some(data) = (unsafe { input(data, len) }) else { return 0 };
    let Some(state) = digest.state.as_mut() else { return 0 };
    state.update(data);
    1
}

/// # Safety
/// `graviola_shim.h` contract: a live handle and `out_len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_digest_final(digest: *mut DigestHandle, out: *mut u8, out_len: usize) -> i32 {
    // SAFETY: the caller passes null or a live, unaliased digest handle.
    let Some(digest) = (unsafe { handle(digest) }) else { return 0 };
    // SAFETY: the caller passes `out_len` writable bytes.
    let Some(out) = (unsafe { output(out, out_len) }) else { return 0 };
    if out.len() != digest.alg.size() {
        return 0;
    }
    let Some(state) = digest.state.take() else { return 0 };
    state.finish_into(out);
    1
}

/// # Safety
/// `graviola_shim.h` contract: two distinct live handles.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_digest_copy(dst: *mut DigestHandle, src: *const DigestHandle) -> i32 {
    if core::ptr::eq(dst, src) {
        return 0;
    }
    // SAFETY: the caller passes null or a live digest handle distinct from `dst`.
    let Some(src) = (unsafe { shared(src) }) else { return 0 };
    // SAFETY: the caller passes null or a live, unaliased digest handle.
    let Some(dst) = (unsafe { handle(dst) }) else { return 0 };
    if dst.alg != src.alg {
        return 0;
    }
    let Some(state) = src.state.as_ref().and_then(DigestState::duplicate) else {
        return 0;
    };
    dst.state = Some(state);
    1
}

/// # Safety
/// `graviola_shim.h` contract: null or a handle not yet released.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_digest_free(digest: *mut DigestHandle) {
    // SAFETY: the caller passes null or an unreleased handle from gshim_digest_new.
    unsafe { release(digest) }
}

/// # Safety
/// `graviola_shim.h` contract: `len` readable and `out_len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_digest_oneshot(
    alg: i32,
    data: *const u8,
    len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let Some(alg) = DigestAlg::from_id(alg) else { return 0 };
    // SAFETY: the caller passes `len` readable bytes.
    let Some(data) = (unsafe { input(data, len) }) else { return 0 };
    // SAFETY: the caller passes `out_len` writable bytes.
    let Some(out) = (unsafe { output(out, out_len) }) else { return 0 };
    if out.len() != alg.size() {
        return 0;
    }
    let mut state = DigestState::new(alg);
    state.update(data);
    state.finish_into(out);
    record_service(alg.name());
    1
}

enum HmacState {
    Sha256(Hmac<Sha256>),
    Sha384(Hmac<Sha384>),
    Sha512(Hmac<Sha512>),
}

pub struct HmacHandle {
    alg: Sha2Alg,
    state: Option<HmacState>,
}

/// # Safety
/// `graviola_shim.h` contract: `key_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_hmac_new(alg: i32, key: *const u8, key_len: usize) -> *mut HmacHandle {
    let Some(alg) = Sha2Alg::from_id(alg) else {
        return core::ptr::null_mut();
    };
    // SAFETY: the caller passes `key_len` readable bytes.
    let Some(key) = (unsafe { input(key, key_len) }) else {
        return core::ptr::null_mut();
    };
    let state = match alg {
        Sha2Alg::Sha256 => HmacState::Sha256(Hmac::new(key)),
        Sha2Alg::Sha384 => HmacState::Sha384(Hmac::new(key)),
        Sha2Alg::Sha512 => HmacState::Sha512(Hmac::new(key)),
    };
    record_service(&format!("hmac-{}", alg.name()));
    Box::into_raw(Box::new(HmacHandle { alg, state: Some(state) }))
}

/// # Safety
/// `graviola_shim.h` contract: a live handle and `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_hmac_update(hmac: *mut HmacHandle, data: *const u8, len: usize) -> i32 {
    // SAFETY: the caller passes null or a live, unaliased HMAC handle.
    let Some(hmac) = (unsafe { handle(hmac) }) else { return 0 };
    // SAFETY: the caller passes `len` readable bytes.
    let Some(data) = (unsafe { input(data, len) }) else { return 0 };
    match hmac.state.as_mut() {
        Some(HmacState::Sha256(ctx)) => ctx.update(data),
        Some(HmacState::Sha384(ctx)) => ctx.update(data),
        Some(HmacState::Sha512(ctx)) => ctx.update(data),
        None => return 0,
    }
    1
}

/// # Safety
/// `graviola_shim.h` contract: a live handle and `out_len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_hmac_final(hmac: *mut HmacHandle, out: *mut u8, out_len: usize) -> i32 {
    // SAFETY: the caller passes null or a live, unaliased HMAC handle.
    let Some(hmac) = (unsafe { handle(hmac) }) else { return 0 };
    // SAFETY: the caller passes `out_len` writable bytes.
    let Some(out) = (unsafe { output(out, out_len) }) else { return 0 };
    if out.len() != hmac.alg.size() {
        return 0;
    }
    let tag = match hmac.state.take() {
        Some(HmacState::Sha256(ctx)) => ctx.finish(),
        Some(HmacState::Sha384(ctx)) => ctx.finish(),
        Some(HmacState::Sha512(ctx)) => ctx.finish(),
        None => return 0,
    };
    out.copy_from_slice(tag.as_ref());
    1
}

/// # Safety
/// `graviola_shim.h` contract: null or a handle not yet released.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_hmac_free(hmac: *mut HmacHandle) {
    // SAFETY: the caller passes null or an unreleased handle from gshim_hmac_new.
    unsafe { release(hmac) }
}

enum AeadCipher {
    AesGcm(Box<AesGcm>),
    ChaCha20Poly1305(ChaCha20Poly1305),
}

enum AeadStage {
    Encrypting,
    Decrypting { tag: Option<[u8; TAG_LEN]> },
    Encrypted { tag: [u8; TAG_LEN] },
    Finished,
}

pub struct AeadHandle {
    cipher: AeadCipher,
    nonce: [u8; NONCE_LEN],
    aad: Vec<u8>,
    data: Vec<u8>,
    stage: AeadStage,
}

impl AeadHandle {
    fn buffering(&self) -> bool {
        matches!(self.stage, AeadStage::Encrypting | AeadStage::Decrypting { .. })
    }

    fn seal(&self, inout: &mut [u8]) -> [u8; TAG_LEN] {
        let mut tag = [0u8; TAG_LEN];
        match &self.cipher {
            AeadCipher::AesGcm(cipher) => cipher.encrypt(&self.nonce, &self.aad, inout, &mut tag),
            AeadCipher::ChaCha20Poly1305(cipher) => cipher.encrypt(&self.nonce, &self.aad, inout, &mut tag),
        }
        tag
    }

    fn open(&self, inout: &mut [u8], tag: &[u8; TAG_LEN]) -> bool {
        match &self.cipher {
            AeadCipher::AesGcm(cipher) => cipher.decrypt(&self.nonce, &self.aad, inout, tag).is_ok(),
            AeadCipher::ChaCha20Poly1305(cipher) => cipher.decrypt(&self.nonce, &self.aad, inout, tag).is_ok(),
        }
    }

    fn wipe(&mut self) {
        self.data.fill(0);
        self.aad.fill(0);
        core::hint::black_box((&self.data, &self.aad));
        self.data.clear();
        self.aad.clear();
    }
}

impl Drop for AeadHandle {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// # Safety
/// `graviola_shim.h` contract: `key_len` and `nonce_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_aead_new(
    alg: i32,
    encrypt: i32,
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
) -> *mut AeadHandle {
    // SAFETY: the caller passes `key_len` readable bytes.
    let Some(key) = (unsafe { input(key, key_len) }) else {
        return core::ptr::null_mut();
    };
    // SAFETY: the caller passes `nonce_len` readable bytes.
    let Some(nonce) = (unsafe { input(nonce, nonce_len) }) else {
        return core::ptr::null_mut();
    };
    let Ok(nonce) = <[u8; NONCE_LEN]>::try_from(nonce) else {
        return core::ptr::null_mut();
    };
    let (cipher, name) = match (alg, key.len()) {
        (1, 16) => (AeadCipher::AesGcm(Box::new(AesGcm::new(key))), "aes-128-gcm"),
        (2, 32) => (AeadCipher::AesGcm(Box::new(AesGcm::new(key))), "aes-256-gcm"),
        (3, 32) => match <[u8; 32]>::try_from(key) {
            Ok(key) => (AeadCipher::ChaCha20Poly1305(ChaCha20Poly1305::new(key)), "chacha20-poly1305"),
            Err(_) => return core::ptr::null_mut(),
        },
        _ => return core::ptr::null_mut(),
    };
    let stage = if encrypt != 0 { AeadStage::Encrypting } else { AeadStage::Decrypting { tag: None } };
    record_service(name);
    Box::into_raw(Box::new(AeadHandle { cipher, nonce, aad: Vec::new(), data: Vec::new(), stage }))
}

/// # Safety
/// `graviola_shim.h` contract: a live handle and `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_aead_aad(aead: *mut AeadHandle, data: *const u8, len: usize) -> i32 {
    // SAFETY: the caller passes null or a live, unaliased AEAD handle.
    let Some(aead) = (unsafe { handle(aead) }) else { return 0 };
    // SAFETY: the caller passes `len` readable bytes.
    let Some(data) = (unsafe { input(data, len) }) else { return 0 };
    if !aead.buffering() || !aead.data.is_empty() {
        return 0;
    }
    aead.aad.extend_from_slice(data);
    1
}

/// # Safety
/// `graviola_shim.h` contract: a live handle and `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_aead_update(aead: *mut AeadHandle, data: *const u8, len: usize) -> i32 {
    // SAFETY: the caller passes null or a live, unaliased AEAD handle.
    let Some(aead) = (unsafe { handle(aead) }) else { return 0 };
    // SAFETY: the caller passes `len` readable bytes.
    let Some(data) = (unsafe { input(data, len) }) else { return 0 };
    if !aead.buffering() {
        return 0;
    }
    aead.data.extend_from_slice(data);
    1
}

/// # Safety
/// `graviola_shim.h` contract: null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_aead_pending(aead: *const AeadHandle) -> usize {
    // SAFETY: the caller passes null or a live AEAD handle.
    let aead = unsafe { shared(aead) };
    aead.map_or(0, |aead| aead.data.len())
}

/// # Safety
/// `graviola_shim.h` contract: a live handle and `tag_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_aead_set_tag(aead: *mut AeadHandle, tag: *const u8, tag_len: usize) -> i32 {
    // SAFETY: the caller passes null or a live, unaliased AEAD handle.
    let Some(aead) = (unsafe { handle(aead) }) else { return 0 };
    // SAFETY: the caller passes `tag_len` readable bytes.
    let Some(tag) = (unsafe { input(tag, tag_len) }) else { return 0 };
    let Ok(tag) = <[u8; TAG_LEN]>::try_from(tag) else { return 0 };
    match &mut aead.stage {
        AeadStage::Decrypting { tag: slot } => {
            *slot = Some(tag);
            1
        }
        AeadStage::Encrypting | AeadStage::Encrypted { .. } | AeadStage::Finished => 0,
    }
}

/// # Safety
/// `graviola_shim.h` contract: a live handle, `out_cap` writable bytes and a
/// writable length slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_aead_final(
    aead: *mut AeadHandle,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller passes null or a live, unaliased AEAD handle.
    let Some(aead) = (unsafe { handle(aead) }) else { return 0 };
    // SAFETY: the caller passes `out_cap` writable bytes.
    let Some(out) = (unsafe { output(out, out_cap) }) else { return 0 };
    // SAFETY: the caller passes null or a writable, aligned length slot.
    let Some(written) = (unsafe { out_len.as_mut() }) else { return 0 };
    let pending = aead.data.len();
    if pending > out.len() {
        return 0;
    }
    let inout = &mut out[..pending];
    let ok = match aead.stage {
        AeadStage::Encrypting => {
            inout.copy_from_slice(&aead.data);
            let tag = aead.seal(inout);
            aead.stage = AeadStage::Encrypted { tag };
            true
        }
        AeadStage::Decrypting { tag: Some(tag) } => {
            inout.copy_from_slice(&aead.data);
            let opened = aead.open(inout, &tag);
            aead.stage = AeadStage::Finished;
            opened
        }
        AeadStage::Decrypting { tag: None } | AeadStage::Encrypted { .. } | AeadStage::Finished => {
            return 0;
        }
    };
    aead.wipe();
    *written = if ok { pending } else { 0 };
    status(ok)
}

/// # Safety
/// `graviola_shim.h` contract: a live handle and `out_len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_aead_get_tag(aead: *const AeadHandle, out: *mut u8, out_len: usize) -> i32 {
    // SAFETY: the caller passes null or a live AEAD handle.
    let Some(aead) = (unsafe { shared(aead) }) else { return 0 };
    // SAFETY: the caller passes `out_len` writable bytes.
    let Some(out) = (unsafe { output(out, out_len) }) else { return 0 };
    match &aead.stage {
        AeadStage::Encrypted { tag } if out.len() == TAG_LEN => {
            out.copy_from_slice(tag);
            1
        }
        _ => 0,
    }
}

/// # Safety
/// `graviola_shim.h` contract: null or a handle not yet released.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_aead_free(aead: *mut AeadHandle) {
    // SAFETY: the caller passes null or an unreleased handle from gshim_aead_new.
    unsafe { release(aead) }
}

/// # Safety
/// `graviola_shim.h` contract: `len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_random_fill(out: *mut u8, len: usize) -> i32 {
    // SAFETY: the caller passes `len` writable bytes.
    let Some(out) = (unsafe { output(out, len) }) else { return 0 };
    if out.is_empty() {
        return 1;
    }
    let ok = graviola::random::fill(out).is_ok();
    if ok {
        record_service("random");
    }
    status(ok)
}

/// # Safety
/// `graviola_shim.h` contract: `pass_len` and `salt_len` readable and
/// `out_len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_pbkdf2(
    alg: i32,
    pass: *const u8,
    pass_len: usize,
    salt: *const u8,
    salt_len: usize,
    iterations: u32,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let Some(alg) = Sha2Alg::from_id(alg) else { return 0 };
    // SAFETY: the caller passes `pass_len` readable bytes.
    let Some(pass) = (unsafe { input(pass, pass_len) }) else { return 0 };
    // SAFETY: the caller passes `salt_len` readable bytes.
    let Some(salt) = (unsafe { input(salt, salt_len) }) else { return 0 };
    // SAFETY: the caller passes `out_len` writable bytes.
    let Some(out) = (unsafe { output(out, out_len) }) else { return 0 };
    if iterations == 0 || out.is_empty() {
        return 0;
    }
    match alg {
        Sha2Alg::Sha256 => pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pass, salt, iterations, out),
        Sha2Alg::Sha384 => pbkdf2::pbkdf2_hmac::<sha2::Sha384>(pass, salt, iterations, out),
        Sha2Alg::Sha512 => pbkdf2::pbkdf2_hmac::<sha2::Sha512>(pass, salt, iterations, out),
    }
    record_service(&format!("pbkdf2-{}", alg.name()));
    1
}

/// # Safety
/// `graviola_shim.h` contract: `ikm_len`, `salt_len` and `info_len` readable
/// and `out_len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_hkdf(
    alg: i32,
    ikm: *const u8,
    ikm_len: usize,
    salt: *const u8,
    salt_len: usize,
    info: *const u8,
    info_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let Some(alg) = Sha2Alg::from_id(alg) else { return 0 };
    // SAFETY: the caller passes `ikm_len` readable bytes.
    let Some(ikm) = (unsafe { input(ikm, ikm_len) }) else { return 0 };
    // SAFETY: the caller passes `salt_len` readable bytes.
    let Some(salt) = (unsafe { input(salt, salt_len) }) else { return 0 };
    // SAFETY: the caller passes `info_len` readable bytes.
    let Some(info) = (unsafe { input(info, info_len) }) else { return 0 };
    // SAFETY: the caller passes `out_len` writable bytes.
    let Some(out) = (unsafe { output(out, out_len) }) else { return 0 };
    if out.is_empty() {
        return 0;
    }
    let salt = (!salt.is_empty()).then_some(salt);
    let ok = match alg {
        Sha2Alg::Sha256 => hkdf::Hkdf::<sha2::Sha256>::new(salt, ikm).expand(info, out).is_ok(),
        Sha2Alg::Sha384 => hkdf::Hkdf::<sha2::Sha384>::new(salt, ikm).expand(info, out).is_ok(),
        Sha2Alg::Sha512 => hkdf::Hkdf::<sha2::Sha512>::new(salt, ikm).expand(info, out).is_ok(),
    };
    if ok {
        record_service(&format!("hkdf-{}", alg.name()));
    }
    status(ok)
}

/// OpenSSL's scrypt parameter rules (`scrypt_alg` and the SCRYPT KDF
/// provider setters) plus ncrypto's 32-bit bound on `r` and `p`.
fn scrypt_params(n: u64, r: u64, p: u64, maxmem: u64) -> Option<scrypt::Params> {
    const SCRYPT_PR_MAX: u64 = (1 << 30) - 1;
    const DEFAULT_MAXMEM: u64 = 32 * 1024 * 1024;
    let maxmem = if maxmem == 0 { DEFAULT_MAXMEM } else { maxmem };
    let r32 = u32::try_from(r).ok()?;
    let p32 = u32::try_from(p).ok()?;
    if r == 0 || p == 0 || n < 2 || !n.is_power_of_two() {
        return None;
    }
    if p > SCRYPT_PR_MAX / r {
        return None;
    }
    if 16 * r <= 63 && n >= 1u64 << (16 * r) {
        return None;
    }
    let blen = p * 128 * r;
    if blen > i32::MAX as u64 {
        return None;
    }
    if n + 2 > (u64::MAX / 128) / r {
        return None;
    }
    let vlen = 128 * r * (n + 2);
    if blen > u64::MAX - vlen {
        return None;
    }
    let ceiling = maxmem.min(usize::MAX as u64);
    if blen + vlen > ceiling {
        return None;
    }
    let log_n = u8::try_from(n.trailing_zeros()).ok()?;
    scrypt::Params::new(log_n, r32, p32).ok()
}

#[unsafe(no_mangle)]
pub extern "C" fn gshim_scrypt_check(n: u64, r: u64, p: u64, maxmem: u64) -> i32 {
    status(scrypt_params(n, r, p, maxmem).is_some())
}

/// # Safety
/// `graviola_shim.h` contract: `pass_len` and `salt_len` readable and
/// `out_len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_scrypt(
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
    let Some(params) = scrypt_params(n, r, p, maxmem) else { return 0 };
    // SAFETY: the caller passes `pass_len` readable bytes.
    let Some(pass) = (unsafe { input(pass, pass_len) }) else { return 0 };
    // SAFETY: the caller passes `salt_len` readable bytes.
    let Some(salt) = (unsafe { input(salt, salt_len) }) else { return 0 };
    // SAFETY: the caller passes `out_len` writable bytes.
    let Some(out) = (unsafe { output(out, out_len) }) else { return 0 };
    let ok = scrypt::scrypt(pass, salt, &params, out).is_ok();
    if ok {
        record_service("scrypt");
    }
    status(ok)
}

/// # Safety
/// `der` points to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_private_der(der: *const u8, len: usize) -> *mut keys::Ed25519Key {
    // SAFETY: the caller supplies the readable input range.
    let Some(der) = (unsafe { input(der, len) }) else { return core::ptr::null_mut() };
    keys::Ed25519Key::private_pkcs8(der).map_or(core::ptr::null_mut(), |key| Box::into_raw(Box::new(key)))
}

/// # Safety
/// `der` points to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_public_der(der: *const u8, len: usize) -> *mut keys::Ed25519Key {
    // SAFETY: the caller supplies the readable input range.
    let Some(der) = (unsafe { input(der, len) }) else { return core::ptr::null_mut() };
    keys::Ed25519Key::public_spki(der).map_or(core::ptr::null_mut(), |key| Box::into_raw(Box::new(key)))
}

/// # Safety
/// `seed` addresses 32 readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_private_seed(seed: *const u8) -> *mut keys::Ed25519Key {
    // SAFETY: the caller supplies the fixed-size readable range.
    let Some(seed) = (unsafe { input(seed, 32) }) else { return core::ptr::null_mut() };
    keys::Ed25519Key::private_seed(seed).map_or(core::ptr::null_mut(), |key| Box::into_raw(Box::new(key)))
}

/// # Safety
/// Both pointers address 32 readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_private_raw(seed: *const u8, public: *const u8) -> *mut keys::Ed25519Key {
    // SAFETY: the caller supplies both fixed-size readable ranges.
    let (Some(seed), Some(public)) = (unsafe { input(seed, 32) }, unsafe { input(public, 32) }) else {
        return core::ptr::null_mut();
    };
    keys::Ed25519Key::private_jwk(seed, public).map_or(core::ptr::null_mut(), |key| Box::into_raw(Box::new(key)))
}

/// # Safety
/// `public` addresses 32 readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_public_raw(public: *const u8) -> *mut keys::Ed25519Key {
    // SAFETY: the caller supplies the fixed-size readable range.
    let Some(public) = (unsafe { input(public, 32) }) else { return core::ptr::null_mut() };
    keys::Ed25519Key::public_jwk(public).map_or(core::ptr::null_mut(), |key| Box::into_raw(Box::new(key)))
}

/// # Safety
/// `key` is a live Ed25519 handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_public_only(key: *const keys::Ed25519Key) -> *mut keys::Ed25519Key {
    // SAFETY: the caller supplies a live handle.
    let Some(key) = (unsafe { shared(key) }) else { return core::ptr::null_mut() };
    key.public_only().map_or(core::ptr::null_mut(), |key| Box::into_raw(Box::new(key)))
}

/// # Safety
/// `key` is a live handle and `out` addresses `out_len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_export(key: *const keys::Ed25519Key, format: i32, out: *mut u8, out_len: usize) -> i32 {
    // SAFETY: the caller supplies a live handle and writable output.
    let (Some(key), Some(out)) = (unsafe { shared(key) }, unsafe { output(out, out_len) }) else { return 0 };
    let bytes = match format {
        1 => Some(key.public_bytes().to_vec()),
        2 => key.private_bytes().map(|v| v.to_vec()),
        3 => key.export_public_spki(),
        4 => key.export_private_pkcs8(),
        _ => None,
    };
    let Some(bytes) = bytes else { return 0 };
    let bytes = zeroize::Zeroizing::new(bytes);
    if out.len() != bytes.len() { return 0; }
    out.copy_from_slice(&bytes);
    1
}

/// # Safety
/// `key` is a live handle; `message` and `signature` address their stated ranges.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_sign(key: *const keys::Ed25519Key, message: *const u8, len: usize, signature: *mut u8) -> i32 {
    // SAFETY: the caller supplies a live handle and the specified buffers.
    let (Some(key), Some(message), Some(signature)) = (unsafe { shared(key) }, unsafe { input(message, len) }, unsafe { output(signature, 64) }) else { return 0 };
    let Some(signed) = key.sign(message) else { return 0 };
    signature.copy_from_slice(&signed);
    1
}

/// # Safety
/// `key` is a live handle; `message` and `signature` address their stated ranges.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_verify(key: *const keys::Ed25519Key, message: *const u8, len: usize, signature: *const u8, signature_len: usize) -> i32 {
    // SAFETY: the caller supplies a live handle and the specified buffers.
    let (Some(key), Some(message), Some(signature)) = (unsafe { shared(key) }, unsafe { input(message, len) }, unsafe { input(signature, signature_len) }) else { return 0 };
    status(key.verify(message, signature))
}

/// # Safety
/// `key` is null or a live Ed25519 handle and is consumed by this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_free(key: *mut keys::Ed25519Key) {
    // SAFETY: the caller transfers the handle exactly once.
    unsafe { release(key) };
}
