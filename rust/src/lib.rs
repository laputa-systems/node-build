mod constant_time;
mod ec_key;
mod hpke;
mod keys;
mod mlkem;
mod x25519_key;
mod pbe;
mod cbc;
mod rsa_oaep;
mod rsa_key;
mod rsa_pss;
mod key_classifier;
#[cfg(test)]
mod cbc_tests;
use hmac::{KeyInit, Mac};
use md5::Md5;
#[cfg(test)]
mod rsa_oaep_tests;
#[cfg(test)]
mod rsa_key_tests;
#[cfg(test)]
mod digest_tests;
#[cfg(test)]
mod scrypt_tests;
#[cfg(test)]
mod prime_tests;
#[cfg(test)]
mod argon2_tests;
mod x509;
mod x509_aux;
#[cfg(test)]
mod crl_directory;
#[cfg(test)]
mod crl_directory_tests;
mod crl_name;
mod x509_oids;
#[cfg(test)]
mod aead_tests;
#[cfg(test)]
mod zeroization_tests;
use rustls_ffi as _;
use zeroize::Zeroize;
use sha1::{Digest, Sha1};
use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;

use graviola::aead::{AesGcm, ChaCha20Poly1305};
use graviola::hashing::hmac::Hmac;
use graviola::hashing::sha3::{Sha3_256Context, Sha3_384Context, Sha3_512Context};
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

/// Wipe a caller-owned mutable range using zeroize.
///
/// # Safety
/// For nonzero `len`, `ptr` addresses `len` writable, exclusively held bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_zeroize(ptr: *mut u8, len: usize) {
    // SAFETY: the caller supplies an exclusive writable range.
    if let Some(bytes) = unsafe { output(ptr, len) } {
        bytes.zeroize();
    }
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
    Sha1,
    Md5,
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_384,
    Sha3_512,
}

impl DigestAlg {
    fn from_id(id: i32) -> Option<Self> {
        match id {
            6 => Some(Self::Sha1),
            7 => Some(Self::Md5),
            1 => Some(Self::Sha256),
            2 => Some(Self::Sha384),
            3 => Some(Self::Sha512),
            4 => Some(Self::Sha3_256),
            5 => Some(Self::Sha3_512),
            8 => Some(Self::Sha3_384),
            _ => None,
        }
    }

    fn size(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Md5 => 16,
            Self::Sha256 | Self::Sha3_256 => 32,
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Sha3_512 => 64,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Md5 => "md5",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
            Self::Sha3_256 => "sha3-256",
            Self::Sha3_384 => "sha3-384",
            Self::Sha3_512 => "sha3-512",
        }
    }
}

#[derive(Clone, Copy)]
enum HmacAlg {
    Sha1,
    Md5,
    Sha256,
    Sha384,
    Sha512,
}

impl HmacAlg {
    fn from_id(id: i32) -> Option<Self> {
        match DigestAlg::from_id(id)? {
            DigestAlg::Sha1 => Some(Self::Sha1),
            DigestAlg::Md5 => Some(Self::Md5),
            DigestAlg::Sha256 => Some(Self::Sha256),
            DigestAlg::Sha384 => Some(Self::Sha384),
            DigestAlg::Sha512 => Some(Self::Sha512),
            DigestAlg::Sha3_256 | DigestAlg::Sha3_384 | DigestAlg::Sha3_512 => None,
        }
    }

    fn size(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Md5 => 16,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Md5 => "md5",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }
}

enum DigestState {
    Sha1(Sha1),
    Md5(Md5),
    Sha256(<Sha256 as Hash>::Context),
    Sha384(<Sha384 as Hash>::Context),
    Sha512(<Sha512 as Hash>::Context),
    Sha3_256(Sha3_256Context),
    Sha3_384(Sha3_384Context),
    Sha3_512(Sha3_512Context),
}

impl DigestState {
    fn new(alg: DigestAlg) -> Self {
        match alg {
            DigestAlg::Sha1 => Self::Sha1(Sha1::new()),
            DigestAlg::Md5 => Self::Md5(Md5::new()),
            DigestAlg::Sha256 => Self::Sha256(Sha256::new()),
            DigestAlg::Sha384 => Self::Sha384(Sha384::new()),
            DigestAlg::Sha512 => Self::Sha512(Sha512::new()),
            DigestAlg::Sha3_256 => Self::Sha3_256(Sha3_256Context::new()),
            DigestAlg::Sha3_384 => Self::Sha3_384(Sha3_384Context::new()),
            DigestAlg::Sha3_512 => Self::Sha3_512(Sha3_512Context::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha1(ctx) => Digest::update(ctx, data),
            Self::Md5(ctx) => Digest::update(ctx, data),
            Self::Sha256(ctx) => ctx.update(data),
            Self::Sha384(ctx) => ctx.update(data),
            Self::Sha512(ctx) => ctx.update(data),
            Self::Sha3_256(ctx) => ctx.update(data),
            Self::Sha3_384(ctx) => ctx.update(data),
            Self::Sha3_512(ctx) => ctx.update(data),
        }
    }

    fn finish_into(self, out: &mut [u8]) {
        match self {
            Self::Sha1(ctx) => out.copy_from_slice(&ctx.finalize()),
            Self::Md5(ctx) => out.copy_from_slice(&ctx.finalize()),
            Self::Sha256(ctx) => out.copy_from_slice(ctx.finish().as_ref()),
            Self::Sha384(ctx) => out.copy_from_slice(ctx.finish().as_ref()),
            Self::Sha512(ctx) => out.copy_from_slice(ctx.finish().as_ref()),
            Self::Sha3_256(ctx) => out.copy_from_slice(&ctx.finish()),
            Self::Sha3_384(ctx) => out.copy_from_slice(&ctx.finish()),
            Self::Sha3_512(ctx) => out.copy_from_slice(&ctx.finish()),
        }
    }

    fn duplicate(&self) -> Option<Self> {
        match self {
            Self::Sha1(ctx) => Some(Self::Sha1(ctx.clone())),
            Self::Md5(ctx) => Some(Self::Md5(ctx.clone())),
            Self::Sha256(ctx) => Some(Self::Sha256(ctx.clone())),
            Self::Sha384(ctx) => Some(Self::Sha384(ctx.clone())),
            Self::Sha512(ctx) => Some(Self::Sha512(ctx.clone())),
            Self::Sha3_256(ctx) => Some(Self::Sha3_256(ctx.clone())),
            Self::Sha3_384(ctx) => Some(Self::Sha3_384(ctx.clone())),
            Self::Sha3_512(ctx) => Some(Self::Sha3_512(ctx.clone())),
        }
    }
}

pub struct DigestHandle {
    alg: DigestAlg,
    state: Option<DigestState>,
}

#[unsafe(no_mangle)]
pub extern "C" fn gshim_digest_memory_size() -> usize {
    core::mem::size_of::<DigestHandle>()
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
    Sha1(hmac::Hmac<Sha1>),
    Md5(hmac::Hmac<Md5>),
    Sha256(Hmac<Sha256>),
    Sha384(Hmac<Sha384>),
    Sha512(Hmac<Sha512>),
}

pub struct HmacHandle {
    alg: HmacAlg,
    state: Option<HmacState>,
}

/// Size of the owned HMAC allocation, excluding allocator overhead.
#[unsafe(no_mangle)]
pub extern "C" fn gshim_hmac_memory_size() -> usize {
    core::mem::size_of::<HmacHandle>()
}

/// # Safety
/// `graviola_shim.h` contract: `key_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_hmac_new(alg: i32, key: *const u8, key_len: usize) -> *mut HmacHandle {
    let Some(alg) = HmacAlg::from_id(alg) else {
        return core::ptr::null_mut();
    };
    // SAFETY: the caller passes `key_len` readable bytes.
    let Some(key) = (unsafe { input(key, key_len) }) else {
        return core::ptr::null_mut();
    };
    let state = match alg {
        HmacAlg::Sha1 => match hmac::Hmac::<Sha1>::new_from_slice(key) {
            Ok(ctx) => HmacState::Sha1(ctx),
            Err(_) => return core::ptr::null_mut(),
        },
        HmacAlg::Md5 => match hmac::Hmac::<Md5>::new_from_slice(key) {
            Ok(ctx) => HmacState::Md5(ctx),
            Err(_) => return core::ptr::null_mut(),
        },
        HmacAlg::Sha256 => HmacState::Sha256(Hmac::new(key)),
        HmacAlg::Sha384 => HmacState::Sha384(Hmac::new(key)),
        HmacAlg::Sha512 => HmacState::Sha512(Hmac::new(key)),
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
        Some(HmacState::Sha1(ctx)) => Mac::update(ctx, data),
        Some(HmacState::Md5(ctx)) => Mac::update(ctx, data),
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
    match hmac.state.take() {
        Some(HmacState::Sha1(ctx)) => out.copy_from_slice(&ctx.finalize().into_bytes()),
        Some(HmacState::Md5(ctx)) => out.copy_from_slice(&ctx.finalize().into_bytes()),
        Some(HmacState::Sha256(ctx)) => out.copy_from_slice(ctx.finish().as_ref()),
        Some(HmacState::Sha384(ctx)) => out.copy_from_slice(ctx.finish().as_ref()),
        Some(HmacState::Sha512(ctx)) => out.copy_from_slice(ctx.finish().as_ref()),
        None => return 0,
    };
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

enum AeadEncryptor {
    AesGcm(Box<graviola::aead::AesGcmEncryptor>),
    ChaCha20Poly1305(Box<graviola::aead::ChaCha20Poly1305Encryptor>),
}

impl AeadCipher {
    fn into_encryptor(self, nonce: &[u8; NONCE_LEN], aad: &[u8]) -> Option<AeadEncryptor> {
        match self {
            Self::AesGcm(cipher) => Some(AeadEncryptor::AesGcm(Box::new((*cipher).into_encryptor(nonce, aad).ok()?))),
            Self::ChaCha20Poly1305(cipher) => Some(AeadEncryptor::ChaCha20Poly1305(Box::new(cipher.into_encryptor(nonce, aad).ok()?))),
        }
    }

    fn open(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], data: &mut [u8], tag: &[u8; TAG_LEN]) -> bool {
        match self {
            Self::AesGcm(cipher) => cipher.decrypt(nonce, aad, data, tag).is_ok(),
            Self::ChaCha20Poly1305(cipher) => cipher.decrypt(nonce, aad, data, tag).is_ok(),
        }
    }
}

impl AeadEncryptor {
    fn update(&mut self, data: &mut [u8]) -> bool {
        match self {
            Self::AesGcm(cipher) => cipher.update(data).is_ok(),
            Self::ChaCha20Poly1305(cipher) => cipher.update(data).is_ok(),
        }
    }

    fn finish(self) -> [u8; TAG_LEN] {
        match self {
            Self::AesGcm(cipher) => cipher.finish(),
            Self::ChaCha20Poly1305(cipher) => cipher.finish(),
        }
    }
}

enum AeadStage {
    EncryptPending(AeadCipher),
    Encrypting(AeadEncryptor),
    Decrypting { cipher: AeadCipher, tag: Option<[u8; TAG_LEN]> },
    Encrypted { tag: [u8; TAG_LEN] },
    Finished,
}

pub struct AeadHandle {
    nonce: [u8; NONCE_LEN],
    aad: Vec<u8>,
    data: Vec<u8>,
    stage: AeadStage,
}

impl Drop for AeadHandle {
    fn drop(&mut self) {
        self.data.zeroize();
        self.aad.zeroize();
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
    let Some(key) = (unsafe { input(key, key_len) }) else { return core::ptr::null_mut() };
    // SAFETY: the caller passes `nonce_len` readable bytes.
    let Some(nonce) = (unsafe { input(nonce, nonce_len) }) else { return core::ptr::null_mut() };
    let Ok(nonce) = <[u8; NONCE_LEN]>::try_from(nonce) else { return core::ptr::null_mut() };
    let (cipher, name) = match (alg, key.len()) {
        (1, 16) => (AeadCipher::AesGcm(Box::new(AesGcm::new(key))), "aes-128-gcm"),
        (2, 32) => (AeadCipher::AesGcm(Box::new(AesGcm::new(key))), "aes-256-gcm"),
        (3, 32) => match <[u8; 32]>::try_from(key) {
            Ok(key) => (AeadCipher::ChaCha20Poly1305(ChaCha20Poly1305::new(key)), "chacha20-poly1305"),
            Err(_) => return core::ptr::null_mut(),
        },
        _ => return core::ptr::null_mut(),
    };
    let stage = if encrypt != 0 { AeadStage::EncryptPending(cipher) }
                else { AeadStage::Decrypting { cipher, tag: None } };
    record_service(name);
    Box::into_raw(Box::new(AeadHandle { nonce, aad: Vec::new(), data: Vec::new(), stage }))
}

/// # Safety
/// The handle is live and exclusive; nonempty data is readable and does not overlap it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_aead_aad(aead: *mut AeadHandle, data: *const u8, len: usize) -> i32 {
    // SAFETY: the caller passes null or a live, unaliased AEAD handle.
    let Some(aead) = (unsafe { handle(aead) }) else { return 0 };
    // SAFETY: the caller passes `len` readable bytes.
    let Some(data) = (unsafe { input(data, len) }) else { return 0 };
    if !matches!(aead.stage, AeadStage::EncryptPending(_) | AeadStage::Decrypting { .. }) || !aead.data.is_empty() {
        return 0;
    }
    if aead.aad.try_reserve(data.len()).is_err() { return 0; }
    aead.aad.extend_from_slice(data);
    1
}

/// # Safety
/// The handle is live and exclusive. Input is readable and output is writable
/// for their specified lengths; they and the writable length slot do not overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_aead_update(
    aead: *mut AeadHandle, data: *const u8, len: usize,
    out: *mut u8, out_cap: usize, out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller passes null or a live, unaliased AEAD handle.
    let Some(aead) = (unsafe { handle(aead) }) else { return 0 };
    // SAFETY: the caller passes `len` readable bytes.
    let Some(data) = (unsafe { input(data, len) }) else { return 0 };
    if out_len.is_null() || out_cap > isize::MAX as usize { return 0; }
    // SAFETY: the caller provides a writable, nonoverlapping length slot.
    unsafe { out_len.write(0) };
    if matches!(aead.stage, AeadStage::Decrypting { .. }) {
        if aead.data.try_reserve(data.len()).is_err() { return 0; }
        aead.data.extend_from_slice(data);
        return 1;
    }
    if !matches!(aead.stage, AeadStage::EncryptPending(_) | AeadStage::Encrypting(_)) { return 0; }
    if data.is_empty() { return 1; }
    if out.is_null() || out_cap < len { return 0; }
    let mut result = Vec::new();
    if result.try_reserve_exact(len).is_err() { return 0; }
    result.extend_from_slice(data);
    let stage = std::mem::replace(&mut aead.stage, AeadStage::Finished);
    let mut encryptor = match stage {
        AeadStage::EncryptPending(cipher) => match cipher.into_encryptor(&aead.nonce, &aead.aad) {
            Some(cipher) => cipher,
            None => { result.zeroize(); return 0; }
        },
        AeadStage::Encrypting(cipher) => cipher,
        _ => { result.zeroize(); return 0; }
    };
    if !encryptor.update(&mut result) { result.zeroize(); return 0; }
    // SAFETY: output has at least len writable bytes and does not overlap result.
    unsafe { std::ptr::copy_nonoverlapping(result.as_ptr(), out, len) };
    // SAFETY: the caller provides a writable, nonoverlapping length slot.
    unsafe { out_len.write(len) };
    result.zeroize();
    aead.stage = AeadStage::Encrypting(encryptor);
    1
}

/// # Safety
/// The handle is null or live and not mutably borrowed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_aead_pending(aead: *const AeadHandle) -> usize {
    // SAFETY: the caller passes null or a live AEAD handle.
    unsafe { shared(aead) }.map_or(0, |aead| aead.data.len())
}

/// # Safety
/// The handle is live and exclusive; nonempty tag bytes are readable and do not overlap it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_aead_set_tag(aead: *mut AeadHandle, tag: *const u8, tag_len: usize) -> i32 {
    // SAFETY: the caller passes null or a live, unaliased AEAD handle.
    let Some(aead) = (unsafe { handle(aead) }) else { return 0 };
    // SAFETY: the caller passes `tag_len` readable bytes.
    let Some(tag) = (unsafe { input(tag, tag_len) }) else { return 0 };
    let Ok(tag) = <[u8; TAG_LEN]>::try_from(tag) else { return 0 };
    match &mut aead.stage {
        AeadStage::Decrypting { tag: slot, .. } => { *slot = Some(tag); 1 }
        _ => 0,
    }
}

/// # Safety
/// The handle is live and exclusive, output is writable for `out_cap` bytes,
/// and the writable length slot does not overlap output or the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_aead_final(
    aead: *mut AeadHandle, out: *mut u8, out_cap: usize, out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller passes null or a live, unaliased AEAD handle.
    let Some(aead) = (unsafe { handle(aead) }) else { return 0 };
    if out_len.is_null() || out_cap > isize::MAX as usize || aead.data.len() > out_cap ||
       (!aead.data.is_empty() && out.is_null()) { return 0; }
    // SAFETY: the caller provides a writable, nonoverlapping length slot.
    unsafe { out_len.write(0) };
    let stage = std::mem::replace(&mut aead.stage, AeadStage::Finished);
    match stage {
        AeadStage::EncryptPending(cipher) => {
            let Some(encryptor) = cipher.into_encryptor(&aead.nonce, &aead.aad) else { return 0 };
            aead.stage = AeadStage::Encrypted { tag: encryptor.finish() };
        }
        AeadStage::Encrypting(cipher) => {
            aead.stage = AeadStage::Encrypted { tag: cipher.finish() };
        }
        AeadStage::Decrypting { cipher, tag: Some(tag) } => {
            let ok = cipher.open(&aead.nonce, &aead.aad, &mut aead.data, &tag);
            if !ok { aead.data.zeroize(); aead.aad.zeroize(); return 0; }
            let written = aead.data.len();
            if written != 0 {
                // SAFETY: the caller provides writable nonoverlapping output with sufficient capacity.
                unsafe { std::ptr::copy_nonoverlapping(aead.data.as_ptr(), out, written) };
            }
            // SAFETY: the caller provides a writable, nonoverlapping length slot.
            unsafe { out_len.write(written) };
            aead.data.zeroize();
        }
        _ => return 0,
    }
    aead.aad.zeroize();
    1
}

/// # Safety
/// The handle is live; output is writable for `out_len` bytes and does not overlap it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_aead_get_tag(aead: *const AeadHandle, out: *mut u8, out_len: usize) -> i32 {
    // SAFETY: the caller passes null or a live AEAD handle.
    let Some(aead) = (unsafe { shared(aead) }) else { return 0 };
    if out.is_null() || out_len != TAG_LEN { return 0; }
    match &aead.stage {
        AeadStage::Encrypted { tag } => {
            // SAFETY: the caller provides writable output for TAG_LEN bytes and it does not overlap the handle.
            unsafe { std::ptr::copy_nonoverlapping(tag.as_ptr(), out, TAG_LEN) };
            1
        }
        _ => 0,
    }
}

/// # Safety
/// The handle is null or an unreleased handle from `gshim_aead_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_aead_free(aead: *mut AeadHandle) {
    // SAFETY: the caller passes null or an unreleased handle from gshim_aead_new.
    unsafe { release(aead) }
}

/// Test a public, unsigned big-endian candidate for probable primality.
///
/// # Safety
/// `candidate` is readable for `length` bytes. `keep_running` and `context`
/// must remain valid for the call; the callback must not unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_prime_check(
    candidate: *const u8, length: usize, checks: u32,
    keep_running: Option<unsafe extern "C" fn(*mut core::ffi::c_void) -> i32>,
    context: *mut core::ffi::c_void,
) -> i32 {
    // SAFETY: candidate bytes are readable for the duration of the call.
    let Some(candidate) = (unsafe { input(candidate, length) }) else { return -1 };
    let Some(callback) = keep_running else { return -1 };
    let result = graviola::prime::check(candidate, checks, || {
        // SAFETY: the caller supplies a live, non-unwinding callback and context.
        unsafe { callback(context) != 0 }
    });
    match result {
        Ok(prime) => { record_service("prime-check"); i32::from(prime) }
        Err(_) => -1,
    }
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
    let Some(alg) = HmacAlg::from_id(alg) else { return 0 };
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
        HmacAlg::Sha1 => pbkdf2::pbkdf2_hmac::<Sha1>(pass, salt, iterations, out),
        HmacAlg::Md5 => return 0,
        HmacAlg::Sha256 => pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pass, salt, iterations, out),
        HmacAlg::Sha384 => pbkdf2::pbkdf2_hmac::<sha2::Sha384>(pass, salt, iterations, out),
        HmacAlg::Sha512 => pbkdf2::pbkdf2_hmac::<sha2::Sha512>(pass, salt, iterations, out),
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
    let Some(alg) = HmacAlg::from_id(alg) else { return 0 };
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
        HmacAlg::Sha1 => hkdf::Hkdf::<Sha1>::new(salt, ikm).expand(info, out).is_ok(),
        HmacAlg::Md5 => return 0,
        HmacAlg::Sha256 => hkdf::Hkdf::<sha2::Sha256>::new(salt, ikm).expand(info, out).is_ok(),
        HmacAlg::Sha384 => hkdf::Hkdf::<sha2::Sha384>::new(salt, ikm).expand(info, out).is_ok(),
        HmacAlg::Sha512 => hkdf::Hkdf::<sha2::Sha512>::new(salt, ikm).expand(info, out).is_ok(),
    };
    if ok {
        record_service(&format!("hkdf-{}", alg.name()));
    }
    status(ok)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ScryptParamError {
    Invalid,
    MemoryLimit,
}

/// OpenSSL's scrypt parameter rules (`scrypt_alg` and the SCRYPT KDF
/// provider setters) plus ncrypto's 32-bit bound on `r` and `p`.
fn validate_scrypt_params(n: u64, r: u64, p: u64, maxmem: u64) -> Result<scrypt::Params, ScryptParamError> {
    use ScryptParamError::{Invalid, MemoryLimit};
    const SCRYPT_PR_MAX: u64 = (1 << 30) - 1;
    const DEFAULT_MAXMEM: u64 = 32 * 1024 * 1024;
    let maxmem = if maxmem == 0 { DEFAULT_MAXMEM } else { maxmem };
    let r32 = u32::try_from(r).map_err(|_| Invalid)?;
    let p32 = u32::try_from(p).map_err(|_| Invalid)?;
    if r == 0 || p == 0 || n < 2 || !n.is_power_of_two() {
        return Err(Invalid);
    }
    if p > SCRYPT_PR_MAX / r || (16 * r <= 63 && n >= 1u64 << (16 * r)) {
        return Err(MemoryLimit);
    }
    let blen = p * 128 * r;
    if blen > i32::MAX as u64 || n + 2 > (u64::MAX / 128) / r {
        return Err(MemoryLimit);
    }
    let vlen = 128 * r * (n + 2);
    if blen > u64::MAX - vlen || blen + vlen > maxmem.min(usize::MAX as u64) {
        return Err(MemoryLimit);
    }
    let log_n = u8::try_from(n.trailing_zeros()).map_err(|_| Invalid)?;
    scrypt::Params::new(log_n, r32, p32).map_err(|_| MemoryLimit)
}

fn scrypt_params(n: u64, r: u64, p: u64, maxmem: u64) -> Option<scrypt::Params> {
    validate_scrypt_params(n, r, p, maxmem).ok()
}

#[repr(C)]
pub enum ScryptValidation {
    Invalid = 0,
    Valid = 1,
    MemoryLimit = 2,
}

#[unsafe(no_mangle)]
pub extern "C" fn gshim_scrypt_validate(n: u64, r: u64, p: u64, maxmem: u64) -> ScryptValidation {
    match validate_scrypt_params(n, r, p, maxmem) {
        Ok(_) => ScryptValidation::Valid,
        Err(ScryptParamError::Invalid) => ScryptValidation::Invalid,
        Err(ScryptParamError::MemoryLimit) => ScryptValidation::MemoryLimit,
    }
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
/// Nonempty key and IV point to readable bytes for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_cbc_new(
    encrypt: i32, key: *const u8, key_len: usize, iv: *const u8, iv_len: usize,
) -> *mut cbc::Cbc {
    // SAFETY: the caller provides readable key bytes.
    let Some(key) = (unsafe { input(key, key_len) }) else { return std::ptr::null_mut() };
    // SAFETY: the caller provides readable IV bytes.
    let Some(iv) = (unsafe { input(iv, iv_len) }) else { return std::ptr::null_mut() };
    if encrypt != 0 && encrypt != 1 { return std::ptr::null_mut(); }
    let Some(cbc) = cbc::Cbc::new(encrypt == 1, key, iv) else { return std::ptr::null_mut() };
    record_service(match key_len { 16 => "aes-128-cbc", 24 => "aes-192-cbc", _ => "aes-256-cbc" });
    Box::into_raw(Box::new(cbc))
}

/// # Safety
/// The handle is live, exclusively borrowed, and came from `gshim_cbc_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_cbc_set_padding(cbc: *mut cbc::Cbc, padding: i32) -> i32 {
    // SAFETY: the caller provides a live, exclusive handle.
    let Some(cbc) = (unsafe { handle(cbc) }) else { return 0 };
    if padding != 0 && padding != 1 { return 0; }
    status(cbc.set_padding(padding == 1))
}

/// # Safety
/// The handle is live and exclusive. Input is readable; output is writable for
/// `out_cap` bytes. `out_len` is writable and does not alias input or output.
/// Input, output and the handle do not overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_cbc_update(
    cbc: *mut cbc::Cbc, data: *const u8, len: usize, out: *mut u8, out_cap: usize, out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller provides a live, exclusive handle.
    let Some(cbc) = (unsafe { handle(cbc) }) else { return 0 };
    // SAFETY: the caller provides readable, nonoverlapping input.
    let Some(data) = (unsafe { input(data, len) }) else { return 0 };
    if out_len.is_null() || out.is_null() || out_cap > isize::MAX as usize ||
        out_cap < len.saturating_add(16) { return 0; }
    let Some(mut result) = cbc.update(data) else { return 0 };
    // SAFETY: output has at least result.len() writable bytes and does not overlap result.
    unsafe { std::ptr::copy_nonoverlapping(result.as_ptr(), out, result.len()) };
    // SAFETY: out_len is writable and does not alias input, output, or the handle.
    unsafe { out_len.write(result.len()) };
    result.zeroize();
    1
}

/// # Safety
/// The handle is live and exclusive. Output is writable for `out_cap` bytes;
/// `out_len` is writable and does not alias output or the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_cbc_final(
    cbc: *mut cbc::Cbc, out: *mut u8, out_cap: usize, out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller provides a live, exclusive handle.
    let Some(cbc) = (unsafe { handle(cbc) }) else { return 0 };
    if out_len.is_null() || out.is_null() || out_cap > isize::MAX as usize || out_cap < 16 { return 0; }
    // SAFETY: out_len is writable and does not alias output or the handle.
    unsafe { out_len.write(0) };
    let mut result = match cbc.finish() {
        Ok(result) => result,
        Err(cbc::FinalError::Padding) => return 2,
        Err(cbc::FinalError::Length) => return 3,
        Err(cbc::FinalError::Finished) => return 0,
    };
    // SAFETY: output has at least 16 writable bytes and does not overlap result.
    unsafe { std::ptr::copy_nonoverlapping(result.as_ptr(), out, result.len()) };
    // SAFETY: out_len is writable and does not alias output or the handle.
    unsafe { out_len.write(result.len()) };
    result.zeroize();
    1
}

/// # Safety
/// The handle is null or an unreleased handle from `gshim_cbc_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_cbc_free(cbc: *mut cbc::Cbc) {
    // SAFETY: the caller passes null or an unreleased handle from gshim_cbc_new.
    unsafe { release(cbc) }
}

/// # Safety
/// Nonempty inputs are readable; output is writable and does not overlap any input.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_argon2(
    algorithm: i32,
    pass: *const u8, pass_len: usize,
    salt: *const u8, salt_len: usize,
    lanes: u32, memory: u32, iterations: u32, version: u32,
    secret: *const u8, secret_len: usize,
    data: *const u8, data_len: usize,
    out: *mut u8, out_len: usize,
) -> i32 {
    const INVALID_THREAD_POOL_SIZE: i32 = 2;
    const INVALID_MEMORY_SIZE: i32 = 3;
    const INVALID_ITERATION_COUNT: i32 = 4;
    const INVALID_OUTPUT_LENGTH: i32 = 5;
    const INVALID_SALT_LENGTH: i32 = 6;
    let (algorithm, name) = match algorithm {
        1 => (argon2::Algorithm::Argon2d, "argon2d"),
        2 => (argon2::Algorithm::Argon2i, "argon2i"),
        3 => (argon2::Algorithm::Argon2id, "argon2id"),
        _ => return 0,
    };
    let Ok(version) = argon2::Version::try_from(version) else { return 0 };
    if out.is_null() || out_len > isize::MAX as usize { return 0; }
    // SAFETY: the caller provides readable pass bytes.
    let Some(pass) = (unsafe { input(pass, pass_len) }) else { return 0 };
    // SAFETY: the caller provides readable salt bytes.
    let Some(salt) = (unsafe { input(salt, salt_len) }) else { return 0 };
    // SAFETY: the caller provides readable secret bytes.
    let Some(secret) = (unsafe { input(secret, secret_len) }) else { return 0 };
    // SAFETY: the caller provides readable associated data bytes.
    let Some(data) = (unsafe { input(data, data_len) }) else { return 0 };
    // Match OpenSSL's parameter-error precedence at Node's provider boundary:
    // salt errors override parameters, then iterations, lanes, memory, output.
    if salt.len() < argon2::MIN_SALT_LEN || salt.len() > argon2::MAX_SALT_LEN {
        return INVALID_SALT_LENGTH;
    }
    if iterations == 0 { return INVALID_ITERATION_COUNT; }
    if lanes == 0 || lanes > argon2::Params::MAX_P_COST {
        return INVALID_THREAD_POOL_SIZE;
    }
    if memory < argon2::Params::MIN_M_COST || memory < lanes.saturating_mul(8) {
        return INVALID_MEMORY_SIZE;
    }
    if out_len < argon2::Params::MIN_OUTPUT_LEN || out_len > argon2::Params::MAX_OUTPUT_LEN {
        return INVALID_OUTPUT_LENGTH;
    }
    let Ok(params) = argon2::Params::new(memory, iterations, lanes, Some(out_len)) else { return 0 };
    let Ok(argon) = argon2::Argon2::new_with_secret(secret, algorithm, version, params) else { return 0 };
    let mut result = Vec::new();
    if result.try_reserve_exact(out_len).is_err() { return 0; }
    result.resize(out_len, 0);
    let ok = argon.hash_password_into_with_data(pass, salt, data, &mut result).is_ok();
    if ok {
        // SAFETY: output is writable for out_len bytes and cannot overlap result.
        unsafe { std::ptr::copy_nonoverlapping(result.as_ptr(), out, out_len) };
        record_service(name);
    }
    result.zeroize();
    status(ok)
}

#[unsafe(no_mangle)]
pub extern "C" fn gshim_x25519_generate() -> *mut x25519_key::X25519Key {
    let Some(key) = x25519_key::X25519Key::generate() else { return core::ptr::null_mut() };
    record_service("x25519-generate");
    Box::into_raw(Box::new(key))
}

/// # Safety
/// `raw` addresses 32 readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x25519_private_raw(raw: *const u8) -> *mut x25519_key::X25519Key {
    // SAFETY: the caller supplies the fixed-size readable range.
    let Some(raw) = (unsafe { input(raw, 32) }) else { return core::ptr::null_mut() };
    x25519_key::X25519Key::private(raw).map_or(core::ptr::null_mut(), |key| Box::into_raw(Box::new(key)))
}

/// # Safety
/// `raw` addresses 32 readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x25519_public_raw(raw: *const u8) -> *mut x25519_key::X25519Key {
    // SAFETY: the caller supplies the fixed-size readable range.
    let Some(raw) = (unsafe { input(raw, 32) }) else { return core::ptr::null_mut() };
    x25519_key::X25519Key::public(raw).map_or(core::ptr::null_mut(), |key| Box::into_raw(Box::new(key)))
}

/// # Safety
/// `der` addresses `len` readable bytes; `key` is writable and disjoint from `der`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x25519_public_spki(
    der: *const u8, len: usize, key: *mut *mut x25519_key::X25519Key,
) -> i32 {
    // SAFETY: the caller supplies a readable range and a writable slot.
    let (Some(der), Some(key)) = (unsafe { input(der, len) }, unsafe { key.as_mut() }) else { return -1 };
    *key = core::ptr::null_mut();
    match x25519_key::X25519Key::import_spki(der) {
        Ok(Some(value)) => { *key = Box::into_raw(Box::new(value)); 1 }
        Ok(None) => 0,
        Err(()) => -1,
    }
}

/// # Safety
/// `der` addresses `len` readable bytes; `key` is writable and disjoint from `der`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x25519_private_pkcs8(
    der: *const u8, len: usize, key: *mut *mut x25519_key::X25519Key,
) -> i32 {
    // SAFETY: the caller supplies a readable range and a writable slot.
    let (Some(der), Some(key)) = (unsafe { input(der, len) }, unsafe { key.as_mut() }) else { return -1 };
    *key = core::ptr::null_mut();
    match x25519_key::X25519Key::import_pkcs8(der) {
        Ok(value) => { *key = Box::into_raw(Box::new(value)); 1 }
        Err(keys::PrivateKeyError::InvalidKey) => -1,
        Err(keys::PrivateKeyError::InvalidVersion) => -2,
    }
}

/// # Safety
/// `key` is a live X25519 handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x25519_public_only(key: *const x25519_key::X25519Key) -> *mut x25519_key::X25519Key {
    // SAFETY: the caller supplies a live handle.
    let Some(key) = (unsafe { shared(key) }) else { return core::ptr::null_mut() };
    x25519_key::X25519Key::public(&key.public_bytes()).map_or(core::ptr::null_mut(), |key| Box::into_raw(Box::new(key)))
}

/// # Safety
/// `key` is live and `out` addresses `out_len` exclusively writable bytes disjoint from it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x25519_export(key: *const x25519_key::X25519Key, format: i32, out: *mut u8, out_len: usize) -> i32 {
    // SAFETY: the caller supplies a live handle and writable output.
    let (Some(key), Some(out)) = (unsafe { shared(key) }, unsafe { output(out, out_len) }) else { return 0 };
    let bytes = match format {
        1 => Some(zeroize::Zeroizing::new(key.public_bytes().to_vec())),
        2 => key.private_bytes().map(|value| zeroize::Zeroizing::new(value.to_vec())),
        3 => Some(zeroize::Zeroizing::new(key.public_spki())),
        4 => key.private_pkcs8(),
        _ => None,
    };
    let Some(bytes) = bytes else { return 0 };
    if out.len() != bytes.len() { return 0; }
    out.copy_from_slice(&bytes);
    1
}

/// # Safety
/// Both handles are live and `out` addresses 32 writable bytes disjoint from them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x25519_agree(key: *const x25519_key::X25519Key, peer: *const x25519_key::X25519Key, out: *mut u8) -> i32 {
    // SAFETY: the caller supplies live handles and writable output.
    let (Some(key), Some(peer), Some(out)) = (unsafe { shared(key) }, unsafe { shared(peer) }, unsafe { output(out, 32) }) else { return 0 };
    let Some(secret) = key.agree(peer) else { return 0 };
    out.copy_from_slice(&*secret);
    record_service("x25519-agree");
    1
}

/// # Safety
/// `key` is live; both outputs address 32 writable bytes disjoint from each other and the key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x25519_encapsulate(
    key: *const x25519_key::X25519Key, ciphertext: *mut u8, secret: *mut u8,
) -> i32 {
    // SAFETY: the caller supplies a live handle and disjoint writable outputs.
    let (Some(key), Some(ciphertext), Some(secret)) =
        (unsafe { shared(key) }, unsafe { output(ciphertext, 32) }, unsafe { output(secret, 32) }) else { return 0 };
    let Some((enc, key)) = key.encapsulate() else { return 0 };
    ciphertext.copy_from_slice(&enc);
    secret.copy_from_slice(&*key);
    record_service("x25519-encapsulate");
    1
}

/// # Safety
/// `key` is live; `ciphertext` addresses `len` readable bytes, and `secret`
/// addresses 32 writable bytes disjoint from the key and ciphertext.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x25519_decapsulate(
    key: *const x25519_key::X25519Key, ciphertext: *const u8, len: usize, secret: *mut u8,
) -> i32 {
    // SAFETY: the caller supplies a live handle and disjoint input and output.
    let (Some(key), Some(ciphertext), Some(secret)) =
        (unsafe { shared(key) }, unsafe { input(ciphertext, len) }, unsafe { output(secret, 32) }) else { return 0 };
    let Some(key) = key.decapsulate(ciphertext) else { return 0 };
    secret.copy_from_slice(&*key);
    record_service("x25519-decapsulate");
    1
}

/// # Safety
/// `key` is null or a live X25519 handle consumed exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x25519_free(key: *mut x25519_key::X25519Key) {
    // SAFETY: the caller transfers the handle exactly once.
    unsafe { release(key) };
}

/// # Safety
/// `key` is live and `password` addresses `password_len` readable bytes disjoint from it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x25519_export_encrypted(
    key: *const x25519_key::X25519Key, cipher: i32, password: *const u8, password_len: usize,
) -> *mut pbe::EncryptedPrivateKey {
    // SAFETY: the caller supplies a live handle and readable password.
    let (Some(key), Some(password)) = (unsafe { shared(key) }, unsafe { input(password, password_len) }) else {
        return core::ptr::null_mut();
    };
    let Some(der) = key.private_pkcs8() else { return core::ptr::null_mut() };
    pbe::encrypt_der(&der, cipher, password).map_or(core::ptr::null_mut(), |value| Box::into_raw(Box::new(value)))
}

#[unsafe(no_mangle)]
pub extern "C" fn gshim_ed25519_generate() -> *mut keys::Ed25519Key {
    let Some(key) = keys::Ed25519Key::generate() else { return core::ptr::null_mut() };
    record_service("ed25519-generate");
    Box::into_raw(Box::new(key))
}

/// # Safety
/// For a non-null `der` with `0 < len <= isize::MAX`, `der` must point to
/// `len` readable bytes in one allocation, unmodified for the call. A non-null
/// `key` must be aligned and writable for one key pointer and disjoint from `der`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_private_pkcs8(
    der: *const u8, len: usize, key: *mut *mut keys::Ed25519Key,
) -> i32 {
    let Some(slot) = core::ptr::NonNull::new(key) else { return -1 };
    // SAFETY: nonempty, in-range input is readable and remains unchanged during import.
    let parsed = unsafe { input(der, len) }.ok_or(keys::PrivateKeyError::InvalidKey)
        .and_then(keys::Ed25519Key::import_private_pkcs8);
    let (status, value) = match parsed {
        Ok(value) => {
            record_service("ed25519-import-private-der");
            (1, Box::into_raw(Box::new(value)))
        }
        Err(keys::PrivateKeyError::InvalidKey) => (-1, core::ptr::null_mut()),
        Err(keys::PrivateKeyError::InvalidVersion) => (-2, core::ptr::null_mut()),
    };
    // SAFETY: the caller provides an aligned, writable slot disjoint from the input.
    unsafe { slot.write(value) };
    status
}

/// # Safety
/// `der` addresses `len` readable bytes; `key` is writable and does not
/// alias the input range.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_public_spki(
    der: *const u8, len: usize, key: *mut *mut keys::Ed25519Key,
) -> i32 {
    // SAFETY: the caller supplies a readable range and a writable slot.
    let (Some(der), Some(key)) = (unsafe { input(der, len) }, unsafe { key.as_mut() }) else { return -1 };
    *key = core::ptr::null_mut();
    match keys::import_spki(der) {
        keys::SpkiImport::Ed25519(value) => {
            record_service("ed25519-import-public-spki");
            *key = Box::into_raw(Box::new(value));
            1
        }
        keys::SpkiImport::Other => 0,
        keys::SpkiImport::Invalid => -1,
    }
}

/// # Safety
/// `der` points to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_public_der(der: *const u8, len: usize) -> *mut keys::Ed25519Key {
    // SAFETY: the caller supplies the readable input range.
    let Some(der) = (unsafe { input(der, len) }) else { return core::ptr::null_mut() };
    keys::Ed25519Key::public_spki(der).map_or(core::ptr::null_mut(), |key| {
        record_service("ed25519-import-public-der");
        Box::into_raw(Box::new(key))
    })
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
/// `key` is a live handle and `out` addresses `out_len` exclusively writable
/// bytes that do not overlap the key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_export(key: *const keys::Ed25519Key, format: i32, out: *mut u8, out_len: usize) -> i32 {
    // SAFETY: the caller supplies a live handle and writable output.
    let (Some(key), Some(out)) = (unsafe { shared(key) }, unsafe { output(out, out_len) }) else { return 0 };
    let bytes = match format {
        1 => Some(zeroize::Zeroizing::new(key.public_bytes().to_vec())),
        2 => key.private_bytes().map(|v| zeroize::Zeroizing::new(v.to_vec())),
        3 => key.export_public_spki().map(zeroize::Zeroizing::new),
        4 => key.export_private_pkcs8(),
        _ => None,
    };
    let Some(bytes) = bytes else { return 0 };
    if out.len() != bytes.len() { return 0; }
    out.copy_from_slice(&bytes);
    1
}

/// # Safety
/// `key` is a live handle and `message` is readable for `len` bytes.
/// `signature` addresses 64 exclusively writable bytes that overlap neither
/// the message nor the key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_sign(key: *const keys::Ed25519Key, message: *const u8, len: usize, signature: *mut u8) -> i32 {
    // SAFETY: the caller supplies a live handle and the specified buffers.
    let (Some(key), Some(message), Some(signature)) = (unsafe { shared(key) }, unsafe { input(message, len) }, unsafe { output(signature, 64) }) else { return 0 };
    let Some(signed) = key.sign(message) else { return 0 };
    record_service("ed25519-sign");
    signature.copy_from_slice(&signed);
    1
}

/// # Safety
/// `key` is a live handle; `message` and `signature` address their stated ranges.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_verify(key: *const keys::Ed25519Key, message: *const u8, len: usize, signature: *const u8, signature_len: usize) -> i32 {
    // SAFETY: the caller supplies a live handle and the specified buffers.
    let (Some(key), Some(message), Some(signature)) = (unsafe { shared(key) }, unsafe { input(message, len) }, unsafe { input(signature, signature_len) }) else { return 0 };
    let valid = key.verify(message, signature);
    record_service("ed25519-verify");
    status(valid)
}

/// # Safety
/// `key` is null or a live Ed25519 handle and is consumed by this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_free(key: *mut keys::Ed25519Key) {
    // SAFETY: the caller transfers the handle exactly once.
    unsafe { release(key) };
}

/// # Safety
/// Inputs address readable ranges; the output slot is writable and non-aliasing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_pbe_decrypt_pkcs8(
    der: *const u8, der_len: usize, password: *const u8, password_len: usize,
    out: *mut *mut pbe::DecryptedPrivateKey,
) -> i32 {
    // SAFETY: the caller supplies the specified readable ranges and writable slot.
    let (Some(der), Some(password), Some(out)) = (unsafe { input(der, der_len) }, unsafe { input(password, password_len) }, unsafe { out.as_mut() }) else { return -1 };
    *out = core::ptr::null_mut();
    match pbe::decrypt_der(der, password) {
        pbe::PlaintextResult::Key(value) => { *out = Box::into_raw(Box::new(value)); 1 }
        pbe::PlaintextResult::Invalid => -1,
        pbe::PlaintextResult::Unsupported => -2,
    }
}

/// # Safety
/// `decoded` is live and `length` is writable and does not alias the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_pbe_decrypted_data(decoded: *const pbe::DecryptedPrivateKey, length: *mut usize) -> *const u8 {
    // SAFETY: the caller supplies a live handle and a writable length slot.
    let (Some(decoded), Some(length)) = (unsafe { shared(decoded) }, unsafe { length.as_mut() }) else { return core::ptr::null() };
    *length = decoded.0.len();
    decoded.0.as_ptr()
}

/// # Safety
/// `decoded` is null or an unreleased PBE plaintext handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_pbe_decrypted_free(decoded: *mut pbe::DecryptedPrivateKey) {
    // SAFETY: ownership transfers once; the plaintext is zeroized on drop.
    unsafe { release(decoded) };
}

/// # Safety
/// `der` and `password` address readable ranges; `key` is writable and does
/// not alias either input range.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_private_encrypted_der(
    der: *const u8, der_len: usize, password: *const u8, password_len: usize,
    key: *mut *mut keys::Ed25519Key,
) -> i32 {
    // SAFETY: the caller supplies readable input ranges and a writable slot.
    let (Some(der), Some(password), Some(key)) = (unsafe { input(der, der_len) }, unsafe { input(password, password_len) }, unsafe { key.as_mut() }) else {
        return -1;
    };
    *key = core::ptr::null_mut();
    match pbe::decrypt(der, password) {
        pbe::DecryptResult::Ed25519(value) => {
            record_service("ed25519-import-encrypted-der");
            *key = Box::into_raw(Box::new(value));
            1
        }
        pbe::DecryptResult::Other => 0,
        pbe::DecryptResult::Invalid => -1,
        pbe::DecryptResult::Unsupported => -2,
    }
}

/// # Safety
/// `key` is live and `password` addresses a readable range of `password_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ed25519_export_encrypted(
    key: *const keys::Ed25519Key, cipher: i32, password: *const u8, password_len: usize,
) -> *mut pbe::EncryptedPrivateKey {
    // SAFETY: the caller supplies a live handle and readable password.
    let (Some(key), Some(password)) = (unsafe { shared(key) }, unsafe { input(password, password_len) }) else {
        return core::ptr::null_mut();
    };
    pbe::encrypt(key, cipher, password).map_or(core::ptr::null_mut(), |encoded| {
        record_service("ed25519-export-encrypted-der");
        Box::into_raw(Box::new(encoded))
    })
}

/// # Safety
/// `der` and `password` address readable ranges. The caller must clear private DER.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_pbe_encrypt_pkcs8(
    der: *const u8, der_len: usize, cipher: i32, password: *const u8, password_len: usize,
) -> *mut pbe::EncryptedPrivateKey {
    // SAFETY: the caller supplies readable input ranges.
    let (Some(der), Some(password)) = (unsafe { input(der, der_len) }, unsafe { input(password, password_len) }) else {
        return core::ptr::null_mut();
    };
    let Some(encoded) = pbe::encrypt_der(der, cipher, password) else { return core::ptr::null_mut() };
    record_service("pbe-encrypt-pkcs8");
    Box::into_raw(Box::new(encoded))
}

/// # Safety
/// `der` and `password` are readable for their lengths. The result is an
/// owned encrypted handle containing a 16-byte IV followed by ciphertext.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_pbe_encrypt_traditional(
    der: *const u8, der_len: usize, cipher: i32, password: *const u8, password_len: usize,
) -> *mut pbe::EncryptedPrivateKey {
    // SAFETY: the caller supplies readable input ranges.
    let (Some(der), Some(password)) = (unsafe { input(der, der_len) }, unsafe { input(password, password_len) }) else {
        return core::ptr::null_mut();
    };
    let Some(encoded) = pbe::encrypt_traditional(der, cipher, password) else { return core::ptr::null_mut() };
    record_service("pbe-encrypt-traditional");
    Box::into_raw(Box::new(encoded))
}

/// # Safety
/// `encoded` is live; `length` is writable and does not alias the handle or its bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_pbe_encrypted_data(
    encoded: *const pbe::EncryptedPrivateKey, length: *mut usize,
) -> *const u8 {
    // SAFETY: the caller supplies a live handle and a writable length slot.
    let (Some(encoded), Some(length)) = (unsafe { shared(encoded) }, unsafe { length.as_mut() }) else {
        return core::ptr::null();
    };
    *length = encoded.0.len();
    encoded.0.as_ptr()
}

/// # Safety
/// `encoded` is null or an unreleased handle produced by `gshim_ed25519_export_encrypted`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_pbe_encrypted_free(encoded: *mut pbe::EncryptedPrivateKey) {
    // SAFETY: the caller transfers the handle exactly once.
    unsafe { release(encoded) };
}
