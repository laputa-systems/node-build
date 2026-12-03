use core::{alloc::Layout, fmt};
use slh_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub struct SlhKey {
    algorithm: u8,
    private: bool,
    bytes: Zeroizing<[u8; 128]>,
}

impl fmt::Debug for SlhKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SlhKey(..)")
    }
}

#[derive(Debug)]
struct EntropyError;
impl fmt::Display for EntropyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("entropy unavailable") }
}
impl core::error::Error for EntropyError {}
struct SystemRng;
impl TryRng for SystemRng {
    type Error = EntropyError;
    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Self::Error> {
        #[cfg(test)]
        if FAIL_TEST_ENTROPY.with(core::cell::Cell::get) { return Err(EntropyError); }
        graviola::random::fill(bytes).map_err(|_| EntropyError)
    }
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0; 4]; self.try_fill_bytes(&mut bytes)?; Ok(u32::from_ne_bytes(bytes))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0; 8]; self.try_fill_bytes(&mut bytes)?; Ok(u64::from_ne_bytes(bytes))
    }
}
impl TryCryptoRng for SystemRng {}

fn lengths(algorithm: u8) -> Option<(usize, usize)> {
    match algorithm {
        0 | 6 => Some((16, 17088)), 1 | 7 => Some((16, 7856)),
        2 | 8 => Some((24, 35664)), 3 | 9 => Some((24, 16224)),
        4 | 10 => Some((32, 49856)), 5 | 11 => Some((32, 29792)),
        _ => None,
    }
}

macro_rules! variants {
    ($id:expr, $f:ident($($arg:expr),* $(,)?)) => {
        match $id {
            0 => $f::<slh_dsa::Sha2_128f>($($arg),*),
            1 => $f::<slh_dsa::Sha2_128s>($($arg),*),
            2 => $f::<slh_dsa::Sha2_192f>($($arg),*),
            3 => $f::<slh_dsa::Sha2_192s>($($arg),*),
            4 => $f::<slh_dsa::Sha2_256f>($($arg),*),
            5 => $f::<slh_dsa::Sha2_256s>($($arg),*),
            6 => $f::<slh_dsa::Shake128f>($($arg),*),
            7 => $f::<slh_dsa::Shake128s>($($arg),*),
            8 => $f::<slh_dsa::Shake192f>($($arg),*),
            9 => $f::<slh_dsa::Shake192s>($($arg),*),
            10 => $f::<slh_dsa::Shake256f>($($arg),*),
            11 => $f::<slh_dsa::Shake256s>($($arg),*),
            _ => None,
        }
    };
}

fn generate<P: slh_dsa::ParameterSet>(algorithm: u8) -> Option<SlhKey> {
    let key = slh_dsa::SigningKey::<P>::try_new_with_rng(&mut SystemRng).ok()?;
    let raw = Zeroizing::new(key.to_bytes());
    import(algorithm, true, raw.as_slice(), None)
}
fn sign<P: slh_dsa::ParameterSet>(key: &SlhKey, data: &[u8], context: &[u8], out: &mut [u8]) -> Option<()> {
    let (n, _) = lengths(key.algorithm)?;
    let key = slh_dsa::SigningKey::<P>::try_from(&key.bytes[..4*n]).ok()?;
    key.try_sign_into_with_rng(&mut SystemRng, data, context, out).ok()
}
fn verify<P: slh_dsa::ParameterSet>(key: &SlhKey, data: &[u8], context: &[u8], signature: &[u8]) -> Option<bool> {
    let (n, size) = lengths(key.algorithm)?;
    if context.len() > 255 { return None; }
    if signature.len() != size { return Some(false); }
    let public = if key.private { &key.bytes[2*n..4*n] } else { &key.bytes[..2*n] };
    let key = slh_dsa::VerifyingKey::<P>::try_from(public).ok()?;
    Some(key.try_verify_bytes_with_context(data, context, signature).is_ok())
}
fn import(algorithm: u8, private: bool, raw: &[u8], explicit_public: Option<&[u8]>) -> Option<SlhKey> {
    let (n, _) = lengths(algorithm)?;
    let size = if private { 4*n } else { 2*n };
    if raw.len() != size { return None; }
    if let Some(public) = explicit_public {
        let actual = if private { &raw[2*n..] } else { raw };
        if public.len() != actual.len() || !bool::from(public.ct_eq(actual)) { return None; }
    }
    let mut bytes = Zeroizing::new([0u8; 128]);
    bytes[..size].copy_from_slice(raw);
    Some(SlhKey { algorithm, private, bytes })
}
#[cfg(test)]
std::thread_local! {
    static FAIL_TEST_ALLOCATION: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    static FAIL_TEST_ENTROPY: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

fn allocate(key: SlhKey) -> *mut SlhKey {
    #[cfg(test)]
    if FAIL_TEST_ALLOCATION.with(core::cell::Cell::get) { return core::ptr::null_mut(); }
    let layout = Layout::new::<SlhKey>();
    // SAFETY: allocation is checked before initializing a uniquely owned slot.
    let pointer = unsafe { std::alloc::alloc(layout).cast::<SlhKey>() };
    if pointer.is_null() { return pointer; }
    // SAFETY: pointer addresses suitably aligned, uninitialized storage for SlhKey.
    unsafe { pointer.write(key) };
    pointer
}

/// # Safety
/// `raw` and optional `public` address readable bytes for their lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_slh_import(algorithm: u8, private: bool, raw: *const u8, len: usize, public: *const u8, public_len: usize) -> *mut SlhKey {
    // SAFETY: caller promises readable input and optional public buffers.
    let Some(raw) = (unsafe { crate::input(raw, len) }) else { return core::ptr::null_mut() };
    if public.is_null() && public_len != 0 { return core::ptr::null_mut(); }
    let public = if public.is_null() { None } else {
        // SAFETY: caller promises a readable public buffer.
        let Some(value) = (unsafe { crate::input(public, public_len) }) else { return core::ptr::null_mut() };
        Some(value)
    };
    import(algorithm, private, raw, public).map_or(core::ptr::null_mut(), allocate)
}

#[unsafe(no_mangle)]
pub extern "C" fn gshim_slh_generate(algorithm: u8) -> *mut SlhKey {
    variants!(algorithm, generate(algorithm)).map_or(core::ptr::null_mut(), allocate)
}

/// # Safety
/// `key` is null or a live, uniquely owned handle returned by this module.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_slh_free(key: *mut SlhKey) {
    if key.is_null() { return; }
    // SAFETY: the caller supplies the unique pointer returned by allocate.
    unsafe { core::ptr::drop_in_place(key) };
    // SAFETY: the pointer still addresses the allocation returned by allocate.
    unsafe { std::alloc::dealloc(key.cast(), Layout::new::<SlhKey>()) };
}

/// # Safety
/// `key` is null or a live handle; `out` is writable for `len` bytes and disjoint from the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_slh_export(key: *const SlhKey, private: bool, out: *mut u8, len: usize) -> usize {
    // SAFETY: the caller supplies a live handle.
    let Some(key) = (unsafe { key.as_ref() }) else { return 0 };
    let Some((n, _)) = lengths(key.algorithm) else { return 0 };
    if private && !key.private { return 0; }
    let bytes = if private { &key.bytes[..4*n] } else if key.private { &key.bytes[2*n..4*n] } else { &key.bytes[..2*n] };
    if out.is_null() || len < bytes.len() { return 0; }
    // SAFETY: caller supplies a non-overlapping writable output buffer.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    bytes.len()
}

/// # Safety
/// `key` is null or a live handle; input pointers are readable and output is writable and disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_slh_sign(key: *const SlhKey, data: *const u8, data_len: usize, context: *const u8, context_len: usize, out: *mut u8, out_len: usize) -> i32 {
    // SAFETY: the caller supplies a live handle and readable input buffers.
    let (Some(key), Some(data), Some(context)) = (unsafe { key.as_ref() }, unsafe { crate::input(data, data_len) }, unsafe { crate::input(context, context_len) }) else { return -1 };
    let Some((_, size)) = lengths(key.algorithm) else { return -1 };
    if !key.private || context_len > 255 || out.is_null() || out_len != size { return -1; }
    // SAFETY: caller supplies a writable output buffer disjoint from all inputs.
    let out = unsafe { core::slice::from_raw_parts_mut(out, out_len) };
    if variants!(key.algorithm, sign(key, data, context, out)).is_some() { 1 } else { -1 }
}

/// # Safety
/// `key` is null or a live handle; input pointers address readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_slh_verify(key: *const SlhKey, data: *const u8, data_len: usize, context: *const u8, context_len: usize, signature: *const u8, signature_len: usize) -> i32 {
    // SAFETY: the caller supplies a live handle and readable input buffers.
    let (Some(key), Some(data), Some(context), Some(signature)) = (unsafe { key.as_ref() }, unsafe { crate::input(data, data_len) }, unsafe { crate::input(context, context_len) }, unsafe { crate::input(signature, signature_len) }) else { return -1 };
    match variants!(key.algorithm, verify(key, data, context, signature)) { Some(true) => 1, Some(false) => 0, None => -1 }
}

#[unsafe(no_mangle)]
pub extern "C" fn gshim_slh_signature_size(algorithm: u8) -> usize { lengths(algorithm).map_or(0, |(_, size)| size) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_failure_reaches_the_abi() {
        let key = gshim_slh_generate(0);
        assert!(!key.is_null());
        let mut signature = vec![0xa5u8; gshim_slh_signature_size(0)];
        FAIL_TEST_ENTROPY.with(|failure| {
            failure.set(true);
            assert!(gshim_slh_generate(0).is_null());
            unsafe {
                assert_eq!(gshim_slh_sign(key, core::ptr::null(), 0, core::ptr::null(), 0,
                                          signature.as_mut_ptr(), signature.len()), -1);
            }
            failure.set(false);
        });
        assert!(signature.iter().all(|byte| *byte == 0xa5));
        unsafe {
            assert_eq!(gshim_slh_sign(key, core::ptr::null(), 0, core::ptr::null(), 0,
                                      signature.as_mut_ptr(), signature.len()), 1);
            gshim_slh_free(key);
        }
    }

    #[test]
    fn der_import_reports_allocation_failure() {
        let raw = [0u8; 32];
        let key = unsafe { gshim_slh_import(0, false, raw.as_ptr(), raw.len(), core::ptr::null(), 0) };
        assert!(!key.is_null());
        let mut der = [0u8; 50];
        unsafe {
            assert_eq!(gshim_slh_export_der(key, false, der.as_mut_ptr(), der.len()), der.len());
            let mut output = core::ptr::dangling_mut();
            FAIL_TEST_ALLOCATION.with(|failure| {
                failure.set(true);
                assert_eq!(gshim_slh_import_der(false, der.as_ptr(), der.len(), &mut output), -2);
                failure.set(false);
            });
            assert!(output.is_null());
            gshim_slh_free(key);
        }
    }

    #[test]
    fn all_variants_generate_import_sign_and_verify() {
        for algorithm in 0..12 {
            let (n, size) = lengths(algorithm).unwrap();
            let key = gshim_slh_generate(algorithm);
            assert!(!key.is_null());
            let mut private = Zeroizing::new([0u8; 128]);
            let mut public = [0u8; 64];
            unsafe {
                assert_eq!(gshim_slh_export(key, true, private.as_mut_ptr(), 4*n), 4*n);
                assert_eq!(gshim_slh_export(key, false, public.as_mut_ptr(), 2*n), 2*n);
                for is_private in [true, false] {
                    let der_len = gshim_slh_der_size(algorithm, is_private);
                    let mut der = Zeroizing::new(vec![0; der_len]);
                    assert_eq!(gshim_slh_export_der(key, is_private, der.as_mut_ptr(), der.len()), der_len);
                    let mut parsed = core::ptr::null_mut();
                    if !is_private {
                        let original = der[14];
                        der[14] = 0x13;
                        assert_eq!(gshim_slh_import_der(false, der.as_ptr(), der.len(), &mut parsed), 0);
                        assert!(parsed.is_null());
                        der[14] = original;
                    }
                    let mut extra = der.to_vec();
                    extra.push(0);
                    assert_eq!(gshim_slh_import_der(is_private, extra.as_ptr(), extra.len(), &mut parsed), 1);
                    gshim_slh_free(parsed);
                    assert_eq!(gshim_slh_import_der(is_private, der.as_ptr(), der.len(), &mut parsed), 1);
                    let mut checked = Zeroizing::new([0u8; 128]);
                    let raw_len = if is_private { 4*n } else { 2*n };
                    assert_eq!(gshim_slh_export(parsed, is_private, checked.as_mut_ptr(), raw_len), raw_len);
                    assert_eq!(&checked[..raw_len], if is_private { &private[..raw_len] } else { &public[..raw_len] });
                    assert_eq!(gshim_slh_import_der(is_private, der.as_ptr(), der.len()-1, &mut core::ptr::null_mut()), -1);
                    gshim_slh_free(parsed);
                }
                let public_only = gshim_slh_public_only(key);
                assert!(!public_only.is_null());
                let mut copied_public = [0u8; 64];
                assert_eq!(gshim_slh_export(public_only, false, copied_public.as_mut_ptr(), 2*n), 2*n);
                assert_eq!(&copied_public[..2*n], &public[..2*n]);
                assert_eq!(gshim_slh_export(public_only, true, private.as_mut_ptr(), 4*n), 0);
                gshim_slh_free(public_only);
                let imported = gshim_slh_import(algorithm, true, private.as_ptr(), 4*n, public.as_ptr(), 2*n);
                assert!(!imported.is_null());
                let mut signature = vec![0u8; size];
                let message = b"SLH-DSA test";
                let context = b"context";
                assert_eq!(gshim_slh_sign(imported, message.as_ptr(), message.len(), context.as_ptr(), context.len(), signature.as_mut_ptr(), size), 1);
                assert_eq!(gshim_slh_verify(imported, message.as_ptr(), message.len(), context.as_ptr(), context.len(), signature.as_ptr(), size), 1);
                signature[0] ^= 1;
                assert_eq!(gshim_slh_verify(imported, message.as_ptr(), message.len(), context.as_ptr(), context.len(), signature.as_ptr(), size), 0);
                assert_eq!(gshim_slh_verify(imported, message.as_ptr(), message.len(), context.as_ptr(), context.len(), signature.as_ptr(), size-1), 0);
                public[0] ^= 1;
                assert!(gshim_slh_import(algorithm, true, private.as_ptr(), 4*n, public.as_ptr(), 2*n).is_null());
                gshim_slh_free(imported);
                gshim_slh_free(key);
            }
        }
        assert!(gshim_slh_generate(12).is_null());
        let mut output = core::ptr::dangling_mut();
        unsafe {
            assert_eq!(gshim_slh_import_der(false, core::ptr::null(), 1, &mut output), -1);
            assert!(output.is_null());
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn gshim_slh_raw_size(algorithm: u8, private: bool) -> usize {
    lengths(algorithm).map_or(0, |(n, _)| if private { 4*n } else { 2*n })
}

/// # Safety
/// `key` is null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_slh_algorithm(key: *const SlhKey) -> u8 {
    // SAFETY: the caller supplies a live handle.
    unsafe { key.as_ref() }.map_or(u8::MAX, |key| key.algorithm)
}

fn oid_algorithm(oid: &[u8]) -> Option<u8> {
    let [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last] = oid else { return None };
    match *last {
        0x14..=0x19 => Some((last - 0x14) ^ 1),
        0x1a..=0x1f => Some(((last - 0x1a) ^ 1) + 6),
        _ => None,
    }
}
fn key_oid(algorithm: u8) -> Option<u8> {
    if algorithm < 6 { Some(0x14 + (algorithm ^ 1)) }
    else if algorithm < 12 { Some(0x1a + ((algorithm - 6) ^ 1)) }
    else { None }
}

/// # Safety
/// `der` addresses `len` readable bytes; `out` addresses an initialized, writable
/// handle slot disjoint from the DER bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_slh_import_der(private: bool, der: *const u8, len: usize, out: *mut *mut SlhKey) -> i32 {
    use pkcs8::der::Decode;
    // SAFETY: caller supplies an initialized, writable output slot.
    let Some(out) = (unsafe { out.as_mut() }) else { return -1 };
    *out = core::ptr::null_mut();
    // SAFETY: caller supplies readable DER bytes disjoint from the output slot.
    let Some(der) = (unsafe { crate::input(der, len) }) else { return -1 };
    let Ok(mut reader) = pkcs8::der::SliceReader::new(der) else { return -1 };
    let (algorithm, raw, public) = if private {
        let Ok(info) = pkcs8::PrivateKeyInfoRef::decode(&mut reader) else { return -1 };
        let Some(algorithm) = oid_algorithm(info.algorithm.oid.as_bytes()) else { return 0 };
        if info.algorithm.parameters.is_some() { return -1; }
        let public = match info.public_key.as_ref() {
            Some(value) => match value.as_bytes() { Some(value) => Some(value), None => return -1 },
            None => None,
        };
        (algorithm, info.private_key.as_bytes(), public)
    } else {
        let Ok(info) = pkcs8::SubjectPublicKeyInfoRef::decode(&mut reader) else { return -1 };
        let Some(algorithm) = oid_algorithm(info.algorithm.oid.as_bytes()) else { return 0 };
        if info.algorithm.parameters.is_some() { return -1; }
        let Some(raw) = info.subject_public_key.as_bytes() else { return -1 };
        (algorithm, raw, None)
    };
    let Some(key) = import(algorithm, private, raw, public) else { return -1 };
    *out = allocate(key);
    if (*out).is_null() { -2 } else { 1 }
}

#[unsafe(no_mangle)]
pub extern "C" fn gshim_slh_der_size(algorithm: u8, private: bool) -> usize {
    lengths(algorithm).map_or(0, |(n, _)| if private { 4*n + if n == 32 { 22 } else { 20 } } else { 2*n + 18 })
}

/// # Safety
/// `key` is null or a live handle; `out` addresses `len` writable bytes disjoint from the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_slh_export_der(key: *const SlhKey, private: bool, out: *mut u8, len: usize) -> usize {
    // SAFETY: the caller supplies a live handle.
    let Some(key) = (unsafe { key.as_ref() }) else { return 0 };
    if private && !key.private { return 0; }
    let Some((n, _)) = lengths(key.algorithm) else { return 0 };
    let Some(oid) = key_oid(key.algorithm) else { return 0 };
    let size = gshim_slh_der_size(key.algorithm, private);
    if out.is_null() || len < size { return 0; }
    // SAFETY: caller supplies a writable output buffer of at least size bytes, disjoint from key.
    let out = unsafe { core::slice::from_raw_parts_mut(out, size) };
    let mut pos = 0;
    out[pos] = 0x30; pos += 1;
    if size > 129 { out[pos] = 0x81; pos += 1; }
    out[pos] = (size - pos - 1) as u8; pos += 1;
    if private { out[pos..pos+3].copy_from_slice(&[2, 1, 0]); pos += 3; }
    out[pos..pos+13].copy_from_slice(&[0x30,0x0b,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x03,oid]); pos += 13;
    if private {
        out[pos] = 4; pos += 1;
        if n == 32 { out[pos] = 0x81; pos += 1; }
        out[pos] = (4*n) as u8; pos += 1;
        out[pos..].copy_from_slice(&key.bytes[..4*n]);
    } else {
        out[pos..pos+3].copy_from_slice(&[3, (2*n+1) as u8, 0]); pos += 3;
        let raw = if key.private { &key.bytes[2*n..4*n] } else { &key.bytes[..2*n] };
        out[pos..].copy_from_slice(raw);
    }
    size
}

/// # Safety
/// `key` is null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_slh_public_only(key: *const SlhKey) -> *mut SlhKey {
    // SAFETY: the caller supplies a live handle.
    let Some(key) = (unsafe { key.as_ref() }) else { return core::ptr::null_mut() };
    let Some((n, _)) = lengths(key.algorithm) else { return core::ptr::null_mut() };
    let public = if key.private { &key.bytes[2*n..4*n] } else { &key.bytes[..2*n] };
    import(key.algorithm, false, public, None).map_or(core::ptr::null_mut(), allocate)
}
