use graviola::public_key_encryption::rsa::{OaepPrivateKey, OaepPublicKey};
use std::sync::Arc;

pub(crate) enum RsaMaterial {
    Public(Arc<OaepPublicKey>),
    Private(Box<OaepPrivateKey>),
}

pub struct RsaKey {
    pub(crate) material: RsaMaterial,
}

/// # Safety
/// `der` must be readable for `len` bytes and must not be modified during this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_import_pkcs1(
    is_private: i32,
    der: *const u8,
    len: usize,
) -> *mut RsaKey {
    // SAFETY: the caller provides a valid DER input buffer.
    let Some(der) = (unsafe { super::input(der, len) }) else { return core::ptr::null_mut() };
    let material = match is_private {
        0 => OaepPublicKey::from_pkcs1_der(der).ok().map(|key| RsaMaterial::Public(Arc::new(key))),
        1 => OaepPrivateKey::from_pkcs1_der(der).ok().map(|key| RsaMaterial::Private(Box::new(key))),
        _ => None,
    };
    let Some(material) = material else { return core::ptr::null_mut() };
    super::record_service("rsa-key");
    Box::into_raw(Box::new(RsaKey { material }))
}

/// # Safety
/// `key` must be null or a live RSA handle, retained for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_public_only(key: *const RsaKey) -> *mut RsaKey {
    // SAFETY: the caller retains a live handle during the call.
    let Some(key) = (unsafe { super::shared(key) }) else { return core::ptr::null_mut() };
    let public = match &key.material {
        RsaMaterial::Public(key) => Arc::clone(key),
        RsaMaterial::Private(key) => Arc::new(key.public_key()),
    };
    Box::into_raw(Box::new(RsaKey { material: RsaMaterial::Public(public) }))
}

/// # Safety
/// `key` must be null or an RSA handle released exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_free(key: *mut RsaKey) {
    // SAFETY: the caller transfers a live handle or null.
    unsafe { super::release(key); }
}

/// # Safety
/// `key` must be a live RSA handle. Inputs must be readable, output must be
/// writable, and all buffers and `out_len` must be disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_oaep_key(
    key: *const RsaKey, encrypt: i32, hash: i32, mgf1_hash: i32,
    label: *const u8, label_len: usize, data: *const u8, data_len: usize,
    out: *mut u8, out_cap: usize, out_len: *mut usize,
) -> i32 {
    if out_len.is_null() || out.is_null() || out_cap > 1024 { return 0; }
    // SAFETY: the caller provides a writable out_len pointer.
    unsafe { *out_len = 0; }
    // SAFETY: the caller retains a live key handle.
    let Some(key) = (unsafe { super::shared(key) }) else { return 0 };
    let Some(hash) = super::rsa_oaep::digest(hash) else { return 0 };
    let Some(mgf1_hash) = super::rsa_oaep::digest(mgf1_hash) else { return 0 };
    // SAFETY: the caller provides a valid, disjoint label buffer.
    let Some(label) = (unsafe { super::input(label, label_len) }) else { return 0 };
    // SAFETY: the caller provides a valid, disjoint data buffer.
    let Some(data) = (unsafe { super::input(data, data_len) }) else { return 0 };
    let params = graviola::public_key_encryption::rsa::OaepParameters { digest: hash, mgf1_digest: mgf1_hash };
    let mut result = vec![0u8; out_cap];
    let length = match (&key.material, encrypt) {
        (RsaMaterial::Public(key), 1) => key.encrypt(data, label, params, &mut result).map(|v| v.len()),
        (RsaMaterial::Private(key), 1) => key.public_key().encrypt(data, label, params, &mut result).map(|v| v.len()),
        (RsaMaterial::Private(key), 0) => key.decrypt(data, label, params, &mut result).map(|v| v.len()),
        _ => Err(graviola::Error::DecryptFailed),
    };
    use zeroize::Zeroize;
    match length {
        Ok(length) => {
            // SAFETY: the caller provides a disjoint, writable output buffer.
            unsafe { core::ptr::copy_nonoverlapping(result.as_ptr(), out, length); }
            // SAFETY: the caller provides a writable out_len pointer.
            unsafe { *out_len = length; }
            result.zeroize();
            super::record_service("rsa-oaep");
            1
        }
        Err(_) => { result.zeroize(); 0 }
    }
}

/// # Safety
/// `der` must be readable for `len` bytes and must not be modified during this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_import_der(
    format: i32, der: *const u8, len: usize,
) -> *mut RsaKey {
    // SAFETY: the caller provides a valid DER input buffer.
    let Some(der) = (unsafe { super::input(der, len) }) else { return core::ptr::null_mut() };
    let material = match format {
        0 => OaepPublicKey::from_pkcs1_der(der).ok().map(|key| RsaMaterial::Public(Arc::new(key))),
        1 => OaepPublicKey::from_spki_der(der).ok().map(|key| RsaMaterial::Public(Arc::new(key))),
        2 => OaepPrivateKey::from_pkcs1_der(der).ok().map(|key| RsaMaterial::Private(Box::new(key))),
        3 => OaepPrivateKey::from_pkcs8_der(der).ok().map(|key| RsaMaterial::Private(Box::new(key))),
        _ => None,
    };
    match material {
        Some(material) => Box::into_raw(Box::new(RsaKey { material })),
        None => core::ptr::null_mut(),
    }
}

/// # Safety
/// `key` must be a live handle. `out` and aligned `out_len` must be writable,
/// disjoint from each other and the key, and valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_export_der(
    key: *const RsaKey, format: i32, out: *mut u8, out_cap: usize, out_len: *mut usize,
) -> i32 {
    if out_len.is_null() || out.is_null() || out_cap > 16384 { return 0; }
    // SAFETY: the caller provides a writable out_len pointer.
    unsafe { *out_len = 0; }
    // SAFETY: the caller retains a live key handle.
    let Some(key) = (unsafe { super::shared(key) }) else { return 0 };
    let mut scratch = vec![0u8; out_cap];
    let encoded = match (&key.material, format) {
        (RsaMaterial::Public(key), 0) => key.to_pkcs1_der(&mut scratch),
        (RsaMaterial::Public(key), 1) => key.to_spki_der(&mut scratch),
        (RsaMaterial::Private(key), 0) => key.public_key().to_pkcs1_der(&mut scratch),
        (RsaMaterial::Private(key), 1) => key.public_key().to_spki_der(&mut scratch),
        (RsaMaterial::Private(key), 2) => key.to_pkcs1_der(&mut scratch),
        (RsaMaterial::Private(key), 3) => key.to_pkcs8_der(&mut scratch),
        _ => Err(graviola::Error::WrongLength),
    };
    let length = encoded.ok().map(|bytes| bytes.len());
    if let Some(length) = length {
        // SAFETY: the caller provides a disjoint writable output buffer.
        unsafe { core::ptr::copy_nonoverlapping(scratch.as_ptr(), out, length); }
        // SAFETY: out_len is writable and disjoint.
        unsafe { *out_len = length; }
    }
    use zeroize::Zeroize;
    scratch.zeroize();
    i32::from(length.is_some())
}

fn signature_digest(id: i32) -> Option<graviola::signing::rsa::SignatureDigest> {
    use graviola::signing::rsa::SignatureDigest::*;
    match id { 1 => Some(Sha256), 2 => Some(Sha384), 3 => Some(Sha512),
        4 => Some(Sha3_256), 5 => Some(Sha3_512), 8 => Some(Sha3_384), _ => None }
}

/// # Safety
/// The key must be live; inputs must be readable, and output buffers must be
/// writable, aligned where required, and disjoint from each other and the inputs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_sign_prehashed(
    key: *const RsaKey, digest: i32, padding: i32, salt_len: i32,
    hash: *const u8, hash_len: usize, out: *mut u8, out_cap: usize, out_len: *mut usize,
) -> i32 {
    use graviola::signing::rsa::PssSignSalt;
    if out.is_null() || out_len.is_null() || out_cap > 1024 { return 0; }
    // SAFETY: out_len is writable.
    unsafe { *out_len = 0; }
    // SAFETY: key is live and input is readable.
    let (Some(key), Some(hash)) = (unsafe { super::shared(key) }, unsafe { super::input(hash, hash_len) }) else { return 0 };
    let (RsaMaterial::Private(key), Some(digest)) = (&key.material, signature_digest(digest)) else { return 0 };
    let mut result = vec![0u8; out_cap];
    let signed = match (padding, salt_len) {
        (1, _) => key.signing_key().sign_pkcs1_prehashed(digest, hash, &mut result),
        (6, -1) => key.signing_key().sign_pss_prehashed(digest, hash, PssSignSalt::Digest, &mut result),
        (6, -2) => key.signing_key().sign_pss_prehashed(digest, hash, PssSignSalt::Maximum, &mut result),
        (6, n) if n >= 0 => key.signing_key().sign_pss_prehashed(digest, hash, PssSignSalt::Exact(n as usize), &mut result),
        _ => Err(graviola::Error::WrongLength),
    };
    let length = signed.ok().map(|v| v.len());
    if let Some(length) = length {
        // SAFETY: the output buffer is writable and disjoint.
        unsafe { core::ptr::copy_nonoverlapping(result.as_ptr(), out, length); }
        // SAFETY: out_len is writable and disjoint.
        unsafe { *out_len = length; }
    }
    use zeroize::Zeroize;
    result.zeroize();
    i32::from(length.is_some())
}

/// # Safety
/// The key must be live and both input buffers must be readable for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_verify_prehashed(
    key: *const RsaKey, digest: i32, padding: i32, salt_len: i32,
    hash: *const u8, hash_len: usize, signature: *const u8, signature_len: usize,
) -> i32 {
    use graviola::signing::rsa::PssVerifySalt;
    // SAFETY: the key and input buffers are valid for the call.
    let (Some(key), Some(hash), Some(signature)) = (unsafe { super::shared(key) },
        unsafe { super::input(hash, hash_len) }, unsafe { super::input(signature, signature_len) }) else { return 0 };
    let Some(digest) = signature_digest(digest) else { return 0 };
    let public = match &key.material {
        RsaMaterial::Public(key) => Arc::clone(key),
        RsaMaterial::Private(key) => Arc::new(key.public_key()),
    };
    let verify = public.verifying_key();
    let result = match (padding, salt_len) {
        (1, _) => verify.verify_pkcs1_prehashed(digest, hash, signature),
        (6, -1) => verify.verify_pss_prehashed(digest, hash, signature, PssVerifySalt::Digest),
        (6, -2) => verify.verify_pss_prehashed(digest, hash, signature, PssVerifySalt::Auto),
        (6, n) if n >= 0 => verify.verify_pss_prehashed(digest, hash, signature, PssVerifySalt::Exact(n as usize)),
        _ => Err(graviola::Error::WrongLength),
    };
    i32::from(result.is_ok())
}

/// # Safety
/// `key` must be a live handle. `bits` and `exponent` must be aligned,
/// writable, mutually disjoint and disjoint from the key for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_public_details(
    key: *const RsaKey, bits: *mut u32, exponent: *mut u32,
) -> i32 {
    if bits.is_null() || exponent.is_null() { return 0; }
    // SAFETY: the caller retains a live key handle.
    let Some(key) = (unsafe { super::shared(key) }) else { return 0 };
    let public = match &key.material {
        RsaMaterial::Public(key) => Arc::clone(key),
        RsaMaterial::Private(key) => Arc::new(key.public_key()),
    };
    let mut der = [0u8; 1100];
    let Ok(der) = public.to_pkcs1_der(&mut der) else { return 0 };
    let Some((0x30, sequence, [])) = crate::x509::tlv(der) else { return 0 };
    let Some((0x02, modulus, rest)) = crate::x509::tlv(sequence) else { return 0 };
    let Some((0x02, public_exponent, [])) = crate::x509::tlv(rest) else { return 0 };
    let Some(first_nonzero) = modulus.iter().position(|&byte| byte != 0) else { return 0 };
    let modulus = &modulus[first_nonzero..];
    let first = modulus[0];
    let bit_length = modulus.len() * 8 - first.leading_zeros() as usize;
    let mut value = 0u32;
    for &byte in public_exponent.iter().skip_while(|&&byte| byte == 0) {
        let Some(next) = value.checked_mul(256).and_then(|n| n.checked_add(u32::from(byte))) else { return 0 };
        value = next;
    }
    // SAFETY: the caller provides aligned, writable, disjoint output pointers.
    unsafe { *bits = bit_length as u32; }
    // SAFETY: the caller provides aligned, writable, disjoint output pointers.
    unsafe { *exponent = value; }
    1
}
