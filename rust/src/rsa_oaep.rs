use graviola::public_key_encryption::rsa::{OaepDigest, OaepParameters, OaepPrivateKey, OaepPublicKey};
use zeroize::Zeroize;

pub(crate) fn digest(id: i32) -> Option<OaepDigest> {
    match id {
        1 => Some(OaepDigest::Sha1),
        2 => Some(OaepDigest::Sha256),
        3 => Some(OaepDigest::Sha384),
        4 => Some(OaepDigest::Sha512),
        5 => Some(OaepDigest::Sha3_256),
        6 => Some(OaepDigest::Sha3_512),
        7 => Some(OaepDigest::Sha3_384),
        _ => None,
    }
}

/// Encrypt or decrypt one OAEP message with a PKCS#1 DER key.
///
/// # Safety
/// Input pointers must be readable for their lengths. `out` must be writable
/// for `out_cap` bytes, `out_len` must be writable, and no buffers may overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_oaep(
    encrypt: i32,
    key: *const u8, key_len: usize,
    hash: i32, mgf1_hash: i32,
    label: *const u8, label_len: usize,
    data: *const u8, data_len: usize,
    out: *mut u8, out_cap: usize, out_len: *mut usize,
) -> i32 {
    if out_len.is_null() || out.is_null() || out_cap > 1024 { return 0; }
    // SAFETY: caller provides a writable out_len pointer.
    unsafe { *out_len = 0; }
    let Some(hash) = digest(hash) else { return 0 };
    let Some(mgf1_hash) = digest(mgf1_hash) else { return 0 };
    // SAFETY: the caller supplies a valid, disjoint key buffer.
    let Some(key) = (unsafe { super::input(key, key_len) }) else { return 0 };
    // SAFETY: the caller supplies a valid, disjoint label buffer.
    let Some(label) = (unsafe { super::input(label, label_len) }) else { return 0 };
    // SAFETY: the caller supplies a valid, disjoint data buffer.
    let Some(data) = (unsafe { super::input(data, data_len) }) else { return 0 };
    let params = OaepParameters { digest: hash, mgf1_digest: mgf1_hash };
    let mut result = vec![0u8; out_cap];
    let length = match encrypt {
        1 => OaepPublicKey::from_pkcs1_der_legacy(key)
            .and_then(|key| key.encrypt(data, label, params, &mut result).map(|out| out.len())),
        0 => OaepPrivateKey::from_pkcs1_der_legacy(key)
            .and_then(|key| key.decrypt(data, label, params, &mut result).map(|out| out.len())),
        _ => { result.zeroize(); return 0; }
    };
    match length {
        Ok(length) => {
            // SAFETY: output is disjoint and writable for out_cap bytes.
            unsafe { core::ptr::copy_nonoverlapping(result.as_ptr(), out, length); }
            // SAFETY: caller provides a writable out_len pointer.
            unsafe { *out_len = length; }
            result.zeroize();
            super::record_service("rsa-oaep");
            1
        }
        Err(_) => { result.zeroize(); 0 }
    }
}
