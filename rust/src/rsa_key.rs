use graviola::public_key_encryption::rsa::{OaepPrivateKey, OaepPublicKey};
use std::sync::Arc;

pub(crate) enum RsaMaterial {
    Public(Arc<OaepPublicKey>),
    Private(OaepPrivateKey),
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
        1 => OaepPrivateKey::from_pkcs1_der(der).ok().map(RsaMaterial::Private),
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
