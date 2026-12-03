use graviola::key_agreement::mlkem768::{Ciphertext, DecapKey, EncapKey};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::key_classifier::take;

const ALGORITHM: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];

pub enum MlkemKey {
    Private { key: Box<DecapKey>, der: Zeroizing<Vec<u8>> },
    Public(EncapKey),
}

impl core::fmt::Debug for MlkemKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::Private { .. } => "MlkemKey::Private",
            Self::Public(_) => "MlkemKey::Public",
        })
    }
}

#[derive(Debug)]
enum PrivateImportError { Malformed, InvalidKey }

impl MlkemKey {
    fn import_private(der: &[u8]) -> Result<Self, PrivateImportError> {
        use PrivateImportError::{InvalidKey, Malformed};
        let (body, encoded, _) = take(der, 0x30).ok_or(Malformed)?;
        let (version, _, body) = take(body, 0x02).ok_or(Malformed)?;
        let (algorithm, _, body) = take(body, 0x30).ok_or(Malformed)?;
        if version != [0] || algorithm != ALGORITHM { return Err(Malformed); }
        let (private, _, rest) = take(body, 0x04).ok_or(Malformed)?;
        if !rest.is_empty() { return Err(Malformed); }
        let (tag, data, rest) = crate::x509::tlv(private).ok_or(Malformed)?;
        if !rest.is_empty() { return Err(Malformed); }
        let (key, seed) = match tag {
            0x80 => (DecapKey::from_seed(data.try_into().map_err(|_| Malformed)?), Some(data)),
            0x04 => (DecapKey::from_expanded_bytes(data.try_into().map_err(|_| Malformed)?).map_err(|_| InvalidKey)?, None),
            0x30 => {
                let (seed, _, rest) = take(data, 0x04).ok_or(Malformed)?;
                let (expanded, _, rest) = take(rest, 0x04).ok_or(Malformed)?;
                if !rest.is_empty() || expanded.len() != 2400 { return Err(Malformed); }
                let key = DecapKey::from_seed(seed.try_into().map_err(|_| Malformed)?);
                if !bool::from(Zeroizing::new(key.as_bytes()).as_slice().ct_eq(expanded)) { return Err(InvalidKey); }
                (key, Some(seed))
            }
            _ => return Err(Malformed),
        };
        let der = seed.map_or_else(|| Zeroizing::new(encoded.to_vec()), Self::seed_der);
        Ok(Self::Private { key: Box::new(key), der })
    }

    fn seed_der(seed: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut der = Zeroizing::new(Vec::from([0x30, 0x54, 0x02, 0x01, 0, 0x30, 0x0b]));
        der.extend_from_slice(ALGORITHM);
        der.extend_from_slice(&[0x04, 0x42, 0x80, 0x40]);
        der.extend_from_slice(seed);
        der
    }

    fn import_public(der: &[u8]) -> Option<Self> {
        let (body, _, _) = take(der, 0x30)?;
        let (algorithm, _, body) = take(body, 0x30)?;
        if algorithm != ALGORITHM { return None; }
        let (bits, _, rest) = take(body, 0x03)?;
        if !rest.is_empty() { return None; }
        let key = bits.strip_prefix(&[0])?.try_into().ok()?;
        EncapKey::from_bytes(key).ok().map(Self::Public)
    }

    fn public(&self) -> EncapKey {
        match self {
            Self::Private { key, .. } => key.encapsulation_key(),
            Self::Public(key) => key.clone(),
        }
    }

    fn public_der(&self) -> Vec<u8> {
        let mut der = Vec::from([0x30, 0x82, 0x04, 0xb2, 0x30, 0x0b]);
        der.extend_from_slice(ALGORITHM);
        der.extend_from_slice(&[0x03, 0x82, 0x04, 0xa1, 0]);
        der.extend_from_slice(&self.public().as_bytes());
        der
    }
}

/// # Safety
/// `der` is null or readable for `len` bytes; `out` is null or a writable handle slot disjoint from `der`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_mlkem_import_der(private_key: bool, der: *const u8, len: usize, out: *mut *mut MlkemKey) -> i32 {
    // SAFETY: the caller supplies a writable output slot.
    let Some(out) = (unsafe { out.as_mut() }) else { return -1 };
    *out = core::ptr::null_mut();
    // SAFETY: the caller supplies a readable input buffer.
    let Some(der) = (unsafe { crate::input(der, len) }) else { return -1 };
    let key = if private_key {
        match MlkemKey::import_private(der) {
            Ok(key) => key,
            Err(PrivateImportError::InvalidKey) => return -2,
            Err(PrivateImportError::Malformed) => return -1,
        }
    } else {
        let Some(key) = MlkemKey::import_public(der) else { return -1 };
        key
    };
    crate::record_service(if private_key { "mlkem-import-private" } else { "mlkem-import-public" });
    *out = Box::into_raw(Box::new(key));
    1
}

/// # Safety
/// `key` is null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_mlkem_public_only(key: *const MlkemKey) -> *mut MlkemKey {
    // SAFETY: the caller supplies a live handle.
    let Some(key) = (unsafe { crate::shared(key) }) else { return core::ptr::null_mut() };
    Box::into_raw(Box::new(MlkemKey::Public(key.public())))
}

/// # Safety
/// `key` is null or live; `out` is null or addresses `len` writable bytes disjoint from the key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_mlkem_export(key: *const MlkemKey, private_key: bool, out: *mut u8, len: usize) -> usize {
    // SAFETY: the caller supplies a live handle.
    let Some(key) = (unsafe { crate::shared(key) }) else { return 0 };
    let public;
    let der = if private_key {
        let MlkemKey::Private { der, .. } = key else { return 0 };
        der.as_slice()
    } else {
        public = key.public_der();
        &public
    };
    if out.is_null() { return der.len(); }
    // SAFETY: the caller supplies a writable output buffer.
    let Some(out) = (unsafe { crate::output(out, len) }) else { return 0 };
    if out.len() < der.len() { return 0; }
    out[..der.len()].copy_from_slice(der);
    der.len()
}

/// # Safety
/// `key` is null or live; non-null outputs address 1088 and 32 writable bytes and do not alias each other or the key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_mlkem_encapsulate(key: *const MlkemKey, ciphertext: *mut u8, secret: *mut u8) -> bool {
    // SAFETY: the caller supplies a live handle.
    let Some(key) = (unsafe { crate::shared(key) }) else { return false };
    // SAFETY: the caller supplies a disjoint writable output buffer.
    let Some(ciphertext) = (unsafe { crate::output(ciphertext, 1088) }) else { return false };
    // SAFETY: the caller supplies a disjoint writable output buffer.
    let Some(secret) = (unsafe { crate::output(secret, 32) }) else { return false };
    let Ok((shared, encrypted)) = key.public().encaps() else { return false };
    ciphertext.copy_from_slice(encrypted.as_ref());
    secret.copy_from_slice(shared.as_ref());
    crate::record_service("mlkem-encapsulate");
    true
}

/// # Safety
/// `key` is null or live; non-null `ciphertext` is readable for `len` bytes and non-null `secret` addresses 32 writable bytes disjoint from both.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_mlkem_decapsulate(key: *const MlkemKey, ciphertext: *const u8, len: usize, secret: *mut u8) -> bool {
    // SAFETY: the caller supplies a live handle.
    let Some(MlkemKey::Private { key, .. }) = (unsafe { crate::shared(key) }) else { return false };
    // SAFETY: the caller supplies a readable input buffer.
    let Some(ciphertext) = (unsafe { crate::input(ciphertext, len) }) else { return false };
    // SAFETY: the caller supplies a disjoint writable output buffer.
    let Some(secret) = (unsafe { crate::output(secret, 32) }) else { return false };
    let Ok(bytes) = <[u8; 1088]>::try_from(ciphertext) else { return false };
    secret.copy_from_slice(key.decaps_repeated(&Ciphertext::from(bytes)).as_ref());
    crate::record_service("mlkem-decapsulate");
    true
}

/// # Safety
/// `key` is null or an unreleased ML-KEM handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_mlkem_free(key: *mut MlkemKey) {
    // SAFETY: the caller transfers ownership of the handle.
    unsafe { crate::release(key) };
}

/// # Safety
/// `bytes` is null or readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_mlkem_import_raw(private_key: bool, bytes: *const u8, len: usize) -> *mut MlkemKey {
    // SAFETY: the caller supplies a readable input buffer.
    let Some(bytes) = (unsafe { crate::input(bytes, len) }) else { return core::ptr::null_mut() };
    let key = if private_key {
        let Ok(seed) = <&[u8; 64]>::try_from(bytes) else { return core::ptr::null_mut() };
        MlkemKey::Private { key: Box::new(DecapKey::from_seed(seed)), der: MlkemKey::seed_der(seed) }
    } else {
        let Ok(bytes) = <&[u8; 1184]>::try_from(bytes) else { return core::ptr::null_mut() };
        let Ok(key) = EncapKey::from_bytes(bytes) else { return core::ptr::null_mut() };
        MlkemKey::Public(key)
    };
    crate::record_service(if private_key { "mlkem-import-private" } else { "mlkem-import-public" });
    Box::into_raw(Box::new(key))
}

/// # Safety
/// `key` is null or live; `out` is null or addresses `len` writable bytes disjoint from the key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_mlkem_export_raw(key: *const MlkemKey, private_key: bool, out: *mut u8, len: usize) -> bool {
    // SAFETY: the caller supplies a live handle.
    let Some(key) = (unsafe { crate::shared(key) }) else { return false };
    // SAFETY: the caller supplies a disjoint writable output buffer.
    let Some(out) = (unsafe { crate::output(out, len) }) else { return false };
    if private_key {
        let MlkemKey::Private { der, .. } = key else { return false };
        let Some((body, _, _)) = take(der, 0x30) else { return false };
        let Some((_, _, body)) = take(body, 0x02) else { return false };
        let Some((_, _, body)) = take(body, 0x30) else { return false };
        let Some((private, _, _)) = take(body, 0x04) else { return false };
        let seed = if let Some((seed, _, _)) = take(private, 0x80) {
            seed
        } else if let Some((pair, _, _)) = take(private, 0x30) {
            let Some((seed, _, _)) = take(pair, 0x04) else { return false };
            seed
        } else {
            return false;
        };
        if out.len() != seed.len() { return false; }
        out.copy_from_slice(seed);
    } else {
        if out.len() != 1184 { return false; }
        out.copy_from_slice(&key.public().as_bytes());
    }
    true
}

#[cfg(test)]
mod tests {
    use super::{MlkemKey, PrivateImportError, ALGORITHM};
    use graviola::key_agreement::mlkem768::DecapKey;
    use zeroize::Zeroizing;

    fn pkcs8(tag: u8, private: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut body = Zeroizing::new(Vec::from([0x02, 0x01, 0, 0x30, 0x0b]));
        body.extend_from_slice(ALGORITHM);
        let private_len = private.len() + 4;
        body.extend_from_slice(&[0x04, 0x82, (private_len >> 8) as u8, private_len as u8,
                                 tag, 0x82, (private.len() >> 8) as u8, private.len() as u8]);
        body.extend_from_slice(private);
        let mut der = Zeroizing::new(vec![0x30, 0x82, (body.len() >> 8) as u8, body.len() as u8]);
        der.extend_from_slice(&body);
        der
    }

    #[test]
    fn expanded_key_import_validates_embedded_public_key_and_hash() {
        let original = DecapKey::from_seed(&[42; 64]);
        let mut expanded = Zeroizing::new(original.as_bytes());
        let der = pkcs8(0x04, expanded.as_slice());
        let imported = MlkemKey::import_private(&der).unwrap();
        assert_eq!(imported.public().as_bytes(), original.encapsulation_key().as_bytes());
        expanded[2336] ^= 1;
        assert!(matches!(MlkemKey::import_private(&pkcs8(0x04, expanded.as_slice())), Err(PrivateImportError::InvalidKey)));
        assert!(matches!(MlkemKey::import_private(&pkcs8(0x04, &expanded[..2399])), Err(PrivateImportError::Malformed)));
    }

    #[test]
    fn seed_and_expanded_key_must_match() {
        let seed = [42; 64];
        let expanded = Zeroizing::new(DecapKey::from_seed(&seed).as_bytes());
        let mut pair = Zeroizing::new(Vec::from([0x04, 0x40]));
        pair.extend_from_slice(&seed);
        pair.extend_from_slice(&[0x04, 0x82, 0x09, 0x60]);
        pair.extend_from_slice(expanded.as_slice());
        assert!(MlkemKey::import_private(&pkcs8(0x30, &pair)).is_ok());
        pair[2] ^= 1;
        assert!(matches!(MlkemKey::import_private(&pkcs8(0x30, &pair)), Err(PrivateImportError::InvalidKey)));
    }

    #[test]
    fn ffi_rejects_null_and_out_of_range_buffers() {
        // SAFETY: null handles and empty or invalid input ranges are rejected before dereference.
        unsafe {
            assert_eq!(super::gshim_mlkem_import_der(true, core::ptr::null(), 0, core::ptr::null_mut()), -1);
            let mut slot = core::mem::MaybeUninit::uninit();
            assert_eq!(super::gshim_mlkem_import_der(true, core::ptr::null(), 0, slot.as_mut_ptr()), -1);
            assert!(slot.assume_init().is_null());
            assert!(super::gshim_mlkem_import_raw(false, core::ptr::null(), usize::MAX).is_null());
            assert_eq!(super::gshim_mlkem_export(core::ptr::null(), false, core::ptr::null_mut(), 0), 0);
            assert!(!super::gshim_mlkem_encapsulate(core::ptr::null(), core::ptr::null_mut(), core::ptr::null_mut()));
            assert!(!super::gshim_mlkem_decapsulate(core::ptr::null(), core::ptr::null(), 0, core::ptr::null_mut()));
            super::gshim_mlkem_free(core::ptr::null_mut());
        }
    }
}
