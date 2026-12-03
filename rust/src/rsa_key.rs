use graviola::public_key_encryption::rsa::{OaepPrivateKey, OaepPublicKey};
use graviola::signing::rsa::WideSigningKey;
use std::sync::{Arc, Mutex};

static GENERATION_LEDGER: crate::rsa_admission::Ledger = crate::rsa_admission::Ledger::new();

pub(crate) enum RsaMaterial {
    Public(Arc<OaepPublicKey>),
    Projected(Box<OaepPublicKey>),
    Private(Box<OaepPrivateKey>),
    Wide(Box<WideSigningKey>),
}

pub struct RsaKey {
    pub(crate) material: RsaMaterial,
    pub(crate) algorithm: crate::rsa_pss::RsaAlgorithm,
    generation_charge: Option<Mutex<GenerationCharge>>,
}

struct GenerationCharge {
    reservation: crate::rsa_admission::Reservation<'static>,
    private_bytes: u64,
    public_bytes: u64,
    projection_peak: u64,
    public_reserved: bool,
}

fn projection_cost(bits: u32, public_bytes: u64) -> Option<u64> {
    let words = u64::from(bits).checked_add(63)?.checked_div(64)?;
    // Wide projection can hold a copied modulus, outer SPKI buffer, inner
    // PKCS#1 buffer, an ASN.1 modulus copy and the newly decoded modulus.
    // Their requested payload is at most 56W plus fixed DER/PSS headers;
    // 64W + 1024 and the persistent public charge conservatively covers it.
    words.checked_mul(64)?.checked_add(1024)?.checked_add(public_bytes)
}

fn generation_cost(bits: u32) -> Option<(u64, u64, u64)> {
    if !(2048..=i32::MAX as u32).contains(&bits) { return None; }
    let words = u64::from(bits).checked_add(63)?.checked_div(64)?;
    let handle = u64::try_from(std::mem::size_of::<RsaKey>()).ok()?;
    let public_type = u64::try_from(std::mem::size_of::<OaepPublicKey>()).ok()?;
    let private_type = if bits > 8192 { std::mem::size_of::<WideSigningKey>() }
        else { std::mem::size_of::<OaepPrivateKey>() };
    // Wide private backing: n,d,p,q,dp,dq,iqmp (7W limbs), generated e<=4.
    // The fixed representation may additionally own a factor-sized box.
    let private = words.checked_mul(56)?.checked_add(handle)?
        .checked_add(u64::try_from(private_type).ok()?)?.checked_add(640)?;
    let public = words.checked_mul(8)?.checked_add(handle)?
        .checked_add(public_type)?.checked_add(132)?;
    // 24W limbs bounds wide CRT validation. Encoding is bounded separately:
    // including the resident key and private component buffers it is <=120W;
    // four 8B buffers plus one 8B output give <=320W (B<=8W).
    // 4096 covers the generated PSS metadata and wrapper constants. Both
    // fixed-size key objects and the two handle owners are charged separately.
    let fixed_keys = u64::try_from(std::mem::size_of::<graviola::signing::rsa::SigningKey>()).ok()?
        .checked_add(u64::try_from(std::mem::size_of::<OaepPrivateKey>()).ok()?)?
        .checked_add(public_type.checked_mul(2)?)?.checked_add(handle.checked_mul(2)?)?;
    let peak = words.checked_mul(448)?.checked_add(4096)?.checked_add(fixed_keys)?;
    if peak < private.checked_add(public)? { return None; }
    Some((peak, private, public))
}

impl RsaKey {
    fn modulus_len(&self) -> usize {
        match &self.material {
            RsaMaterial::Public(key) => key.modulus_len_bytes(),
            RsaMaterial::Projected(key) => key.modulus_len_bytes(),
            RsaMaterial::Private(key) => key.modulus_len_bytes(),
            RsaMaterial::Wide(key) => key.modulus_len_bytes(),
        }
    }
}

enum PublicValue<'a> {
    Borrowed(&'a OaepPublicKey),
    Owned(OaepPublicKey),
}

impl std::ops::Deref for PublicValue<'_> {
    type Target = OaepPublicKey;
    fn deref(&self) -> &Self::Target {
        match self { Self::Borrowed(key) => key, Self::Owned(key) => key }
    }
}

fn wide_public(key: &WideSigningKey) -> Option<OaepPublicKey> {
    let public = key.try_public_key().ok()?;
    let cap = key.modulus_len_bytes().checked_mul(2)?.checked_add(64)?;
    let mut der = rsa_output_buffer(cap)?;
    let der = public.to_spki_der(&mut der).ok()?;
    OaepPublicKey::from_spki_der_legacy(der).ok()
}

fn public_key(key: &RsaKey) -> Option<PublicValue<'_>> {
    match &key.material {
        RsaMaterial::Public(key) => Some(PublicValue::Borrowed(key)),
        RsaMaterial::Projected(key) => Some(PublicValue::Borrowed(key)),
        RsaMaterial::Private(key) => Some(PublicValue::Owned(key.public_key())),
        RsaMaterial::Wide(key) => wide_public(key).map(PublicValue::Owned),
    }
}

fn rsa_output_buffer(width: usize) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    if width == 0 { return None; }
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(width).ok()?;
    buffer.resize(width, 0);
    Some(zeroize::Zeroizing::new(buffer))
}

fn wide_private_pkcs1(der: &[u8]) -> bool {
    let Some((0x30, sequence, [])) = crate::x509::tlv(der) else { return false };
    let Some((0x02, _, rest)) = crate::x509::tlv(sequence) else { return false };
    let Some((0x02, modulus, mut rest)) = crate::x509::tlv(rest) else { return false };
    if modulus.iter().skip_while(|&&byte| byte == 0).count() > 1024 { return true; }
    for _ in 0..2 {
        let Some((0x02, _, next)) = crate::x509::tlv(rest) else { return false };
        rest = next;
    }
    let Some((0x02, p, rest)) = crate::x509::tlv(rest) else { return false };
    let Some((0x02, q, _)) = crate::x509::tlv(rest) else { return false };
    [p, q].iter().any(|factor| factor.iter().skip_while(|&&byte| byte == 0).count() > 512)
}

fn wide_private_pkcs8(der: &[u8]) -> bool {
    let Ok(info) = pkcs8::PrivateKeyInfoRef::try_from(der) else { return false };
    wide_private_pkcs1(info.private_key.as_bytes())
}

/// Generate an owned RSA key for the isolated experimental consumer.
#[unsafe(no_mangle)]
pub extern "C" fn gshim_rsa_generate(bits: u32, exponent: u32, pss: i32,
                                     hash: i32, mgf1: i32, salt: i32) -> *mut RsaKey {
    if bits < 2048 || exponent < 3 || exponent & 1 == 0 { return core::ptr::null_mut(); }
    let Some((peak, private_bytes, public_bytes)) = generation_cost(bits) else { return core::ptr::null_mut() };
    let Some(reservation) = GENERATION_LEDGER.try_reserve(peak, crate::rsa_pressure::available()) else { return core::ptr::null_mut() };
    let Some(projection_peak) = projection_cost(bits, public_bytes) else { return core::ptr::null_mut() };
    let charge = GenerationCharge { reservation, private_bytes, public_bytes, projection_peak, public_reserved: true };
    let algorithm = match pss {
        0 => crate::rsa_pss::RsaAlgorithm::Rsa,
        1 => match crate::rsa_pss::generated(hash, mgf1, salt) {
            Some(value) => value,
            None => return core::ptr::null_mut(),
        },
        _ => return core::ptr::null_mut(),
    };
    let material = if bits > 8192 {
        WideSigningKey::generate_with_parameters(bits as usize, exponent).ok()
            .and_then(crate::fallible_box::try_box).map(RsaMaterial::Wide)
    } else {
        let Ok(key) = graviola::signing::rsa::SigningKey::generate_with_parameters(bits as usize, exponent) else { return core::ptr::null_mut() };
        let Some(cap) = (bits as usize).div_ceil(8).checked_mul(8).and_then(|value| value.checked_add(256)) else { return core::ptr::null_mut() };
        let Some(mut der) = rsa_output_buffer(cap) else { return core::ptr::null_mut() };
        let Ok(der) = key.to_pkcs1_der(&mut der) else { return core::ptr::null_mut() };
        OaepPrivateKey::from_pkcs1_der(der).ok()
            .and_then(crate::fallible_box::try_box).map(RsaMaterial::Private)
    };
    let Some(material) = material else { return core::ptr::null_mut() };
    super::record_service("rsa-keygen");
    crate::fallible_box::try_box(RsaKey { material, algorithm, generation_charge: Some(Mutex::new(charge)) })
        .map_or(core::ptr::null_mut(), Box::into_raw)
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
    let Some(der) = first_pkcs1_object(der) else { return core::ptr::null_mut() };
    let material = match is_private {
        0 => OaepPublicKey::from_pkcs1_der_legacy(der).ok().map(|key| RsaMaterial::Public(Arc::new(key))),
        1 if wide_private_pkcs1(der) => WideSigningKey::from_pkcs1_der(der).ok().map(|key| RsaMaterial::Wide(Box::new(key))),
        1 => OaepPrivateKey::from_pkcs1_der_legacy(der).ok().map(|key| RsaMaterial::Private(Box::new(key))),
        _ => None,
    };
    let Some(material) = material else { return core::ptr::null_mut() };
    super::record_service("rsa-key");
    Box::into_raw(Box::new(RsaKey { material, algorithm: crate::rsa_pss::RsaAlgorithm::Rsa, generation_charge: None }))
}

/// # Safety
/// `key` must be null or a live RSA handle, retained for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_public_only(key: *const RsaKey) -> *mut RsaKey {
    // SAFETY: the caller retains a live handle during the call.
    let Some(key) = (unsafe { super::shared(key) }) else { return core::ptr::null_mut() };
    // A generation reservation includes one public projection. Keep it held
    // until construction succeeds, then transfer the persistent portion.
    let mut charge_guard = match &key.generation_charge {
        Some(charge) => match charge.lock() { Ok(guard) => Some(guard), Err(_) => return core::ptr::null_mut() },
        None => None,
    };
    let mut extra = None;
    if let Some(charge) = charge_guard.as_ref() {
        if !charge.public_reserved {
            let bytes = charge.projection_peak;
            drop(charge_guard);
            extra = GENERATION_LEDGER.try_reserve(bytes, crate::rsa_pressure::available());
            if extra.is_none() { return core::ptr::null_mut(); }
            charge_guard = match &key.generation_charge {
                Some(charge) => match charge.lock() { Ok(guard) => Some(guard), Err(_) => return core::ptr::null_mut() },
                None => return core::ptr::null_mut(),
            };
        }
    }
    let Some(algorithm) = key.algorithm.try_clone() else { return core::ptr::null_mut() };
    let material = match &key.material {
        RsaMaterial::Public(public) => RsaMaterial::Public(Arc::clone(public)),
        _ => {
            let Some(public) = public_key(key) else { return core::ptr::null_mut() };
            let public = match public {
                PublicValue::Owned(public) => public,
                PublicValue::Borrowed(public) => {
                    let Some(cap) = key.modulus_len().checked_mul(2).and_then(|n| n.checked_add(64)) else { return core::ptr::null_mut() };
                    let Some(mut der) = rsa_output_buffer(cap) else { return core::ptr::null_mut() };
                    let Ok(der) = public.to_spki_der(&mut der) else { return core::ptr::null_mut() };
                    let Ok(public) = OaepPublicKey::from_spki_der_legacy(der) else { return core::ptr::null_mut() };
                    public
                }
            };
            let Some(public) = crate::fallible_box::try_box(public) else { return core::ptr::null_mut() };
            RsaMaterial::Projected(public)
        }
    };
    let Some(mut result) = crate::fallible_box::try_box(RsaKey { material, algorithm, generation_charge: None }) else { return core::ptr::null_mut() };
    if let Some(charge) = charge_guard.as_mut() {
        let reservation = if let Some(mut extra) = extra {
            if !extra.retain(charge.public_bytes) { return core::ptr::null_mut() }
            extra
        } else {
            let public_bytes = charge.public_bytes;
            let Some(split) = charge.reservation.split(public_bytes) else { return core::ptr::null_mut() };
            charge.public_reserved = false;
            split
        };
        result.generation_charge = Some(Mutex::new(GenerationCharge {
            private_bytes: charge.public_bytes, public_bytes: charge.public_bytes,
            projection_peak: charge.projection_peak, public_reserved: false, reservation,
        }));
    }
    Box::into_raw(result)
}

/// Release generation-only charges after projection and job encoding complete.
///
/// # Safety
/// `key` is null or a live RSA handle retained for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_generation_finish(key: *const RsaKey) {
    // SAFETY: the caller retains the live handle during this call.
    let Some(key) = (unsafe { super::shared(key) }) else { return };
    let Some(charge) = &key.generation_charge else { return };
    if let Ok(mut charge) = charge.lock() {
        let private_bytes = charge.private_bytes;
        if charge.reservation.amount() >= private_bytes {
            charge.reservation.retain(private_bytes);
            charge.public_reserved = false;
        }
    }
}

/// Return the modulus width of a live RSA handle, or zero for a null handle.
///
/// # Safety
/// `key` must be null or a live RSA handle retained for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_modulus_len(key: *const RsaKey) -> usize {
    // SAFETY: the caller retains a live handle during the call.
    let Some(key) = (unsafe { super::shared(key) }) else { return 0 };
    key.modulus_len()
}

/// # Safety
/// `key` must be null or an RSA handle released exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_free(key: *mut RsaKey) {
    if key.is_null() { return; }
    // SAFETY: the caller transfers one live handle exactly once.
    let mut owned = unsafe { Box::from_raw(key) };
    let charge = owned.generation_charge.take();
    drop(owned);
    // The allocation charge is held until the handle itself is deallocated.
    drop(charge);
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
    if out_len.is_null() || out.is_null() { return 0; }
    // SAFETY: the caller provides a writable out_len pointer.
    unsafe { *out_len = 0; }
    // SAFETY: the caller retains a live key handle.
    let Some(key) = (unsafe { super::shared(key) }) else { return 0 };
    if !matches!(key.algorithm, crate::rsa_pss::RsaAlgorithm::Rsa) { return 0; }
    let Some(hash) = super::rsa_oaep::digest(hash) else { return 0 };
    let Some(mgf1_hash) = super::rsa_oaep::digest(mgf1_hash) else { return 0 };
    // SAFETY: the caller provides a valid, disjoint label buffer.
    let Some(label) = (unsafe { super::input(label, label_len) }) else { return 0 };
    // SAFETY: the caller provides a valid, disjoint data buffer.
    let Some(data) = (unsafe { super::input(data, data_len) }) else { return 0 };
    let params = graviola::public_key_encryption::rsa::OaepParameters { digest: hash, mgf1_digest: mgf1_hash };
    // The pinned reference rejects oversized public RSA operations; private
    // generation and private decryption have separate contracts.
    if encrypt == 1 && public_operation_guard(key) != Some(1) { return 0; }
    let Some(mut result) = rsa_output_buffer(key.modulus_len()) else { return 0 };
    let length = match (&key.material, encrypt) {
        (RsaMaterial::Public(key), 1) => key.encrypt(data, label, params, &mut result).map(|v| v.len()),
        (RsaMaterial::Projected(key), 1) => key.encrypt(data, label, params, &mut result).map(|v| v.len()),
        (RsaMaterial::Private(key), 1) => key.public_key().encrypt(data, label, params, &mut result).map(|v| v.len()),
        (RsaMaterial::Private(key), 0) => key.decrypt(data, label, params, &mut result).map(|v| v.len()),
        (RsaMaterial::Wide(key), 1) => wide_public(key).ok_or(graviola::Error::OutOfRange)
            .and_then(|public| public.encrypt(data, label, params, &mut result).map(|v| v.len())),
        (RsaMaterial::Wide(key), 0) => key.decrypt_oaep(data, label, params, &mut result).map(|v| v.len()),
        _ => Err(graviola::Error::DecryptFailed),
    };
    match length {
        Ok(length) if length <= out_cap => {
            // SAFETY: the caller provides a disjoint, writable output buffer.
            unsafe { core::ptr::copy_nonoverlapping(result.as_ptr(), out, length); }
            // SAFETY: the caller provides a writable out_len pointer.
            unsafe { *out_len = length; }
            super::record_service("rsa-oaep");
            1
        }
        _ => 0,
    }
}

fn first_pkcs1_object(der: &[u8]) -> Option<&[u8]> {
    let (0x30, _, rest) = crate::x509::tlv(der)? else { return None };
    Some(&der[..der.len() - rest.len()])
}

/// # Safety
/// `der` must be readable for `len` bytes and must not be modified during this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_import_der(
    format: i32, der: *const u8, len: usize,
) -> *mut RsaKey {
    // SAFETY: the caller provides a valid DER input buffer.
    let Some(der) = (unsafe { super::input(der, len) }) else { return core::ptr::null_mut() };
    let der = if matches!(format, 0 | 2) {
        let Some(object) = first_pkcs1_object(der) else { return core::ptr::null_mut() };
        object
    } else { der };
    let pss = crate::rsa_pss::decode(format, der);
    let (algorithm, material) = if let Some((algorithm, pkcs1)) = pss {
        let material = match format {
            1 => OaepPublicKey::from_pkcs1_der_legacy(pkcs1).ok().map(|key| RsaMaterial::Public(Arc::new(key))),
            3 if wide_private_pkcs1(pkcs1) => WideSigningKey::from_pkcs1_der(pkcs1).ok().map(|key| RsaMaterial::Wide(Box::new(key))),
            3 => OaepPrivateKey::from_pkcs1_der_legacy(pkcs1).ok().map(|key| RsaMaterial::Private(Box::new(key))),
            _ => None,
        };
        (algorithm, material)
    } else {
        let material = match format {
            0 => OaepPublicKey::from_pkcs1_der_legacy(der).ok().map(|key| RsaMaterial::Public(Arc::new(key))),
            1 => OaepPublicKey::from_spki_der_legacy(der).ok().map(|key| RsaMaterial::Public(Arc::new(key))),
            2 if wide_private_pkcs1(der) => WideSigningKey::from_pkcs1_der(der).ok().map(|key| RsaMaterial::Wide(Box::new(key))),
            2 => OaepPrivateKey::from_pkcs1_der_legacy(der).ok().map(|key| RsaMaterial::Private(Box::new(key))),
            3 if wide_private_pkcs8(der) => WideSigningKey::from_pkcs8_der(der).ok().map(|key| RsaMaterial::Wide(Box::new(key))),
            3 => OaepPrivateKey::from_pkcs8_der_legacy(der).ok().map(|key| RsaMaterial::Private(Box::new(key))),
            _ => None,
        };
        (crate::rsa_pss::RsaAlgorithm::Rsa, material)
    };
    match material {
        Some(material) => {
            super::record_service("rsa-key");
            Box::into_raw(Box::new(RsaKey { material, algorithm, generation_charge: None }))
        },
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
    if out_len.is_null() || out.is_null() { return 0; }
    // SAFETY: the caller provides a writable out_len pointer.
    unsafe { *out_len = 0; }
    // SAFETY: the caller retains a live key handle.
    let Some(key) = (unsafe { super::shared(key) }) else { return 0 };
    let Some(mut scratch) = rsa_output_buffer(out_cap) else { return 0 };
    if let crate::rsa_pss::RsaAlgorithm::Pss { algorithm, .. } = &key.algorithm {
        let Some(cap) = key.modulus_len().checked_mul(8).and_then(|value| value.checked_add(256)) else { return 0 };
        let Some(mut pkcs1) = rsa_output_buffer(cap) else { return 0 };
        let encoded = match (&key.material, format) {
            (RsaMaterial::Public(key), 1) => key.to_pkcs1_der(&mut pkcs1).map(|value| value.len()),
            (RsaMaterial::Projected(key), 1) => key.to_pkcs1_der(&mut pkcs1).map(|value| value.len()),
            (RsaMaterial::Private(key), 1) => key.public_key().to_pkcs1_der(&mut pkcs1).map(|value| value.len()),
            (RsaMaterial::Private(key), 3) => key.to_pkcs1_der(&mut pkcs1).map(|value| value.len()),
            (RsaMaterial::Wide(key), 1) => key.try_public_key().and_then(|public| public.to_pkcs1_der(&mut pkcs1).map(|value| value.len())),
            (RsaMaterial::Wide(key), 3) => key.to_pkcs1_der(&mut pkcs1).map(|value| value.len()),
            _ => Err(graviola::Error::WrongLength),
        };
        let length = encoded.ok().and_then(|len| crate::rsa_pss::encode(algorithm, format == 3, &pkcs1[..len], &mut scratch));
        if let Some(length) = length {
            // SAFETY: output is writable and disjoint from the other buffers.
            unsafe { core::ptr::copy_nonoverlapping(scratch.as_ptr(), out, length); }
            // SAFETY: out_len is writable and disjoint.
            unsafe { *out_len = length; }
        }
        use zeroize::Zeroize;
        scratch.zeroize();
        return i32::from(length.is_some());
    }
    let encoded = match (&key.material, format) {
        (RsaMaterial::Public(key), 0) => key.to_pkcs1_der(&mut scratch).map(|value| value.len()),
        (RsaMaterial::Projected(key), 0) => key.to_pkcs1_der(&mut scratch).map(|value| value.len()),
        (RsaMaterial::Public(key), 1) => key.to_spki_der(&mut scratch).map(|value| value.len()),
        (RsaMaterial::Projected(key), 1) => key.to_spki_der(&mut scratch).map(|value| value.len()),
        (RsaMaterial::Private(key), 0) => key.public_key().to_pkcs1_der(&mut scratch).map(|value| value.len()),
        (RsaMaterial::Private(key), 1) => key.public_key().to_spki_der(&mut scratch).map(|value| value.len()),
        (RsaMaterial::Private(key), 2) => key.to_pkcs1_der(&mut scratch).map(|value| value.len()),
        (RsaMaterial::Private(key), 3) => key.to_pkcs8_der(&mut scratch).map(|value| value.len()),
        (RsaMaterial::Wide(key), 0) => key.try_public_key().and_then(|public| public.to_pkcs1_der(&mut scratch).map(|value| value.len())),
        (RsaMaterial::Wide(key), 1) => key.try_public_key().and_then(|public| public.to_spki_der(&mut scratch).map(|value| value.len())),
        (RsaMaterial::Wide(key), 2) => key.to_pkcs1_der(&mut scratch).map(|value| value.len()),
        (RsaMaterial::Wide(key), 3) => key.to_pkcs8_der(&mut scratch).map(|value| value.len()),
        _ => Err(graviola::Error::WrongLength),
    };
    let length = encoded.ok();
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

pub(crate) fn signature_digest(id: i32) -> Option<graviola::signing::rsa::SignatureDigest> {
    use graviola::signing::rsa::SignatureDigest::*;
    match id { 1 => Some(Sha256), 2 => Some(Sha384), 3 => Some(Sha512),
        4 => Some(Sha3_256), 5 => Some(Sha3_512), 8 => Some(Sha3_384), _ => None }
}

fn pss_parameters(key: &RsaKey, digest_id: i32, digest: graviola::signing::rsa::SignatureDigest)
    -> Option<(graviola::signing::rsa::PssParameters, usize)> {
    use crate::rsa_pss::{PssHash, RsaAlgorithm};
    let default_mgf = match digest_id {
        1 => PssHash::Sha256, 2 => PssHash::Sha384, 3 => PssHash::Sha512,
        4 => PssHash::Sha3_256, 5 => PssHash::Sha3_512, 8 => PssHash::Sha3_384,
        _ => return None,
    };
    let (mgf, minimum_salt) = match &key.algorithm {
        RsaAlgorithm::Rsa | RsaAlgorithm::Pss { restrictions: None, .. } => (default_mgf, 0),
        RsaAlgorithm::Pss { restrictions: Some(value), .. } => {
            if value.hash.id() != digest_id { return None; }
            (value.mgf1, value.minimum_salt)
        }
    };
    Some((graviola::signing::rsa::PssParameters { digest, mgf1_digest: mgf.mgf1() }, minimum_salt))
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
    if out.is_null() || out_len.is_null() { return 0; }
    // SAFETY: out_len is writable.
    unsafe { *out_len = 0; }
    // SAFETY: key is live and input is readable.
    let (Some(key), Some(hash)) = (unsafe { super::shared(key) }, unsafe { super::input(hash, hash_len) }) else { return 0 };
    let Some(algorithm) = signature_digest(digest) else { return 0 };
    let Some(mut result) = rsa_output_buffer(key.modulus_len()) else { return 0 };
    let signed = match (padding, salt_len) {
        (1, _) if matches!(key.algorithm, crate::rsa_pss::RsaAlgorithm::Rsa) => match &key.material {
            RsaMaterial::Private(private) => private.signing_key().sign_pkcs1_prehashed(algorithm, hash, &mut result),
            RsaMaterial::Wide(private) => private.sign_pkcs1_prehashed(algorithm, hash, &mut result),
            _ => Err(graviola::Error::WrongLength),
        },
        (6, salt) => {
            let Some((params, minimum)) = pss_parameters(key, digest, algorithm) else { return 0 };
            let Some((bits, _)) = public_parameters(key) else { return 0 };
            let Some(maximum) = ((bits as usize - 1).div_ceil(8)).checked_sub(hash.len() + 2) else { return 0 };
            let restricted = matches!(key.algorithm, crate::rsa_pss::RsaAlgorithm::Pss { restrictions: Some(_), .. });
            let requested = match salt {
                -1 => hash.len(),
                -2 if !restricted => maximum,
                -3 => maximum,
                n if n >= 0 => n as usize,
                _ => return 0,
            };
            if requested < minimum || requested > maximum { return 0; }
            match &key.material {
                RsaMaterial::Private(private) => private.signing_key().sign_pss_prehashed_with_mgf1(params, hash, PssSignSalt::Exact(requested), &mut result),
                RsaMaterial::Wide(private) => private.sign_pss_prehashed_with_mgf1(params, hash, PssSignSalt::Exact(requested), &mut result),
                _ => Err(graviola::Error::WrongLength),
            }
        }
        _ => Err(graviola::Error::WrongLength),
    };
    let length = signed.ok().map(|v| v.len()).filter(|&length| length <= out_cap);
    if let Some(length) = length {
        // SAFETY: the output buffer is writable and disjoint.
        unsafe { core::ptr::copy_nonoverlapping(result.as_ptr(), out, length); }
        // SAFETY: out_len is writable and disjoint.
        unsafe { *out_len = length; }
    }
    if length.is_some() { super::record_service("rsa-signature"); }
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
    if public_operation_guard(key) != Some(1) { return 0; }
    let Some(algorithm) = signature_digest(digest) else { return 0 };
    let Some(public) = public_key(key) else { return 0 };
    let verify = public.verifying_key();
    let result = match (padding, salt_len) {
        (1, _) if matches!(key.algorithm, crate::rsa_pss::RsaAlgorithm::Rsa) =>
            verify.verify_pkcs1_prehashed(algorithm, hash, signature),
        (6, salt) => {
            let Some((params, minimum)) = pss_parameters(key, digest, algorithm) else { return 0 };
            let mode = match salt {
                -1 if hash.len() >= minimum => PssVerifySalt::Digest,
                -2 => PssVerifySalt::AtLeast(minimum),
                -3 => {
                    let Some((bits, _)) = public_parameters(key) else { return 0 };
                    let Some(maximum) = ((bits as usize - 1).div_ceil(8)).checked_sub(hash.len() + 2) else { return 0 };
                    if maximum < minimum { return 0; }
                    PssVerifySalt::Exact(maximum)
                }
                n if n >= 0 && n as usize >= minimum => PssVerifySalt::Exact(n as usize),
                _ => return 0,
            };
            verify.verify_pss_prehashed_with_mgf1(params, hash, signature, mode)
        }
        _ => Err(graviola::Error::WrongLength),
    };
    if result.is_ok() { super::record_service("rsa-signature"); }
    i32::from(result.is_ok())
}

pub(crate) fn verify_certificate_signature(
    key: &RsaKey, digest: i32, pss: Option<crate::rsa_pss::PssRestrictions>,
    hash: &[u8], signature: &[u8],
) -> Option<bool> {
    use crate::rsa_pss::RsaAlgorithm;
    use graviola::signing::rsa::{PssParameters, PssVerifySalt};
    if public_operation_guard(key)? != 1 { return Some(false); }
    let algorithm = signature_digest(digest)?;
    let public = public_key(key)?;
    let verifier = public.verifying_key();
    let result = match pss {
        None if matches!(key.algorithm, RsaAlgorithm::Rsa) =>
            verifier.verify_pkcs1_prehashed(algorithm, hash, signature),
        None => return Some(false),
        Some(params) => {
            if let RsaAlgorithm::Pss { restrictions: Some(key_params), .. } = &key.algorithm {
                if key_params.hash != params.hash || key_params.mgf1 != params.mgf1 ||
                   params.minimum_salt < key_params.minimum_salt { return Some(false); }
            }
            verifier.verify_pss_prehashed_with_mgf1(
                PssParameters { digest: algorithm, mgf1_digest: params.mgf1.mgf1() },
                hash, signature, PssVerifySalt::Exact(params.minimum_salt))
        }
    };
    Some(result.is_ok())
}

fn public_parameters(key: &RsaKey) -> Option<(u32, Vec<u8>)> {
    let public = public_key(key)?;
    let mut der = rsa_output_buffer(key.modulus_len().checked_mul(2)?.checked_add(64)?)?;
    let der = public.to_pkcs1_der(&mut der).ok()?;
    let (0x30, sequence, []) = crate::x509::tlv(der)? else { return None };
    let (0x02, modulus, rest) = crate::x509::tlv(sequence)? else { return None };
    let (0x02, public_exponent, []) = crate::x509::tlv(rest)? else { return None };
    let first_nonzero = modulus.iter().position(|&byte| byte != 0)?;
    let modulus = &modulus[first_nonzero..];
    let bit_length = modulus.len() * 8 - modulus[0].leading_zeros() as usize;
    let start = public_exponent.iter().position(|&byte| byte != 0)?;
    let bytes = &public_exponent[start..];
    let mut exponent = Vec::new();
    exponent.try_reserve_exact(bytes.len()).ok()?;
    exponent.extend_from_slice(bytes);
    Some((u32::try_from(bit_length).ok()?, exponent))
}

// Mirror the pinned reference's separate public-operation bounds.
fn public_operation_guard(key: &RsaKey) -> Option<i32> {
    let (bits, exponent) = public_parameters(key)?;
    Some(if bits > 16384 { 2 } else if bits > 3072 && exponent.len() > 8 { 3 } else { 1 })
}

/// Return 1 for an allowed public operation, 2 for oversized modulus,
/// 3 for oversized exponent, or 0 on failure.
/// # Safety
/// The key must be a live handle for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_public_operation_guard(key: *const RsaKey) -> i32 {
    // SAFETY: the caller retains a live key handle.
    let Some(key) = (unsafe { super::shared(key) }) else { return 0 };
    public_operation_guard(key).unwrap_or(0)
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
    let Some((bit_length, bytes)) = public_parameters(key) else { return 0 };
    let mut value = 0u32;
    for byte in bytes { let Some(next) = value.checked_mul(256).and_then(|v| v.checked_add(u32::from(byte))) else { return 0 }; value = next; }
    // SAFETY: the caller provides aligned, writable, disjoint output pointers.
    unsafe { *bits = bit_length; }
    // SAFETY: the caller provides aligned, writable, disjoint output pointers.
    unsafe { *exponent = value; }
    1
}

/// # Safety
/// The key must be live. `bits` and `length` must be aligned and writable;
/// `exponent` must be writable for `cap` bytes. All outputs must be disjoint
/// from each other and the key for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_public_details_full(
    key: *const RsaKey, bits: *mut u32, exponent: *mut u8, cap: usize, length: *mut usize,
) -> i32 {
    if bits.is_null() || exponent.is_null() || length.is_null() { return 0; }
    // SAFETY: the caller retains a live key handle.
    let Some(key) = (unsafe { super::shared(key) }) else { return 0 };
    let Some((bit_length, bytes)) = public_parameters(key) else { return 0 };
    if bytes.len() > cap { return 0; }
    // SAFETY: bits is writable and disjoint.
    unsafe { *bits = bit_length; }
    // SAFETY: length is writable and disjoint.
    unsafe { *length = bytes.len(); }
    // SAFETY: exponent has capacity for the bytes and is disjoint.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), exponent, bytes.len()); }
    1
}

/// # Safety
/// `key` is live; outputs are aligned, writable, mutually disjoint and disjoint from the key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_pss_details(
    key: *const RsaKey, hash: *mut i32, mgf1_hash: *mut i32, minimum_salt: *mut usize,
) -> i32 {
    if hash.is_null() || mgf1_hash.is_null() || minimum_salt.is_null() { return -1; }
    // SAFETY: the caller retains a live key handle.
    let Some(key) = (unsafe { super::shared(key) }) else { return -1 };
    match &key.algorithm {
        crate::rsa_pss::RsaAlgorithm::Rsa => 0,
        crate::rsa_pss::RsaAlgorithm::Pss { restrictions: None, .. } => 1,
        crate::rsa_pss::RsaAlgorithm::Pss { restrictions: Some(value), .. } => {
            // SAFETY: the caller supplies aligned, writable and disjoint outputs.
            unsafe { *hash = value.hash.id(); }
            // SAFETY: the caller supplies aligned, writable and disjoint outputs.
            unsafe { *mgf1_hash = value.mgf1.id(); }
            // SAFETY: the caller supplies aligned, writable and disjoint outputs.
            unsafe { *minimum_salt = value.minimum_salt; }
            2
        }
    }
}

#[repr(C)]
pub struct RsaComponent {
    data: *const u8,
    len: usize,
}

fn der_length(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
        out.push(0x80 | (bytes.len() - first) as u8);
        out.extend_from_slice(&bytes[first..]);
    }
}

/// # Safety
/// `components` is aligned and points to two public or eight private initialized
/// records. Records and input buffers are readable and unmodified for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_import_components(
    components: *const RsaComponent, count: usize,
) -> *mut RsaKey {
    if components.is_null() || !matches!(count, 2 | 8) { return core::ptr::null_mut(); }
    // SAFETY: the caller provides exactly count initialized component records.
    let components = unsafe { core::slice::from_raw_parts(components, count) };
    let Some(cap) = components.iter().try_fold(32usize, |total, item| total.checked_add(item.len)?.checked_add(12)) else { return core::ptr::null_mut() };
    let mut body = zeroize::Zeroizing::new(Vec::new());
    if body.try_reserve_exact(cap).is_err() { return core::ptr::null_mut(); }
    if count == 8 { body.extend_from_slice(&[0x02, 0x01, 0]); }
    for component in components {
        if component.len == 0 { return core::ptr::null_mut(); }
        // SAFETY: the caller provides a readable component buffer.
        let Some(value) = (unsafe { super::input(component.data, component.len) }) else { return core::ptr::null_mut() };
        let Some(first) = value.iter().position(|&byte| byte != 0) else { return core::ptr::null_mut() };
        let value = &value[first..];
        let pad = usize::from(value[0] & 0x80 != 0);
        body.push(0x02);
        der_length(&mut body, value.len() + pad);
        if pad != 0 { body.push(0); }
        body.extend_from_slice(value);
    }
    let mut der = zeroize::Zeroizing::new(Vec::new());
    if der.try_reserve_exact(cap).is_err() { return core::ptr::null_mut(); }
    der.push(0x30);
    der_length(&mut der, body.len());
    der.extend_from_slice(&body);
    let key = if count == 2 {
        OaepPublicKey::from_pkcs1_der_legacy(&der).ok().map(|key| RsaMaterial::Public(Arc::new(key)))
    } else if wide_private_pkcs1(&der) {
        WideSigningKey::from_pkcs1_der(&der).ok().map(|key| RsaMaterial::Wide(Box::new(key)))
    } else {
        OaepPrivateKey::from_pkcs1_der_legacy(&der).ok().map(|key| RsaMaterial::Private(Box::new(key)))
    };
    key.map_or(core::ptr::null_mut(), |material| {
        super::record_service("rsa-key");
        Box::into_raw(Box::new(RsaKey { material, algorithm: crate::rsa_pss::RsaAlgorithm::Rsa, generation_charge: None }))
    })
}

/// # Safety
/// `key` is a live handle. The writable output and aligned `out_len` must be
/// disjoint from each other and the key. The caller clears private output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_export_component(
    key: *const RsaKey, index: usize, out: *mut u8, out_cap: usize, out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() { return 0; }
    // SAFETY: out_len is aligned, writable, and disjoint.
    unsafe { *out_len = 0; }
    // SAFETY: the caller retains a live key handle.
    let Some(key) = (unsafe { super::shared(key) }) else { return 0 };
    if !matches!(key.algorithm, crate::rsa_pss::RsaAlgorithm::Rsa) { return 0; }
    let Some(cap) = key.modulus_len().checked_mul(8).and_then(|value| value.checked_add(256)) else { return 0 };
    let Some(mut der) = rsa_output_buffer(cap) else { return 0 };
    let (encoded, skip) = match &key.material {
        RsaMaterial::Private(key) => (key.to_pkcs1_der(&mut der), 1),
        RsaMaterial::Public(key) if index < 2 => (key.to_pkcs1_der(&mut der), 0),
        RsaMaterial::Projected(key) if index < 2 => (key.to_pkcs1_der(&mut der), 0),
        RsaMaterial::Wide(key) => (key.to_pkcs1_der(&mut der), 1),
        _ => return 0,
    };
    let Ok(encoded) = encoded else { return 0 };
    if index >= 8 { return 0; }
    let Some((0x30, mut rest, [])) = crate::x509::tlv(encoded) else { return 0 };
    for _ in 0..index + skip {
        let Some((0x02, _, next)) = crate::x509::tlv(rest) else { return 0 };
        rest = next;
    }
    let Some((0x02, integer, _)) = crate::x509::tlv(rest) else { return 0 };
    let Some(start) = integer.iter().position(|&byte| byte != 0) else { return 0 };
    let value = &integer[start..];
    if value.len() > out_cap { return 0; }
    // SAFETY: the caller supplies disjoint writable output.
    unsafe { core::ptr::copy_nonoverlapping(value.as_ptr(), out, value.len()); }
    // SAFETY: out_len is aligned, writable, and disjoint.
    unsafe { *out_len = value.len(); }
    1
}

#[cfg(test)]
mod component_tests {
    use super::{RsaComponent, gshim_rsa_export_component, gshim_rsa_free,
                gshim_rsa_import_components, gshim_rsa_import_der, gshim_rsa_public_only};

    #[test]
    fn rsa_output_rejects_empty_and_unrepresentable_allocations() {
        assert!(super::rsa_output_buffer(0).is_none());
        assert!(super::rsa_output_buffer(usize::MAX).is_none());
        assert_eq!(super::rsa_output_buffer(257).unwrap().as_slice(), &[0; 257]);
    }

    #[test]
    fn generation_cost_covers_supported_widths_with_checked_arithmetic() {
        assert!(super::generation_cost(2047).is_none());
        assert!(super::generation_cost(u32::MAX).is_none());
        let mut previous = 0;
        for bits in [2048, 8192, 8193, i32::MAX as u32] {
            let (peak, private, public) = super::generation_cost(bits).unwrap();
            assert!(peak >= private.checked_add(public).unwrap());
            assert!(peak >= super::projection_cost(bits, public).unwrap());
            assert!(peak >= previous);
            previous = peak;
        }
    }

    #[test]
    fn generated_job_transfers_and_releases_reservations() {
        let key = super::gshim_rsa_generate(2048, 65537, 0, 0, 0, -1);
        assert!(!key.is_null());
        // SAFETY: key remains live and exclusively owned by this test.
        let charge = unsafe { &*key }.generation_charge.as_ref().unwrap();
        let (peak, private, public) = {
            let charge = charge.lock().unwrap();
            (charge.reservation.amount(), charge.private_bytes, charge.public_bytes)
        };
        // SAFETY: the source handle remains live.
        let projected = unsafe { super::gshim_rsa_public_only(key) };
        assert!(!projected.is_null());
        assert_eq!(charge.lock().unwrap().reservation.amount(), peak - public);
        // SAFETY: projected remains independently owned and live.
        let public_charge = unsafe { &*projected }.generation_charge.as_ref().unwrap();
        assert_eq!(public_charge.lock().unwrap().reservation.amount(), public);
        // SAFETY: both handles are live; finish does not release a handle.
        unsafe { super::gshim_rsa_generation_finish(key); }
        assert_eq!(charge.lock().unwrap().reservation.amount(), private);
        // SAFETY: key remains live; repeat projection obtains its own temporary reservation.
        let second = unsafe { super::gshim_rsa_public_only(key) };
        assert!(!second.is_null());
        let second_charge = unsafe { &*second }.generation_charge.as_ref().unwrap();
        assert_eq!(second_charge.lock().unwrap().reservation.amount(), public);
        unsafe { super::gshim_rsa_free(second); }
        unsafe { super::gshim_rsa_free(key); }
        assert_eq!(public_charge.lock().unwrap().reservation.amount(), public);
        unsafe { super::gshim_rsa_free(projected); }
    }

    #[test]
    fn component_roundtrip_and_inconsistent_private_rejected() {
        let fixture = include_bytes!("../../tests/fixtures/oaep-rsa-private.der");
        // SAFETY: fixture is a readable, immutable buffer.
        let key = unsafe { gshim_rsa_import_der(2, fixture.as_ptr(), fixture.len()) };
        assert!(!key.is_null());
        let mut values = vec![vec![0u8; 1025]; 8];
        for (index, value) in values.iter_mut().enumerate() {
            let mut length = 0;
            // SAFETY: the handle and disjoint outputs are valid.
            assert_eq!(unsafe { gshim_rsa_export_component(key, index, value.as_mut_ptr(), value.len(), &mut length) }, 1);
            value.truncate(length);
        }
        let parts: Vec<RsaComponent> = values.iter().map(|value| RsaComponent {
            data: value.as_ptr(), len: value.len(),
        }).collect();
        // SAFETY: records and all buffers remain live and immutable.
        let imported = unsafe { gshim_rsa_import_components(parts.as_ptr(), parts.len()) };
        assert!(!imported.is_null());
        // SAFETY: imported is a live key.
        let public = unsafe { gshim_rsa_public_only(imported) };
        assert!(!public.is_null());
        let mut out = [0xa5; 1025];
        let mut length = 1;
        // SAFETY: the handle and disjoint outputs are valid.
        assert_eq!(unsafe { gshim_rsa_export_component(public, 2, out.as_mut_ptr(), out.len(), &mut length) }, 0);
        assert_eq!(length, 0);
        assert_eq!(out, [0xa5; 1025]);
        // SAFETY: all three handles are owned independently and released once.
        unsafe { gshim_rsa_free(public); }
        // SAFETY: imported is separately owned and released once.
        unsafe { gshim_rsa_free(imported); }
        // SAFETY: key is separately owned and released once.
        unsafe { gshim_rsa_free(key); }
        values[7][0] ^= 1;
        let parts: Vec<RsaComponent> = values.iter().map(|value| RsaComponent {
            data: value.as_ptr(), len: value.len(),
        }).collect();
        // SAFETY: records and all buffers remain live and immutable.
        let invalid = unsafe { gshim_rsa_import_components(parts.as_ptr(), parts.len()) };
        assert!(invalid.is_null());
        use zeroize::Zeroize;
        values.zeroize();
    }
}

/// # Safety
/// `key` must be live; input is readable, and output buffers must be writable,
/// aligned where required, and disjoint from each other and the input.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_pkcs1_message(
    key: *const RsaKey, operation: i32, data: *const u8, data_len: usize,
    out: *mut u8, out_cap: usize, out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() { return 0; }
    // SAFETY: out_len is writable and aligned.
    unsafe { *out_len = 0; }
    // SAFETY: the key is live and input buffer readable.
    let (Some(key), Some(data)) = (unsafe { super::shared(key) }, unsafe { super::input(data, data_len) }) else { return 0 };
    if !matches!(key.algorithm, crate::rsa_pss::RsaAlgorithm::Rsa) { return 0; }
    if operation == 2 && public_operation_guard(key) != Some(1) { return 0; }
    let Some(mut result) = rsa_output_buffer(key.modulus_len()) else { return 0 };
    let signed = match (&key.material, operation) {
        (RsaMaterial::Private(key), 1) => key.signing_key().sign_pkcs1_message(data, &mut result).map(|value| value.len()),
        (RsaMaterial::Public(key), 2) => key.verifying_key().recover_pkcs1_message(data, &mut result).map(|value| value.len()),
        (RsaMaterial::Projected(key), 2) => key.verifying_key().recover_pkcs1_message(data, &mut result).map(|value| value.len()),
        (RsaMaterial::Private(key), 2) => key.public_key().verifying_key().recover_pkcs1_message(data, &mut result).map(|value| value.len()),
        (RsaMaterial::Wide(key), 1) => key.sign_pkcs1_message(data, &mut result).map(|value| value.len()),
        (RsaMaterial::Wide(key), 2) => wide_public(key).ok_or(graviola::Error::OutOfRange)
            .and_then(|public| public.verifying_key().recover_pkcs1_message(data, &mut result).map(|value| value.len())),
        _ => Err(graviola::Error::BadSignature),
    };
    let length = signed.ok().filter(|&length| length <= out_cap);
    if let Some(length) = length {
        // SAFETY: the output is writable and disjoint.
        unsafe { core::ptr::copy_nonoverlapping(result.as_ptr(), out, length); }
        // SAFETY: out_len is writable, aligned, and disjoint.
        unsafe { *out_len = length; }
    }
    if length.is_some() { super::record_service("rsa-signature"); }
    i32::from(length.is_some())
}

fn raw_input_in_range(key: &RsaKey, input: &[u8]) -> Option<bool> {
    use subtle::{Choice, ConstantTimeEq, ConstantTimeLess};
    let public = public_key(key)?;
    let width = key.modulus_len();
    let mut der = rsa_output_buffer(width.checked_mul(2)?.checked_add(64)?)?;
    let der = public.to_pkcs1_der(&mut der).ok()?;
    let (0x30, sequence, []) = crate::x509::tlv(der)? else { return None };
    let (0x02, modulus, _) = crate::x509::tlv(sequence)? else { return None };
    let modulus = modulus.strip_prefix(&[0]).unwrap_or(modulus);
    if modulus.len() != width || input.len() > width { return None; }
    let offset = width - input.len();
    let mut equal = Choice::from(1);
    let mut less = Choice::from(0);
    for (i, &right) in modulus.iter().enumerate() {
        let left = if i < offset { 0 } else { input[i - offset] };
        less |= equal & left.ct_lt(&right);
        equal &= left.ct_eq(&right);
    }
    Some(bool::from(less))
}

/// Apply unpadded RSA using the experimental owned provider. Returns 2 for an
/// input at or above the modulus, 1 on success, and 0 for other failures.
/// # Safety
/// The key and disjoint input/output buffers must be valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_raw(
    key: *const RsaKey, private: i32, data: *const u8, data_len: usize,
    out: *mut u8, out_cap: usize, out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_len.is_null() { return 0; }
    // SAFETY: out_len is writable and aligned.
    unsafe { *out_len = 0; }
    // SAFETY: the key and input are valid for the call.
    let (Some(key), Some(data)) = (unsafe { super::shared(key) }, unsafe { super::input(data, data_len) }) else { return 0 };
    if !matches!(key.algorithm, crate::rsa_pss::RsaAlgorithm::Rsa) { return 0; }
    let width = key.modulus_len();
    if data.len() > width || out_cap < width || (private == 0 && public_operation_guard(key) != Some(1)) { return 0; }
    match raw_input_in_range(key, data) {
        Some(true) => {},
        Some(false) => return 2,
        None => return 0,
    }
    let Some(mut result) = rsa_output_buffer(width) else { return 0 };
    let value = match (&key.material, private) {
        (RsaMaterial::Private(key), 1) => key.raw_private(data, &mut result).map(|v| v.len()),
        (RsaMaterial::Wide(key), 1) => key.raw_private(data, &mut result).map(|v| v.len()),
        (_, 0) => public_key(key).ok_or(graviola::Error::WrongLength)
            .and_then(|public| public.raw_public(data, &mut result).map(|v| v.len())),
        _ => Err(graviola::Error::WrongLength),
    };
    match value {
        Ok(length) => {
            // SAFETY: the output is writable and disjoint from the source.
            unsafe { core::ptr::copy_nonoverlapping(result.as_ptr(), out, length); }
            // SAFETY: out_len is writable and disjoint from the output.
            unsafe { *out_len = length; }
            1
        }
        Err(_) => 0,
    }
}

/// # Safety
/// `left` and `right` are live handles retained for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_rsa_public_equals(left: *const RsaKey, right: *const RsaKey) -> i32 {
    // SAFETY: the caller retains both live handles.
    let (Some(left), Some(right)) = (unsafe { super::shared(left) }, unsafe { super::shared(right) }) else { return 0 };
    if matches!(left.algorithm, crate::rsa_pss::RsaAlgorithm::Rsa) !=
       matches!(right.algorithm, crate::rsa_pss::RsaAlgorithm::Rsa) { return 0; }
    let Some(left_public) = public_key(left) else { return 0 };
    let Some(right_public) = public_key(right) else { return 0 };
    let Some(mut left_der) = left.modulus_len().checked_mul(2).and_then(|n| n.checked_add(64)).and_then(rsa_output_buffer) else { return 0 };
    let Some(mut right_der) = right.modulus_len().checked_mul(2).and_then(|n| n.checked_add(64)).and_then(rsa_output_buffer) else { return 0 };
    let (Ok(left_der), Ok(right_der)) = (left_public.to_pkcs1_der(&mut left_der), right_public.to_pkcs1_der(&mut right_der)) else { return 0 };
    i32::from(left_der == right_der)
}
