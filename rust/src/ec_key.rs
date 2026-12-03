//! Owned NIST EC key generation and operations using Graviola.
#[cfg(test)]
use graviola::hashing::Sha512;
use graviola::hashing::{Sha256, Sha384};
use graviola::key_agreement::{p256, p384};
use graviola::signing::ecdsa::{P256, P384, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

pub enum EcKey {
    P256(SigningKey<P256>),
    P384(SigningKey<P384>),
    P256Public(p256::PublicKey),
    P384Public(p384::PublicKey),
}

impl EcKey {
    fn generate(curve: u32) -> Option<Self> {
        match curve {
            256 => SigningKey::<P256>::generate().ok().map(Self::P256),
            384 => SigningKey::<P384>::generate().ok().map(Self::P384),
            _ => None,
        }
    }

    fn import_private(curve: u32, kind: u32, der: &[u8]) -> Option<Self> {
        match (curve, kind) {
            (256, 0) => SigningKey::<P256>::from_pkcs8_der(der).ok().map(Self::P256),
            (384, 0) => SigningKey::<P384>::from_pkcs8_der(der).ok().map(Self::P384),
            (256, 1) => SigningKey::<P256>::from_sec1_der(der).ok().map(Self::P256),
            (384, 1) => SigningKey::<P384>::from_sec1_der(der).ok().map(Self::P384),
            _ => None,
        }
    }

    fn import_scalar(curve: u32, scalar: &[u8]) -> Option<Self> {
        match curve {
            256 => p256::StaticPrivateKey::from_bytes(scalar)
                .ok()
                .map(|private_key| Self::P256(SigningKey { private_key })),
            384 => p384::StaticPrivateKey::from_bytes(scalar)
                .ok()
                .map(|private_key| Self::P384(SigningKey { private_key })),
            _ => None,
        }
    }

    fn scalar(&self) -> Option<Zeroizing<Vec<u8>>> {
        match self {
            Self::P256(key) => {
                let scalar = Zeroizing::new(key.private_key.as_bytes());
                Some(Zeroizing::new(scalar.to_vec()))
            }
            Self::P384(key) => {
                let scalar = Zeroizing::new(key.private_key.as_bytes());
                Some(Zeroizing::new(scalar.to_vec()))
            }
            _ => None,
        }
    }

    fn import_public(curve: u32, point: &[u8]) -> Option<Self> {
        match curve {
            256 => p256::PublicKey::from_x962_uncompressed(point)
                .ok()
                .map(Self::P256Public),
            384 => p384::PublicKey::from_x962_uncompressed(point)
                .ok()
                .map(Self::P384Public),
            _ => None,
        }
    }

    fn curve(&self) -> u32 {
        match self {
            Self::P256(_) | Self::P256Public(_) => 256,
            Self::P384(_) | Self::P384Public(_) => 384,
        }
    }

    fn export(&self, kind: u32) -> Option<Zeroizing<Vec<u8>>> {
        if matches!(self, Self::P256Public(_) | Self::P384Public(_)) {
            if kind != 2 {
                return None;
            }
            let prefix: &[u8] = match self {
                Self::P256Public(_) => &[
                    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
                    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
                ],
                Self::P384Public(_) => &[
                    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
                    0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
                ],
                _ => unreachable!(),
            };
            let mut encoded = Zeroizing::new(prefix.to_vec());
            encoded.extend_from_slice(&self.public());
            return Some(encoded);
        }
        let mut buf = Zeroizing::new([0u8; 512]);
        let used = match (self, kind) {
            (Self::P256(k), 0) => k.to_pkcs8_der(&mut *buf).ok()?,
            (Self::P384(k), 0) => k.to_pkcs8_der(&mut *buf).ok()?,
            (Self::P256(k), 1) => k.to_sec1_der(&mut *buf).ok()?,
            (Self::P384(k), 1) => k.to_sec1_der(&mut *buf).ok()?,
            (Self::P256(k), 2) => k.to_spki_der(&mut *buf).ok()?,
            (Self::P384(k), 2) => k.to_spki_der(&mut *buf).ok()?,
            _ => return None,
        };
        Some(Zeroizing::new(used.to_vec()))
    }

    fn public(&self) -> Vec<u8> {
        match self {
            Self::P256(k) => k.private_key.public_key_uncompressed().to_vec(),
            Self::P384(k) => k.private_key.public_key_uncompressed().to_vec(),
            Self::P256Public(k) => k.as_bytes_uncompressed().to_vec(),
            Self::P384Public(k) => k.as_bytes_uncompressed().to_vec(),
        }
    }

    fn derive(&self, peer: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let secret = match self {
            Self::P256(k) => k
                .private_key
                .diffie_hellman(&p256::PublicKey::from_x962_uncompressed(peer).ok()?)
                .ok()?
                .0
                .to_vec(),
            Self::P384(k) => k
                .private_key
                .diffie_hellman(&p384::PublicKey::from_x962_uncompressed(peer).ok()?)
                .ok()?
                .0
                .to_vec(),
            Self::P256Public(_) | Self::P384Public(_) => return None,
        };
        Some(Zeroizing::new(secret))
    }

    fn encapsulate(&self) -> Option<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let ephemeral = Self::generate(self.curve())?;
        let ciphertext = ephemeral.public();
        let recipient = self.public();
        let dh = ephemeral.derive(&recipient)?;
        let id = if self.curve() == 256 { 0x0010 } else { 0x0011 };
        let secret = crate::hpke::extract_and_expand(id, &dh, &ciphertext, &recipient)?;
        Some((ciphertext, secret))
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let dh = self.derive(ciphertext)?;
        let id = if self.curve() == 256 { 0x0010 } else { 0x0011 };
        crate::hpke::extract_and_expand(id, &dh, ciphertext, &self.public())
    }

    fn sign_prehashed(&self, digest: &[u8], out: &mut [u8]) -> Option<usize> {
        match self {
            Self::P256(key) => key
                .sign_prehashed_asn1::<Sha256>(digest, out)
                .ok()
                .map(|s| s.len()),
            Self::P384(key) => key
                .sign_prehashed_asn1::<Sha384>(digest, out)
                .ok()
                .map(|s| s.len()),
            Self::P256Public(_) | Self::P384Public(_) => None,
        }
    }

    fn verify_prehashed(&self, digest: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::P256(_) | Self::P256Public(_) => {
                VerifyingKey::<P256>::from_x962_uncompressed(&self.public())
                    .and_then(|key| key.verify_prehashed_asn1(digest, signature))
                    .is_ok()
            }
            Self::P384(_) | Self::P384Public(_) => {
                VerifyingKey::<P384>::from_x962_uncompressed(&self.public())
                    .and_then(|key| key.verify_prehashed_asn1(digest, signature))
                    .is_ok()
            }
        }
    }

    #[cfg(test)]
    fn sign(&self, digest: u32, message: &[u8], out: &mut [u8]) -> Option<usize> {
        macro_rules! run {
            ($k:expr) => {
                match digest {
                    256 => $k.sign_asn1::<Sha256>(&[message], out).ok()?.len(),
                    384 => $k.sign_asn1::<Sha384>(&[message], out).ok()?.len(),
                    512 => $k.sign_asn1::<Sha512>(&[message], out).ok()?.len(),
                    _ => return None,
                }
            };
        }
        Some(match self {
            Self::P256(k) => run!(k),
            Self::P384(k) => run!(k),
            Self::P256Public(_) | Self::P384Public(_) => return None,
        })
    }
}

/// # Safety
/// Returns an owned key handle, or null for an unsupported curve or RNG failure.
#[unsafe(no_mangle)]
pub extern "C" fn gshim_ec_generate(curve: u32) -> *mut EcKey {
    let Some(key) = EcKey::generate(curve) else {
        return core::ptr::null_mut();
    };
    crate::record_service("ec-generate");
    Box::into_raw(Box::new(key))
}

/// # Safety
/// `bytes` is readable for `len` bytes and contains a PKCS#8 or SEC1 key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ec_import_private(
    curve: u32,
    kind: u32,
    bytes: *const u8,
    len: usize,
) -> *mut EcKey {
    // SAFETY: the caller provides a readable input.
    let Some(bytes) = (unsafe { crate::input(bytes, len) }) else {
        return core::ptr::null_mut();
    };
    EcKey::import_private(curve, kind, bytes)
        .map_or(core::ptr::null_mut(), |key| Box::into_raw(Box::new(key)))
}

/// # Safety
/// `bytes` is readable for `len` bytes and contains an EC private scalar.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ec_import_scalar(
    curve: u32,
    bytes: *const u8,
    len: usize,
) -> *mut EcKey {
    // SAFETY: the caller provides a readable input.
    let Some(bytes) = (unsafe { crate::input(bytes, len) }) else {
        return core::ptr::null_mut();
    };
    EcKey::import_scalar(curve, bytes)
        .map_or(core::ptr::null_mut(), |key| Box::into_raw(Box::new(key)))
}

/// # Safety
/// `key` is null or a live handle and `out` is null or writable and disjoint for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ec_export_scalar(
    key: *const EcKey,
    out: *mut u8,
    len: usize,
) -> usize {
    // SAFETY: the caller supplies a live handle or null.
    let Some(key) = (unsafe { crate::shared(key) }) else {
        return 0;
    };
    let Some(scalar) = key.scalar() else { return 0 };
    if out.is_null() {
        return scalar.len();
    }
    // SAFETY: the caller supplies a writable, disjoint output buffer.
    let Some(out) = (unsafe { crate::output(out, len) }) else {
        return 0;
    };
    if out.len() < scalar.len() {
        return 0;
    }
    out[..scalar.len()].copy_from_slice(&scalar);
    scalar.len()
}

/// # Safety
/// `key` is null or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ec_curve(key: *const EcKey) -> u32 {
    // SAFETY: the caller supplies a live handle or null.
    (unsafe { crate::shared(key) }).map_or(0, EcKey::curve)
}

/// # Safety
/// `bytes` is readable for `len` bytes and contains an uncompressed point.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ec_import_public(
    curve: u32,
    bytes: *const u8,
    len: usize,
) -> *mut EcKey {
    // SAFETY: the caller provides a readable input.
    let Some(bytes) = (unsafe { crate::input(bytes, len) }) else {
        return core::ptr::null_mut();
    };
    EcKey::import_public(curve, bytes)
        .map_or(core::ptr::null_mut(), |key| Box::into_raw(Box::new(key)))
}

/// # Safety
/// `key` is null or a live EC key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ec_public_only(key: *const EcKey) -> *mut EcKey {
    // SAFETY: the caller supplies a live handle or null.
    let Some(key) = (unsafe { crate::shared(key) }) else {
        return core::ptr::null_mut();
    };
    EcKey::import_public(key.curve(), &key.public())
        .map_or(core::ptr::null_mut(), |key| Box::into_raw(Box::new(key)))
}

/// # Safety
/// `key` is null or a live EC key, and `out` is null or writable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ec_export(
    key: *const EcKey,
    kind: u32,
    out: *mut u8,
    len: usize,
) -> usize {
    // SAFETY: the caller supplies a live handle or null.
    let Some(key) = (unsafe { crate::shared(key) }) else {
        return 0;
    };
    let Some(data) = key.export(kind) else {
        return 0;
    };
    if out.is_null() {
        return data.len();
    }
    // SAFETY: the caller supplies a writable, disjoint output buffer.
    let Some(out) = (unsafe { crate::output(out, len) }) else {
        return 0;
    };
    if out.len() < data.len() {
        return 0;
    }
    out[..data.len()].copy_from_slice(&data);
    data.len()
}

/// # Safety
/// `key` is null or a live EC key, and `out` is null or writable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ec_public(key: *const EcKey, out: *mut u8, len: usize) -> usize {
    // SAFETY: the caller supplies a live handle or null.
    let Some(key) = (unsafe { crate::shared(key) }) else {
        return 0;
    };
    let data = key.public();
    if out.is_null() {
        return data.len();
    }
    // SAFETY: the caller supplies a writable, disjoint output buffer.
    let Some(out) = (unsafe { crate::output(out, len) }) else {
        return 0;
    };
    if out.len() < data.len() {
        return 0;
    }
    out[..data.len()].copy_from_slice(&data);
    data.len()
}

/// # Safety
/// `key` is live; `peer` is readable for `peer_len` bytes; `out` is writable for `out_len` bytes and disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ec_derive(
    key: *const EcKey,
    peer: *const u8,
    peer_len: usize,
    out: *mut u8,
    out_len: usize,
) -> usize {
    // SAFETY: the caller supplies a live handle or null.
    let Some(key) = (unsafe { crate::shared(key) }) else {
        return 0;
    };
    // SAFETY: the caller supplies a readable input buffer.
    let Some(peer) = (unsafe { crate::input(peer, peer_len) }) else {
        return 0;
    };
    let Some(secret) = key.derive(peer) else {
        return 0;
    };
    // SAFETY: the caller supplies a writable, disjoint output buffer.
    let Some(out) = (unsafe { crate::output(out, out_len) }) else {
        return 0;
    };
    if out.len() < secret.len() {
        return 0;
    }
    out[..secret.len()].copy_from_slice(&secret);
    crate::record_service("ec-derive");
    secret.len()
}

/// # Safety
/// `key` is live, `digest` is readable for `len` bytes, and `out` is disjoint and writable for `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ec_sign_digest(
    key: *const EcKey,
    digest: *const u8,
    len: usize,
    out: *mut u8,
    out_len: usize,
) -> usize {
    // SAFETY: the caller supplies a live handle or null.
    let Some(key) = (unsafe { crate::shared(key) }) else {
        return 0;
    };
    // SAFETY: the caller supplies a readable input buffer.
    let Some(digest) = (unsafe { crate::input(digest, len) }) else {
        return 0;
    };
    // SAFETY: the caller supplies a writable, disjoint output buffer.
    let Some(out) = (unsafe { crate::output(out, out_len) }) else {
        return 0;
    };
    let Some(len) = key.sign_prehashed(digest, out) else {
        return 0;
    };
    crate::record_service("ec-sign-digest");
    len
}

/// # Safety
/// `key` is live; `digest` and `signature` are readable for their respective lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ec_verify_digest(
    key: *const EcKey,
    digest: *const u8,
    len: usize,
    signature: *const u8,
    signature_len: usize,
) -> bool {
    // SAFETY: the caller supplies a live handle or null.
    let Some(key) = (unsafe { crate::shared(key) }) else {
        return false;
    };
    // SAFETY: the caller supplies a readable input buffer.
    let Some(digest) = (unsafe { crate::input(digest, len) }) else {
        return false;
    };
    // SAFETY: the caller supplies a readable input buffer.
    let Some(signature) = (unsafe { crate::input(signature, signature_len) }) else {
        return false;
    };
    crate::record_service("ec-verify-digest");
    key.verify_prehashed(digest, signature)
}

/// # Safety
/// `key` is live; outputs are writable, disjoint, and have their supplied capacities.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ec_encapsulate(
    key: *const EcKey,
    ciphertext: *mut u8,
    ciphertext_len: usize,
    secret: *mut u8,
    secret_len: usize,
) -> bool {
    // SAFETY: the caller supplies a live handle or null.
    let Some(key) = (unsafe { crate::shared(key) }) else {
        return false;
    };
    let Some((enc, shared)) = key.encapsulate() else {
        return false;
    };
    if ciphertext_len != enc.len() || secret_len != shared.len() {
        return false;
    }
    // SAFETY: the caller provides a writable disjoint output buffer.
    let Some(ciphertext) = (unsafe { crate::output(ciphertext, ciphertext_len) }) else {
        return false;
    };
    // SAFETY: the caller provides a writable disjoint output buffer.
    let Some(secret) = (unsafe { crate::output(secret, secret_len) }) else {
        return false;
    };
    ciphertext.copy_from_slice(&enc);
    secret.copy_from_slice(&shared);
    crate::record_service("ec-kem-encapsulate");
    true
}

/// # Safety
/// `key` is live, ciphertext is readable, and secret is writable and disjoint for their lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ec_decapsulate(
    key: *const EcKey,
    ciphertext: *const u8,
    ciphertext_len: usize,
    secret: *mut u8,
    secret_len: usize,
) -> bool {
    // SAFETY: the caller supplies a live handle or null.
    let Some(key) = (unsafe { crate::shared(key) }) else {
        return false;
    };
    // SAFETY: the caller provides a readable input buffer.
    let Some(ciphertext) = (unsafe { crate::input(ciphertext, ciphertext_len) }) else {
        return false;
    };
    let Some(shared) = key.decapsulate(ciphertext) else {
        return false;
    };
    if secret_len != shared.len() {
        return false;
    }
    // SAFETY: the caller provides a writable disjoint output buffer.
    let Some(secret) = (unsafe { crate::output(secret, secret_len) }) else {
        return false;
    };
    secret.copy_from_slice(&shared);
    crate::record_service("ec-kem-decapsulate");
    true
}

/// # Safety
/// `key` is null or an unreleased EC key handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_ec_free(key: *mut EcKey) {
    // SAFETY: ownership transfers from the caller.
    unsafe { crate::release(key) };
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generated_keys_encode_sign_and_derive() {
        for curve in [256, 384] {
            let a = EcKey::generate(curve).unwrap();
            let b = EcKey::generate(curve).unwrap();
            let public = EcKey::import_public(curve, &a.public()).unwrap();
            let scalar = a.scalar().unwrap();
            assert_eq!(
                EcKey::import_scalar(curve, &scalar).unwrap().public(),
                a.public()
            );
            assert!(EcKey::import_scalar(curve, &[0; 48]).is_none());
            assert!(public.scalar().is_none());
            assert_eq!(&*public.export(2).unwrap(), &*a.export(2).unwrap());
            assert!(public.export(0).is_none());
            assert!(public.derive(&b.public()).is_none());
            let (ciphertext, shared) = public.encapsulate().unwrap();
            assert_eq!(&*shared, &*a.decapsulate(&ciphertext).unwrap());
            assert!(public.decapsulate(&ciphertext).is_none());
            assert!(a.decapsulate(&ciphertext[..ciphertext.len() - 1]).is_none());
            for kind in [0, 1] {
                let imported =
                    EcKey::import_private(curve, kind, &a.export(kind).unwrap()).unwrap();
                assert_eq!(a.public(), imported.public());
            }
            assert_eq!(
                &*a.derive(&b.public()).unwrap(),
                &*b.derive(&a.public()).unwrap()
            );
            assert!(a.derive(&[0; 65]).is_none());
            for kind in 0..=2 {
                assert!(!a.export(kind).unwrap().is_empty());
            }
            let mut signature = [0; 160];
            let len = a.sign(256, b"message", &mut signature).unwrap();
            match &a {
                EcKey::P256(_) => VerifyingKey::<P256>::from_x962_uncompressed(&a.public())
                    .unwrap()
                    .verify_asn1::<Sha256>(&[b"message"], &signature[..len])
                    .unwrap(),
                EcKey::P384(_) => VerifyingKey::<P384>::from_x962_uncompressed(&a.public())
                    .unwrap()
                    .verify_asn1::<Sha256>(&[b"message"], &signature[..len])
                    .unwrap(),
                _ => unreachable!(),
            }
        }
        assert!(EcKey::generate(521).is_none());
    }
    #[test]
    fn ffi_rejects_bad_keys_and_buffers() {
        // SAFETY: all buffers and handles remain live and disjoint throughout the test.
        unsafe {
            assert!(gshim_ec_generate(521).is_null());
            let a = gshim_ec_generate(256);
            let b = gshim_ec_generate(256);
            assert!(!a.is_null() && !b.is_null());
            let public_len = gshim_ec_public(b, std::ptr::null_mut(), 0);
            assert_eq!(public_len, 65);
            let mut public = vec![0; public_len];
            assert_eq!(gshim_ec_public(b, public.as_mut_ptr(), public.len() - 1), 0);
            assert_eq!(
                gshim_ec_public(b, public.as_mut_ptr(), public.len()),
                public_len
            );
            let mut secret = [0; 32];
            assert_eq!(
                gshim_ec_derive(
                    a,
                    public.as_ptr(),
                    public.len(),
                    secret.as_mut_ptr(),
                    secret.len()
                ),
                32
            );
            public[0] = 0;
            assert_eq!(
                gshim_ec_derive(
                    a,
                    public.as_ptr(),
                    public.len(),
                    secret.as_mut_ptr(),
                    secret.len()
                ),
                0
            );
            let mut sig = [0; 160];
            assert_eq!(
                gshim_ec_sign_digest(a, std::ptr::null(), 0, sig.as_mut_ptr(), sig.len()),
                0
            );
            let digest = [7u8; 32];
            let sig_len = gshim_ec_sign_digest(
                a,
                digest.as_ptr(),
                digest.len(),
                sig.as_mut_ptr(),
                sig.len(),
            );
            assert!(gshim_ec_verify_digest(
                a,
                digest.as_ptr(),
                digest.len(),
                sig.as_ptr(),
                sig_len
            ));
            assert!(!gshim_ec_verify_digest(
                b,
                digest.as_ptr(),
                digest.len(),
                sig.as_ptr(),
                sig_len
            ));
            gshim_ec_free(a);
            gshim_ec_free(b);
        }
    }

    #[test]
    #[ignore = "requires stock Node 26.14.0 via NODE_REFERENCE"]
    fn generated_keys_interoperate_with_reference_node() {
        let node = std::env::var_os("NODE_REFERENCE").expect("NODE_REFERENCE is required");
        struct ChildGuard(Option<std::process::Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                if let Some(child) = self.0.as_mut() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }

        let hex = |bytes: &[u8]| bytes.iter().map(|v| format!("{v:02x}")).collect::<String>();
        let js = r#"const c=require('crypto'); const [pkcs8,sec1,spki,signature,curve,algorithm,ownedKem]=require('fs').readFileSync(0,'utf8').split('\n'); const der=x=>Buffer.from(x,'hex'); const priv=c.createPrivateKey({key:der(pkcs8),format:'der',type:'pkcs8'}); const sec=c.createPrivateKey({key:der(sec1),format:'der',type:'sec1'}); const pub=c.createPublicKey({key:der(spki),format:'der',type:'spki'}); if(!c.verify(algorithm,Buffer.from('message'),pub,der(signature)))throw Error('signature'); const verifier=c.createVerify(algorithm);verifier.update('mes');verifier.update('sage');if(!verifier.verify(pub,der(signature)))throw Error('stream signature'); if(c.verify(algorithm,Buffer.from('bad'),pub,der(signature)))throw Error('accepted bad message'); if(!c.createPublicKey(sec).export({format:'der',type:'spki'}).equals(c.createPublicKey(priv).export({format:'der',type:'spki'})))throw Error('sec1'); const peer=c.generateKeyPairSync('ec',{namedCurve:curve}); const jwk=peer.publicKey.export({format:'jwk'}); const point=Buffer.concat([Buffer.from([4]),Buffer.from(jwk.x,'base64url'),Buffer.from(jwk.y,'base64url')]); const secret=c.diffieHellman({privateKey:peer.privateKey,publicKey:pub}); console.log(point.toString('hex'));console.log(secret.toString('hex'));const signer=c.createSign(algorithm);signer.update('mes');signer.update('sage');console.log(signer.sign(priv).toString('hex'));console.log(c.sign(algorithm,Buffer.from('message'),priv).toString('hex'));console.log(c.decapsulate(priv,der(ownedKem)).toString('hex'));const kem=c.encapsulate(pub);console.log(kem.ciphertext.toString('hex'));console.log(kem.sharedKey.toString('hex'));"#;
        for (curve, name) in [(256, "prime256v1"), (384, "secp384r1")] {
            let key = EcKey::generate(curve).unwrap();
            for algorithm in ["sha256", "sha384", "sha512"] {
                let (owned_kem, owned_secret) = key.encapsulate().unwrap();
                let mut signature = [0; 160];
                let digest = match algorithm {
                    "sha256" => <sha2::Sha256 as sha2::Digest>::digest(b"message").to_vec(),
                    "sha384" => <sha2::Sha384 as sha2::Digest>::digest(b"message").to_vec(),
                    _ => <sha2::Sha512 as sha2::Digest>::digest(b"message").to_vec(),
                };
                let len = key.sign_prehashed(&digest, &mut signature).unwrap();
                assert!(key.verify_prehashed(&digest, &signature[..len]));
                let public = EcKey::import_public(curve, &key.public()).unwrap();
                assert!(public.verify_prehashed(&digest, &signature[..len]));
                assert!(public.sign_prehashed(&digest, &mut [0; 160]).is_none());
                assert!(!key.verify_prehashed(&[1; 32], &signature[..len]));
                use std::io::Write;
                let mut child = ChildGuard(Some(
                    std::process::Command::new(&node)
                        .args(["-e", js])
                        .stdin(std::process::Stdio::piped())
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::piped())
                        .spawn()
                        .unwrap(),
                ));
                let pkcs8 = Zeroizing::new(hex(&key.export(0).unwrap()));
                let sec1 = Zeroizing::new(hex(&key.export(1).unwrap()));
                let input = Zeroizing::new(format!(
                    "{}\n{}\n{}\n{}\n{}\n{}\n{}",
                    *pkcs8,
                    *sec1,
                    hex(&key.export(2).unwrap()),
                    hex(&signature[..len]),
                    name,
                    algorithm,
                    hex(&owned_kem)
                ));
                child
                    .0
                    .as_mut()
                    .unwrap()
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(input.as_bytes())
                    .unwrap();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                while child.0.as_mut().unwrap().try_wait().unwrap().is_none() {
                    assert!(std::time::Instant::now() < deadline, "stock Node timed out");
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                let result = child.0.take().unwrap().wait_with_output().unwrap();
                assert!(
                    result.status.success(),
                    "{}",
                    String::from_utf8_lossy(&result.stderr)
                );
                let text = String::from_utf8(result.stdout).unwrap();
                let mut lines = text.lines();
                let peer = lines.next().unwrap();
                let bytes = (0..peer.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&peer[i..i + 2], 16).unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(hex(&key.derive(&bytes).unwrap()), lines.next().unwrap());
                let stock_signatures = lines.collect::<Vec<_>>();
                assert_eq!(stock_signatures.len(), 5);
                for encoded in &stock_signatures[..2] {
                    let sig = (0..encoded.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&encoded[i..i + 2], 16).unwrap())
                        .collect::<Vec<_>>();
                    assert!(key.verify_prehashed(&digest, &sig));
                    assert!(!key.verify_prehashed(&[1; 32], &sig));
                }
                assert_eq!(hex(&owned_secret), stock_signatures[2]);
                let ct = stock_signatures[3];
                let bytes = (0..ct.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&ct[i..i + 2], 16).unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(hex(&key.decapsulate(&bytes).unwrap()), stock_signatures[4]);
            }
        }
    }
}
