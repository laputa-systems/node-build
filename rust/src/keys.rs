use graviola::signing::eddsa::{Ed25519SigningKey, Ed25519VerifyingKey};
use zeroize::Zeroizing;
use x509_parser::der_parser::asn1_rs::{FromBer, Oid};

pub enum Ed25519Key {
    Private(Ed25519SigningKey),
    Public(Ed25519VerifyingKey),
}

pub(crate) enum PrivateKeyError { InvalidKey, InvalidVersion }

pub(crate) enum SpkiImport {
    Ed25519(Ed25519Key),
    Other,
    Invalid,
}

pub(crate) fn append_spki_bits(tag: u8, content: &[u8], depth: usize, output: &mut Vec<u8>) -> Option<()> {
    if depth >= 30 { return None; }
    match tag {
        0x03 => {
            let (&unused, data) = content.split_first()?;
            if unused != 0 || output.len().checked_add(data.len())? > 32 { return None; }
            output.extend_from_slice(data);
        }
        0x23 => {
            let mut rest = content;
            while !rest.is_empty() {
                let (tag, child, next) = crate::x509::tlv(rest)?;
                append_spki_bits(tag, child, depth + 1, output)?;
                rest = next;
            }
        }
        _ => return None,
    }
    Some(())
}

pub(crate) fn import_spki(der: &[u8]) -> SpkiImport {
    let Some((0x30, content, _)) = crate::x509::tlv(der) else { return SpkiImport::Invalid };
    let Some((0x30, algorithm, rest)) = crate::x509::tlv(content) else { return SpkiImport::Invalid };
    let Ok((parameters, oid)) = Oid::from_ber(algorithm) else { return SpkiImport::Invalid };
    if !oid.iter().is_some_and(|arcs| arcs.eq([1, 3, 101, 112])) { return SpkiImport::Other; }
    if !parameters.is_empty() { return SpkiImport::Invalid; }
    let Some((tag, content, rest)) = crate::x509::tlv(rest) else { return SpkiImport::Invalid };
    let mut bits = Vec::new();
    if !rest.is_empty() || append_spki_bits(tag, content, 0, &mut bits).is_none() || bits.len() != 32 {
        return SpkiImport::Invalid;
    }
    match Ed25519Key::public_jwk(&bits) {
        Some(key) => SpkiImport::Ed25519(key),
        None => SpkiImport::Invalid,
    }
}

pub(crate) fn append_private_octets(tag: u8, mut content: &[u8], depth: usize, output: &mut Vec<u8>) -> Option<()> {
    if depth >= 30 { return None; }
    match tag {
        0x04 if content.len() <= 34 - output.len() => output.extend_from_slice(content),
        0x24 => while !content.is_empty() {
            let (tag, chunk, rest) = crate::x509::tlv(content)?;
            append_private_octets(tag, chunk, depth + 1, output)?;
            content = rest;
        },
        _ => return None,
    }
    Some(())
}

impl Ed25519Key {
    pub(crate) fn generate() -> Option<Self> {
        Ed25519SigningKey::generate().ok().map(Self::Private)
    }

    pub(crate) fn import_private_pkcs8(input: &[u8]) -> Result<Self, PrivateKeyError> {
        use crate::key_classifier::{pkcs8_attributes, take};
        use PrivateKeyError::{InvalidKey, InvalidVersion};

        let (body, _, _) = take(input, 0x30).ok_or(InvalidKey)?;
        let (version, _, rest) = take(body, 0x02).ok_or(InvalidKey)?;
        let (algorithm, _, rest) = take(rest, 0x30).ok_or(InvalidKey)?;
        let (parameters, oid) = Oid::from_ber(algorithm).map_err(|_| InvalidKey)?;
        if !parameters.is_empty() || !oid.iter().is_some_and(|arcs| arcs.eq([1, 3, 101, 112])) {
            return Err(InvalidKey);
        }
        let (tag, payload, mut rest) = crate::x509::tlv(rest).ok_or(InvalidKey)?;
        let mut encoded_seed = Zeroizing::new(Vec::with_capacity(34));
        append_private_octets(tag, payload, 0, &mut encoded_seed).ok_or(InvalidKey)?;
        let seed = encoded_seed.strip_prefix(&[0x04, 32]).ok_or(InvalidKey)?;
        if rest.first() == Some(&0xa0) {
            let (_, attributes, remaining) = take(rest, 0xa0).ok_or(InvalidKey)?;
            pkcs8_attributes(attributes).ok_or(InvalidKey)?;
            rest = remaining;
        }
        if version != [0] && version != [1] { return Err(InvalidVersion); }
        if rest.is_empty() { return Self::private_seed(seed).ok_or(InvalidKey); }
        let (bits, _, trailing) = take(rest, 0x81).ok_or(InvalidKey)?;
        if !trailing.is_empty() { return Err(InvalidKey); }
        if version != [1] { return Err(InvalidVersion); }
        Self::private_jwk(seed, bits.strip_prefix(&[0]).ok_or(InvalidKey)?).ok_or(InvalidKey)
    }

    pub(crate) fn private_pkcs8(der: &[u8]) -> Option<Self> {
        Ed25519SigningKey::from_pkcs8_der(der).ok().map(Self::Private)
    }

    pub(crate) fn public_spki(der: &[u8]) -> Option<Self> {
        Ed25519VerifyingKey::from_spki_der(der).ok().map(Self::Public)
    }

    pub(crate) fn private_seed(seed: &[u8]) -> Option<Self> {
        Ed25519SigningKey::from_bytes(seed).ok().map(Self::Private)
    }

    pub(crate) fn private_jwk(seed: &[u8], public: &[u8]) -> Option<Self> {
        let key = Ed25519SigningKey::from_bytes(seed).ok()?;
        (key.public_key().as_bytes() == public).then_some(Self::Private(key))
    }

    pub(crate) fn public_jwk(public: &[u8]) -> Option<Self> {
        Ed25519VerifyingKey::from_bytes(public).ok().map(Self::Public)
    }

    pub(crate) fn public_bytes(&self) -> [u8; 32] {
        match self {
            Self::Private(key) => key.public_key().as_bytes(),
            Self::Public(key) => key.as_bytes(),
        }
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Option<[u8; 64]> {
        match self {
            Self::Private(key) => Some(key.sign(message)),
            Self::Public(_) => None,
        }
    }

    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Private(key) => key.public_key().verify(signature, message).is_ok(),
            Self::Public(key) => key.verify(signature, message).is_ok(),
        }
    }

    pub(crate) fn public_only(&self) -> Option<Self> {
        Self::public_jwk(&self.public_bytes())
    }

    pub(crate) fn private_bytes(&self) -> Option<Zeroizing<[u8; 32]>> {
        match self {
            Self::Private(key) => Some(Zeroizing::new(key.as_seed())),
            Self::Public(_) => None,
        }
    }

    pub(crate) fn export_private_pkcs8(&self) -> Option<Zeroizing<Vec<u8>>> {
        let Self::Private(key) = self else { return None };
        let mut output = Zeroizing::new(Vec::from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03,
                                    0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]));
        output.extend_from_slice(&*Zeroizing::new(key.as_seed()));
        Some(output)
    }

    pub(crate) fn export_public_spki(&self) -> Option<Vec<u8>> {
        let key = match self {
            Self::Private(key) => key.public_key(),
            Self::Public(key) => Ed25519VerifyingKey::from_bytes(&key.as_bytes()).ok()?,
        };
        let mut output = [0; 128];
        Some(key.to_spki_der(&mut output).ok()?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::Ed25519Key;

    const SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
        0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
    ];
    const PUBLIC: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
        0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
    ];

    #[test]
    fn generated_keys_sign_and_verify() {
        let key = Ed25519Key::generate().unwrap();
        let signature = key.sign(b"generated key").unwrap();
        assert!(key.public_only().unwrap().verify(b"generated key", &signature));
    }

    #[test]
    fn rfc8032_empty_message_signature() {
        let key = Ed25519Key::private_seed(&SEED).unwrap();
        let expected: [u8; 64] = [
            0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
            0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
            0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
            0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
        ];
        assert_eq!(key.sign(b"").unwrap(), expected);
        assert!(Ed25519Key::public_jwk(&PUBLIC).unwrap().verify(b"", &expected));
    }

    #[test]
    fn ed25519_roundtrips_jwk_components_and_der() {
        let key = Ed25519Key::private_jwk(&SEED, &PUBLIC).unwrap();
        assert_eq!(Ed25519Key::private_seed(&SEED).unwrap().public_bytes(), PUBLIC);
        assert_eq!(&*key.private_bytes().unwrap(), &SEED);
        assert_eq!(key.public_bytes(), PUBLIC);
        let projected = key.public_only().unwrap();
        let signature = key.sign(b"message").unwrap();
        assert!(projected.verify(b"message", &signature));
        assert!(!projected.verify(b"other", &signature));
        assert!(projected.sign(b"message").is_none());
        assert!(projected.private_bytes().is_none());
        assert!(projected.export_private_pkcs8().is_none());
        let private = key.export_private_pkcs8().unwrap();
        let public = key.export_public_spki().unwrap();
        let mut expected_private = vec![0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03,
                                        0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
        expected_private.extend_from_slice(&SEED);
        let mut expected_public = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
                                       0x03, 0x21, 0x00];
        expected_public.extend_from_slice(&PUBLIC);
        assert_eq!(*private, expected_private);
        assert_eq!(public, expected_public);
        let private_key = Ed25519Key::private_pkcs8(&private).unwrap();
        assert_eq!(&*private_key.private_bytes().unwrap(), &SEED);
        assert_eq!(private_key.public_bytes(), PUBLIC);
        let public_key = Ed25519Key::public_spki(&public).unwrap();
        assert_eq!(public_key.public_bytes(), PUBLIC);
        assert!(public_key.private_bytes().is_none());
        assert!(public_key.export_private_pkcs8().is_none());
        assert_eq!(Ed25519Key::public_jwk(&PUBLIC).unwrap().export_public_spki(), Some(public));
    }

    #[test]
    fn private_pkcs8_import_initializes_the_output_slot_on_error() {
        for (data, length) in [
            (core::ptr::null(), 0),
            (core::ptr::null(), 1),
            (SEED.as_ptr(), usize::MAX),
            (SEED.as_ptr(), SEED.len()),
        ] {
            let mut slot = core::mem::MaybeUninit::uninit();
            // SAFETY: the in-range, non-null input borrows SEED. The output is aligned and disjoint.
            assert_eq!(unsafe { crate::gshim_ed25519_private_pkcs8(data, length, slot.as_mut_ptr()) }, -1);
            // SAFETY: a non-null output slot was initialized even on failure.
            assert!(unsafe { slot.assume_init() }.is_null());
        }
    }

    #[test]
    fn ffi_public_projection_cannot_sign_or_export_private_material() {
        use crate::{gshim_ed25519_export, gshim_ed25519_free, gshim_ed25519_private_raw,
                    gshim_ed25519_public_only, gshim_ed25519_sign, gshim_ed25519_verify};
        // SAFETY: each pointer refers to a live fixed-size buffer or handle until released below.
        unsafe {
            let private = gshim_ed25519_private_raw(SEED.as_ptr(), PUBLIC.as_ptr());
            assert!(!private.is_null());
            let public = gshim_ed25519_public_only(private);
            assert!(!public.is_null());
            let mut bytes = [0u8; 64];
            assert_eq!(gshim_ed25519_export(public, 2, bytes.as_mut_ptr(), 32), 0);
            assert_eq!(gshim_ed25519_export(public, 1, bytes.as_mut_ptr(), 31), 0);
            assert_eq!(gshim_ed25519_export(public, 1, bytes.as_mut_ptr(), 32), 1);
            assert_eq!(&bytes[..32], &PUBLIC);
            assert_eq!(gshim_ed25519_sign(public, b"x".as_ptr(), 1, bytes.as_mut_ptr()), 0);
            assert_eq!(gshim_ed25519_sign(private, b"x".as_ptr(), 1, bytes.as_mut_ptr()), 1);
            assert_eq!(gshim_ed25519_verify(public, b"x".as_ptr(), 1, bytes.as_ptr(), 64), 1);
            assert_eq!(gshim_ed25519_verify(public, b"y".as_ptr(), 1, bytes.as_ptr(), 64), 0);
            gshim_ed25519_free(public);
            gshim_ed25519_free(private);
        }
    }

    #[test]
    fn spki_classifier_distinguishes_key_types_and_validation() {
        use super::{SpkiImport, import_spki};
        let public = Ed25519Key::public_jwk(&PUBLIC).unwrap().export_public_spki().unwrap();
        assert!(matches!(import_spki(&public), SpkiImport::Ed25519(_)));
        let mut other = public.clone();
        other[8] = 0x6e;
        assert!(matches!(import_spki(&other), SpkiImport::Other));
        let mut invalid = public.clone();
        invalid[12..].fill(0);
        assert!(matches!(import_spki(&invalid), SpkiImport::Invalid));
        let mut ber = vec![0x30, 0x80];
        ber.extend_from_slice(&public[2..]);
        ber.extend_from_slice(&[0, 0]);
        assert!(matches!(import_spki(&ber), SpkiImport::Ed25519(_)));
        let mut constructed = vec![0x30, 0x80];
        constructed.extend_from_slice(&public[2..9]);
        constructed.extend_from_slice(&[0x23, 0x80, 0x03, 0x21, 0]);
        constructed.extend_from_slice(&PUBLIC);
        constructed.extend_from_slice(&[0, 0, 0, 0]);
        assert!(matches!(import_spki(&constructed), SpkiImport::Ed25519(_)));
    }

    #[test]
    fn public_imports_require_a_prime_order_key() {
        use crate::{gshim_ed25519_public_der, gshim_ed25519_public_raw};
        let invalid = [0u8; 32];
        let mut spki = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
                            0x03, 0x21, 0x00];
        spki.extend_from_slice(&invalid);
        // SAFETY: inputs refer to valid buffers for their stated lengths.
        unsafe {
            assert!(gshim_ed25519_public_raw(invalid.as_ptr()).is_null());
            assert!(gshim_ed25519_public_der(spki.as_ptr(), spki.len()).is_null());
        }
    }

    #[test]
    fn ed25519_rejects_mismatched_or_wrong_type_keys() {
        assert!(Ed25519Key::private_jwk(&SEED, &[0; 32]).is_none());
        assert!(Ed25519Key::private_jwk(&SEED[..31], &PUBLIC).is_none());
        assert!(Ed25519Key::public_jwk(&PUBLIC[..31]).is_none());
        let key = Ed25519Key::private_jwk(&SEED, &PUBLIC).unwrap();
        assert!(Ed25519Key::public_spki(&key.export_private_pkcs8().unwrap()).is_none());
        assert!(Ed25519Key::private_pkcs8(&key.export_public_spki().unwrap()).is_none());
    }
}
