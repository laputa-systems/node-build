use crate::key_classifier::{pkcs8_attributes, take};
use x509_parser::der_parser::asn1_rs::{FromBer, Oid};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PssHash {
    Sha1, Sha256, Sha384, Sha512, Sha3_256, Sha3_384, Sha3_512,
}

impl PssHash {
    pub(crate) fn id(self) -> i32 {
        match self {
            Self::Sha1 => 6, Self::Sha256 => 1, Self::Sha384 => 2, Self::Sha512 => 3,
            Self::Sha3_256 => 4, Self::Sha3_384 => 8, Self::Sha3_512 => 5,
        }
    }
    pub(crate) fn mgf1(self) -> graviola::public_key_encryption::rsa::OaepDigest {
        use graviola::public_key_encryption::rsa::OaepDigest;
        match self {
            Self::Sha1 => OaepDigest::Sha1, Self::Sha256 => OaepDigest::Sha256,
            Self::Sha384 => OaepDigest::Sha384, Self::Sha512 => OaepDigest::Sha512,
            Self::Sha3_256 => OaepDigest::Sha3_256, Self::Sha3_384 => OaepDigest::Sha3_384,
            Self::Sha3_512 => OaepDigest::Sha3_512,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PssRestrictions {
    pub(crate) hash: PssHash,
    pub(crate) mgf1: PssHash,
    pub(crate) minimum_salt: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RsaAlgorithm {
    Rsa,
    Pss { algorithm: Vec<u8>, restrictions: Option<PssRestrictions> },
}

impl RsaAlgorithm {
    pub(crate) fn try_clone(&self) -> Option<Self> {
        match self {
            Self::Rsa => Some(Self::Rsa),
            Self::Pss { algorithm, restrictions } => {
                let mut copy = Vec::new();
                copy.try_reserve_exact(algorithm.len()).ok()?;
                copy.extend_from_slice(algorithm);
                Some(Self::Pss { algorithm: copy, restrictions: *restrictions })
            }
        }
    }
}

fn hash_algorithm(input: &[u8]) -> Option<PssHash> {
    let (body, _, rest) = take(input, 0x30)?;
    if !rest.is_empty() { return None; }
    let (parameters, oid) = Oid::from_ber(body).ok()?;
    if !parameters.is_empty() && parameters != [0x05, 0x00] { return None; }
    match oid.to_id_string().as_str() {
        "1.3.14.3.2.26" => Some(PssHash::Sha1),
        "2.16.840.1.101.3.4.2.1" => Some(PssHash::Sha256),
        "2.16.840.1.101.3.4.2.2" => Some(PssHash::Sha384),
        "2.16.840.1.101.3.4.2.3" => Some(PssHash::Sha512),
        "2.16.840.1.101.3.4.2.8" => Some(PssHash::Sha3_256),
        "2.16.840.1.101.3.4.2.9" => Some(PssHash::Sha3_384),
        "2.16.840.1.101.3.4.2.10" => Some(PssHash::Sha3_512),
        _ => None,
    }
}

fn integer(input: &[u8]) -> Option<usize> {
    let (bytes, _, rest) = take(input, 0x02)?;
    if !rest.is_empty() || bytes.is_empty() || bytes[0] & 0x80 != 0 { return None; }
    bytes.iter().try_fold(0usize, |value, &byte| value.checked_mul(256)?.checked_add(usize::from(byte)))
}

pub(crate) fn restrictions(input: &[u8]) -> Option<PssRestrictions> {
    let (mut fields, _, rest) = take(input, 0x30)?;
    if !rest.is_empty() { return None; }
    let mut value = PssRestrictions { hash: PssHash::Sha1, mgf1: PssHash::Sha1, minimum_salt: 20 };
    let mut last = 0x9f;
    while !fields.is_empty() {
        let (tag, content, next) = crate::x509::tlv(fields)?;
        if !(0xa0..=0xa3).contains(&tag) || tag <= last { return None; }
        last = tag;
        match tag {
            0xa0 => value.hash = hash_algorithm(content)?,
            0xa1 => {
                let (body, _, rest) = take(content, 0x30)?;
                if !rest.is_empty() { return None; }
                let (hash, oid) = Oid::from_ber(body).ok()?;
                if oid.to_id_string() != "1.2.840.113549.1.1.8" { return None; }
                value.mgf1 = hash_algorithm(hash)?;
            }
            0xa2 => {
                value.minimum_salt = integer(content)?;
                if value.minimum_salt > i32::MAX as usize { return None; }
            }
            0xa3 => if integer(content)? != 1 { return None; },
            _ => return None,
        }
        fields = next;
    }
    Some(value)
}

pub(crate) fn decode(format: i32, der: &[u8]) -> Option<(RsaAlgorithm, &[u8])> {
    let (mut body, _, outer_rest) = take(der, 0x30)?;
    // Public wrappers are strict; private PKCS#8 preserves Node's outer trailing-byte compatibility.
    if format == 1 && !outer_rest.is_empty() { return None; }
    if format == 3 {
        let (version, _, rest) = take(body, 0x02)?;
        if version != [0] { return None; }
        body = rest;
    } else if format != 1 {
        return None;
    }
    let (algorithm_body, algorithm, rest) = take(body, 0x30)?;
    if algorithm.len() > 512 { return None; }
    let (parameters, oid) = Oid::from_ber(algorithm_body).ok()?;
    if oid.to_id_string() != "1.2.840.113549.1.1.10" { return None; }
    let restrictions = if parameters.is_empty() { None } else { Some(restrictions(parameters)?) };
    let (key, _, trailing) = take(rest, if format == 1 { 0x03 } else { 0x04 })?;
    if !trailing.is_empty() {
        if format != 3 { return None; }
        pkcs8_attributes(trailing)?;
    }
    let key = if format == 1 { key.strip_prefix(&[0])? } else { key };
    Some((RsaAlgorithm::Pss { algorithm: algorithm.to_vec(), restrictions }, key))
}

fn length(out: &mut Vec<u8>, len: usize) {
    if len < 128 { out.push(len as u8); return; }
    let bytes = len.to_be_bytes();
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
    out.push(0x80 | (bytes.len() - first) as u8);
    out.extend_from_slice(&bytes[first..]);
}

fn der(tag: u8, body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    out.try_reserve_exact(body.len().checked_add(10)?).ok()?;
    out.push(tag);
    length(&mut out, body.len());
    out.extend_from_slice(body);
    Some(out)
}

fn generated_hash(id: i32) -> Option<(PssHash, &'static [u8])> {
    match id {
        6 => Some((PssHash::Sha1, &[0x30, 9, 6, 5, 0x2b, 0x0e, 3, 2, 0x1a, 5, 0])),
        1 => Some((PssHash::Sha256, &[0x30, 13, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1, 5, 0])),
        2 => Some((PssHash::Sha384, &[0x30, 13, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 2, 5, 0])),
        3 => Some((PssHash::Sha512, &[0x30, 13, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 3, 5, 0])),
        // RFC 9688 specifies absent parameters for SHA3 hash identifiers.
        4 => Some((PssHash::Sha3_256, &[0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 8])),
        8 => Some((PssHash::Sha3_384, &[0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 9])),
        5 => Some((PssHash::Sha3_512, &[0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 10])),
        _ => None,
    }
}

pub(crate) fn generated(hash: i32, mgf1: i32, salt: i32) -> Option<RsaAlgorithm> {
    const PSS_OID: &[u8] = &[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 10];
    const MGF1_OID: &[u8] = &[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 8];
    if hash == 0 && mgf1 == 0 && salt < 0 {
        return Some(RsaAlgorithm::Pss { algorithm: der(0x30, PSS_OID)?, restrictions: None });
    }
    let (hash, hash_der) = generated_hash(if hash == 0 { 6 } else { hash })?;
    let (mgf1, mgf1_der) = generated_hash(if mgf1 == 0 { hash.id() } else { mgf1 })?;
    let minimum_salt = if salt < 0 { match hash { PssHash::Sha1 => 20, PssHash::Sha256 | PssHash::Sha3_256 => 32, PssHash::Sha384 | PssHash::Sha3_384 => 48, PssHash::Sha512 | PssHash::Sha3_512 => 64 } } else { usize::try_from(salt).ok()? };
    // Both algorithm identifiers are at most 17 bytes and salt is an i32;
    // 128 bytes covers all generated DER fields without another allocation.
    let mut fields = Vec::new();
    fields.try_reserve_exact(128).ok()?;
    if hash != PssHash::Sha1 { fields.extend_from_slice(&der(0xa0, hash_der)?); }
    if mgf1 != PssHash::Sha1 {
        let mut algorithm = Vec::new();
        algorithm.try_reserve_exact(MGF1_OID.len().checked_add(mgf1_der.len())?).ok()?;
        algorithm.extend_from_slice(MGF1_OID);
        algorithm.extend_from_slice(mgf1_der);
        fields.extend_from_slice(&der(0xa1, &der(0x30, &algorithm)?)?);
    }
    if minimum_salt != 20 {
        let bytes = minimum_salt.to_be_bytes();
        let first = bytes.iter().position(|&byte| byte != 0).unwrap_or(bytes.len() - 1);
        let mut integer = Vec::new();
        integer.try_reserve_exact(bytes.len().checked_add(1)?).ok()?;
        if bytes[first] & 0x80 != 0 { integer.push(0); }
        integer.extend_from_slice(&bytes[first..]);
        fields.extend_from_slice(&der(0xa2, &der(2, &integer)?)?);
    }
    let encoded_fields = der(0x30, &fields)?;
    let mut algorithm = Vec::new();
    algorithm.try_reserve_exact(PSS_OID.len().checked_add(encoded_fields.len())?).ok()?;
    algorithm.extend_from_slice(PSS_OID);
    algorithm.extend_from_slice(&encoded_fields);
    Some(RsaAlgorithm::Pss { algorithm: der(0x30, &algorithm)?, restrictions: Some(PssRestrictions { hash, mgf1, minimum_salt }) })
}

pub(crate) fn encode(algorithm: &[u8], private: bool, key: &[u8], out: &mut [u8]) -> Option<usize> {
    if algorithm.len() > 512 || key.len() > out.len() { return None; }
    let cap = key.len().checked_add(algorithm.len())?.checked_add(32)?;
    let mut body = zeroize::Zeroizing::new(Vec::new());
    body.try_reserve_exact(cap).ok()?;
    if private { body.extend_from_slice(&[0x02, 0x01, 0x00]); }
    body.extend_from_slice(algorithm);
    body.push(if private { 0x04 } else { 0x03 });
    length(&mut body, key.len().checked_add(usize::from(!private))?);
    if !private { body.push(0); }
    body.extend_from_slice(key);
    let mut encoded = zeroize::Zeroizing::new(Vec::new());
    encoded.try_reserve_exact(cap).ok()?;
    encoded.push(0x30);
    length(&mut encoded, body.len());
    encoded.extend_from_slice(&body);
    if out.len() < encoded.len() { return None; }
    out[..encoded.len()].copy_from_slice(&encoded);
    Some(encoded.len())
}

#[cfg(test)]
mod tests {
    use super::{PssHash, RsaAlgorithm, decode, encode, generated};

    #[test]
    fn generated_pss_restrictions_roundtrip() {
        for (hash, mgf, salt) in [(0, 0, -1), (1, 0, -1), (0, 2, -1), (0, 0, 30), (4, 8, -1), (1, 0, 1_000_000)] {
            let expected = generated(hash, mgf, salt).unwrap();
            let RsaAlgorithm::Pss { algorithm, .. } = &expected else { unreachable!() };
            let mut encoded = [0; 8192];
            let len = encode(algorithm, false, &[0x30, 0], &mut encoded).unwrap();
            assert_eq!(decode(1, &encoded[..len]).unwrap().0, expected);
        }
        let (stock, _) = decode(1, include_bytes!("../../tests/fixtures/crypto/stock-pss-mgf384.spki")).unwrap();
        assert_eq!(generated(1, 2, 32).unwrap(), stock);
        let RsaAlgorithm::Pss { algorithm, .. } = generated(4, 8, 32).unwrap() else { unreachable!() };
        assert_eq!(algorithm, [
            0x30, 0x3d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
            0x30, 0x30, 0xa0, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08,
            0xa1, 0x1a, 0x30, 0x18, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08,
            0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09,
            0xa2, 0x03, 0x02, 0x01, 0x20,
        ]);
    }

    #[test]
    fn wrapper_exhaustion_matches_owned_key_policy() {
        for (format, der) in [
            (1, include_bytes!("../../tests/fixtures/crypto/stock-pss-mgf384.spki").as_slice()),
            (3, include_bytes!("../../tests/fixtures/crypto/stock-pss-mgf384.pk8").as_slice()),
        ] {
            assert!(decode(format, der).is_some());
            let mut outer = der.to_vec();
            outer.push(0);
            assert_eq!(decode(format, &outer).is_some(), format == 3);
            // Both fixtures use a two-byte DER length; append a NULL inside the sequence.
            assert_eq!(der[1], 0x82);
            let mut inner = der.to_vec();
            inner.extend_from_slice(&[0x05, 0]);
            let size = u16::from_be_bytes([der[2], der[3]]) + 2;
            inner[2..4].copy_from_slice(&size.to_be_bytes());
            assert!(decode(format, &inner).is_none());
        }
    }

    #[test]
    fn pkcs8_attributes_are_validated_and_discarded_on_export() {
        let der = include_bytes!("../../tests/fixtures/crypto/stock-pss-mgf384.pk8");
        for (suffix, valid) in [
            (&[0xa0, 0][..], true),
            (&[0xa0, 0x13, 0x30, 0x11, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 0x14, 0x31, 4, 0x1e, 2, 0, 0x41][..], true),
            (&[0xa0, 1, 0][..], false),
            (&[0xa0, 5, 0x30, 3, 6, 1, 0x2a][..], false),
            (&[0xa0, 0, 0xa0, 0][..], false),
            (&[0xa0, 10, 0x30, 8, 6, 1, 0x2a, 0x31, 3, 5, 1, 0][..], false),
            (&[0xa0, 9, 0x30, 7, 6, 1, 0x2a, 0x31, 2, 0, 0][..], false),
            (&[0xa0, 10, 0x30, 8, 6, 1, 0x2a, 0x31, 3, 0x1e, 1, 0][..], false),
            (&[0xa0, 11, 0x30, 9, 6, 1, 0x2a, 0x31, 4, 2, 2, 0, 1][..], false),
            (&[0xa0, 10, 0x30, 8, 6, 1, 0x2a, 0x31, 3, 3, 1, 8][..], false),
        ] {
            let mut input = der.to_vec();
            input.extend_from_slice(suffix);
            let size = u16::from_be_bytes([der[2], der[3]]) + suffix.len() as u16;
            input[2..4].copy_from_slice(&size.to_be_bytes());
            let result = decode(3, &input);
            assert_eq!(result.is_some(), valid);
            if let Some((RsaAlgorithm::Pss { algorithm, .. }, key)) = result {
                let mut output = [0; 8192];
                let len = encode(&algorithm, true, key, &mut output).unwrap();
                assert_eq!(&output[..len], der);
            }
        }
    }

    #[test]
    fn stock_pss_algorithm_and_projection_roundtrip() {
        for (private, format, der) in [
            (true, 3, include_bytes!("../../tests/fixtures/crypto/stock-pss-mgf384.pk8").as_slice()),
            (false, 1, include_bytes!("../../tests/fixtures/crypto/stock-pss-mgf384.spki").as_slice()),
        ] {
            let (algorithm, key) = decode(format, der).unwrap();
            let RsaAlgorithm::Pss { algorithm, restrictions: Some(params) } = algorithm else { panic!("missing restriction") };
            assert_eq!((params.hash, params.mgf1, params.minimum_salt), (PssHash::Sha256, PssHash::Sha384, 32));
            let mut encoded = [0u8; 8192];
            let length = encode(&algorithm, private, key, &mut encoded).unwrap();
            assert_eq!(&encoded[..length], der);
        }
        let (algorithm, _) = decode(1, include_bytes!("../../tests/fixtures/crypto/stock-pss-unrestricted.spki")).unwrap();
        assert!(matches!(algorithm, RsaAlgorithm::Pss { restrictions: None, .. }));
        let mut sha3 = include_bytes!("../../tests/fixtures/crypto/stock-pss-mgf384.spki").to_vec();
        let sha256_oid = [0x06, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1];
        let at = sha3.windows(sha256_oid.len()).position(|value| value == sha256_oid).unwrap();
        sha3[at + sha256_oid.len() - 1] = 8;
        assert!(matches!(decode(1, &sha3), Some((RsaAlgorithm::Pss { restrictions: Some(super::PssRestrictions { hash: PssHash::Sha3_256, .. }), .. }, _))));
        let mut trailing = include_bytes!("../../tests/fixtures/crypto/stock-pss-mgf384.spki").to_vec();
        trailing.push(0);
        assert!(decode(1, &trailing).is_none());
        let (_, pkcs1) = decode(1, include_bytes!("../../tests/fixtures/crypto/stock-pss-mgf384.spki")).unwrap();
        let defaults = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0];
        let mut encoded = [0u8; 8192];
        let length = encode(&defaults, false, pkcs1, &mut encoded).unwrap();
        let (algorithm, _) = decode(1, &encoded[..length]).unwrap();
        let RsaAlgorithm::Pss { restrictions: Some(params), .. } = algorithm else { panic!("missing defaults") };
        assert_eq!((params.hash, params.mgf1, params.minimum_salt), (PssHash::Sha1, PssHash::Sha1, 20));
        let malformed = [0x30, 0x10, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 3, 0xa3, 1, 0];
        let length = encode(&malformed, false, pkcs1, &mut encoded).unwrap();
        assert!(decode(1, &encoded[..length]).is_none());
    }
}
