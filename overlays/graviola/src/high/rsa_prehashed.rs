// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use crate::Error;
use crate::high::oaep::{OaepDigest, mgf1_xor};
use crate::high::pkcs1;
use crate::high::rsa::{SigningKey, VerifyingKey};
use crate::low::{self, Entry, PosInt};
use crate::mid::rng::{RandomSource, SystemRandom};
use crate::mid::rsa_pub::MAX_PUBLIC_MODULUS_BYTES;

/// Hash algorithm used for a prehashed RSA signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SignatureDigest {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
}

impl SignatureDigest {
    fn hash(self) -> OaepDigest {
        match self {
            Self::Sha256 => OaepDigest::Sha256,
            Self::Sha384 => OaepDigest::Sha384,
            Self::Sha512 => OaepDigest::Sha512,
            Self::Sha3_256 => OaepDigest::Sha3_256,
            Self::Sha3_384 => OaepDigest::Sha3_384,
            Self::Sha3_512 => OaepDigest::Sha3_512,
        }
    }

    fn digest_info(self) -> &'static [u8] {
        match self {
            Self::Sha256 => pkcs1::DIGESTINFO_SHA256,
            Self::Sha384 => pkcs1::DIGESTINFO_SHA384,
            Self::Sha512 => pkcs1::DIGESTINFO_SHA512,
            Self::Sha3_256 => &[0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08, 0x05, 0x00, 0x04, 0x20],
            Self::Sha3_384 => &[0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09, 0x05, 0x00, 0x04, 0x30],
            Self::Sha3_512 => &[0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0a, 0x05, 0x00, 0x04, 0x40],
        }
    }
}

/// Salt selection for PSS signing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PssSignSalt {
    /// Use a salt as long as the message digest.
    Digest,
    /// Use the largest salt that fits the modulus and digest.
    Maximum,
    /// Use exactly this many bytes.
    Exact(usize),
}

/// Salt selection for PSS verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PssVerifySalt {
    /// Require a salt as long as the message digest.
    Digest,
    /// Accept the salt length encoded in the signature.
    Auto,
    /// Require exactly this many bytes.
    Exact(usize),
    /// Accept the encoded salt only when it is at least this long.
    AtLeast(usize),
}

/// Hash algorithms for a prehashed PSS signature and its MGF1 mask.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PssParameters {
    /// Hash algorithm used for the signed message.
    pub digest: SignatureDigest,
    /// Hash algorithm used by MGF1.
    pub mgf1_digest: OaepDigest,
}

struct Erased<const N: usize>([u8; N]);
impl<const N: usize> Drop for Erased<N> {
    fn drop(&mut self) { low::zeroise(&mut self.0); }
}

fn validate_hash(digest: SignatureDigest, hash: &[u8]) -> Result<(), Error> {
    if hash.len() != digest.hash().size() { return Err(Error::WrongLength); }
    Ok(())
}

fn modulus_and_em_len(bits: usize) -> Result<(usize, usize, u8), Error> {
    let em_bits = bits.checked_sub(1).ok_or(Error::OutOfRange)?;
    let modulus_len = bits.div_ceil(8);
    let em_len = em_bits.div_ceil(8);
    let unused = em_len * 8 - em_bits;
    Ok((modulus_len, em_len, 0xff >> unused))
}

fn emsa_pss_encode(params: PssParameters, hash: &[u8], salt: PssSignSalt,
                   mask: u8, em: &mut [u8]) -> Result<(), Error> {
    let h_len = hash.len();
    let max = em.len().checked_sub(h_len + 2).ok_or(Error::OutOfRange)?;
    let salt_len = match salt { PssSignSalt::Digest => h_len, PssSignSalt::Maximum => max, PssSignSalt::Exact(n) => n };
    if salt_len > max { return Err(Error::OutOfRange); }
    let mut random = Erased([0u8; MAX_PUBLIC_MODULUS_BYTES]);
    SystemRandom.fill(&mut random.0[..salt_len])?;
    let mut h = Erased([0u8; 64]);
    params.digest.hash().hash(&[&[0u8; 8], hash, &random.0[..salt_len]], &mut h.0);
    let db_len = em.len() - h_len - 1;
    let (db, trailer) = em.split_at_mut(db_len);
    let sep = db_len - salt_len - 1;
    db.fill(0);
    db[sep] = 1;
    db[sep + 1..].copy_from_slice(&random.0[..salt_len]);
    mgf1_xor(params.mgf1_digest, &h.0[..h_len], db);
    db[0] &= mask;
    trailer[..h_len].copy_from_slice(&h.0[..h_len]);
    trailer[h_len] = 0xbc;
    Ok(())
}

fn emsa_pss_verify(params: PssParameters, hash: &[u8], salt: PssVerifySalt,
                   mask: u8, em: &mut [u8]) -> Result<(), Error> {
    let h_len = hash.len();
    if em.len() < h_len + 2 { return Err(Error::BadSignature); }
    let db_len = em.len() - h_len - 1;
    let (db, trailer) = em.split_at_mut(db_len);
    if trailer[h_len] != 0xbc || db[0] & !mask != 0 { return Err(Error::BadSignature); }
    mgf1_xor(params.mgf1_digest, &trailer[..h_len], db);
    db[0] &= mask;
    let sep = match salt {
        PssVerifySalt::Digest => db_len.checked_sub(h_len + 1),
        PssVerifySalt::Exact(n) => n.checked_add(1).and_then(|n| db_len.checked_sub(n)),
        PssVerifySalt::Auto | PssVerifySalt::AtLeast(_) => db.iter().position(|&byte| byte != 0),
    }.ok_or(Error::BadSignature)?;
    if db[sep] != 1 || db[..sep].iter().any(|&byte| byte != 0) { return Err(Error::BadSignature); }
    if let PssVerifySalt::AtLeast(minimum) = salt {
        if db_len - sep - 1 < minimum { return Err(Error::BadSignature); }
    }
    let mut expected = Erased([0u8; 64]);
    params.digest.hash().hash(&[&[0u8; 8], hash, &db[sep + 1..]], &mut expected.0);
    if !low::ct_equal(&expected.0[..h_len], &trailer[..h_len]) { return Err(Error::BadSignature); }
    Ok(())
}

impl SigningKey {
    /// Apply the PKCS#1 v1.5 signature encoding to arbitrary caller data and sign it.
    ///
    /// The message must be at most the modulus length minus 11 bytes.
    pub fn sign_pkcs1_message<'a>(&self, message: &[u8], out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        let k = self.0.public_key().modulus_len_bytes();
        if message.len() > k.saturating_sub(11) || out.len() < k { return Err(Error::WrongLength); }
        let mut encoded = Erased([0u8; MAX_PUBLIC_MODULUS_BYTES]);
        encoded.0[1] = 1;
        let delimiter = k - message.len() - 1;
        encoded.0[2..delimiter].fill(0xff);
        encoded.0[delimiter + 1..k].copy_from_slice(message);
        self.sign_encoded(&encoded.0[..k], k, out)
    }

    /// Sign an already-computed digest using RSASSA-PKCS1-v1_5.
    pub fn sign_pkcs1_prehashed<'a>(&self, digest: SignatureDigest, hash: &[u8], out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        validate_hash(digest, hash)?;
        let public = self.0.public_key();
        let k = public.modulus_len_bytes();
        if out.len() < k { return Err(Error::WrongLength); }
        let mut em = Erased([0u8; MAX_PUBLIC_MODULUS_BYTES]);
        pkcs1::encode_pkcs1_sig(&mut em.0[..k], digest.digest_info(), hash);
        self.sign_encoded(&em.0[..k], k, out)
    }

    /// Sign an already-computed digest using RSASSA-PSS.
    pub fn sign_pss_prehashed<'a>(&self, digest: SignatureDigest, hash: &[u8], salt: PssSignSalt,
                                  out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        self.sign_pss_prehashed_with_mgf1(PssParameters { digest, mgf1_digest: digest.hash() }, hash, salt, out)
    }

    /// Sign a digest using PSS with an independently selected MGF1 hash.
    pub fn sign_pss_prehashed_with_mgf1<'a>(&self, params: PssParameters, hash: &[u8], salt: PssSignSalt,
                                            out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        validate_hash(params.digest, hash)?;
        let public = self.0.public_key();
        let (k, em_len, mask) = modulus_and_em_len(public.n.len_bits())?;
        if out.len() < k { return Err(Error::WrongLength); }
        let mut em = Erased([0u8; MAX_PUBLIC_MODULUS_BYTES]);
        emsa_pss_encode(params, hash, salt, mask, &mut em.0[k - em_len..k])?;
        self.sign_encoded(&em.0[..k], k, out)
    }

    fn sign_encoded<'a>(&self, encoded: &[u8], k: usize, out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let message = PosInt::from_bytes(encoded)?;
        let signature = self.0.private_op(&message).map_err(|_| Error::BadSignature)?;
        let mut bytes = Erased([0u8; MAX_PUBLIC_MODULUS_BYTES]);
        let bytes = signature.to_bytes(&mut bytes.0)?;
        let take = bytes.len().min(k);
        if bytes[..bytes.len() - take].iter().any(|&byte| byte != 0) { return Err(Error::BadSignature); }
        out[..k - take].fill(0);
        out[k - take..k].copy_from_slice(&bytes[bytes.len() - take..]);
        Ok(&out[..k])
    }
}

impl VerifyingKey {
    /// Recover the data from a PKCS#1 v1.5 type-1 encoded signature.
    ///
    /// The output is written only after the encoding has been validated.
    pub fn recover_pkcs1_message<'a>(&self, signature: &[u8], out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_public();
        let k = self.0.modulus_len_bytes();
        if signature.is_empty() || signature.len() > k { return Err(Error::BadSignature); }
        let mut normalized = Erased([0u8; MAX_PUBLIC_MODULUS_BYTES]);
        normalized.0[k - signature.len()..k].copy_from_slice(signature);
        let mut encoded = Erased([0u8; MAX_PUBLIC_MODULUS_BYTES]);
        self.decode_signature(&normalized.0[..k], k, &mut encoded.0)?;
        if encoded.0[0] != 0 || encoded.0[1] != 1 { return Err(Error::BadSignature); }
        let Some(end) = encoded.0[2..k].iter().position(|&byte| byte != 0xff).map(|n| n + 2) else {
            return Err(Error::BadSignature);
        };
        if end < 10 || encoded.0[end] != 0 { return Err(Error::BadSignature); }
        let message = &encoded.0[end + 1..k];
        if out.len() < message.len() { return Err(Error::WrongLength); }
        out[..message.len()].copy_from_slice(message);
        Ok(&out[..message.len()])
    }

    /// Verify an RSASSA-PKCS1-v1_5 signature against an already-computed digest.
    pub fn verify_pkcs1_prehashed(&self, digest: SignatureDigest, hash: &[u8], signature: &[u8]) -> Result<(), Error> {
        let _entry = Entry::new_public();
        validate_hash(digest, hash)?;
        let k = self.0.modulus_len_bytes();
        let mut actual = Erased([0u8; MAX_PUBLIC_MODULUS_BYTES]);
        self.decode_signature(signature, k, &mut actual.0)?;
        let mut expected = Erased([0u8; MAX_PUBLIC_MODULUS_BYTES]);
        pkcs1::encode_pkcs1_sig(&mut expected.0[..k], digest.digest_info(), hash);
        if !low::ct_equal(&actual.0[..k], &expected.0[..k]) { return Err(Error::BadSignature); }
        Ok(())
    }

    /// Verify an RSASSA-PSS signature against an already-computed digest.
    pub fn verify_pss_prehashed(&self, digest: SignatureDigest, hash: &[u8], signature: &[u8], salt: PssVerifySalt) -> Result<(), Error> {
        self.verify_pss_prehashed_with_mgf1(PssParameters { digest, mgf1_digest: digest.hash() }, hash, signature, salt)
    }

    /// Verify a prehashed PSS signature using an independently selected MGF1 hash.
    pub fn verify_pss_prehashed_with_mgf1(&self, params: PssParameters, hash: &[u8], signature: &[u8], salt: PssVerifySalt) -> Result<(), Error> {
        let _entry = Entry::new_public();
        validate_hash(params.digest, hash)?;
        let (k, em_len, mask) = modulus_and_em_len(self.0.n.len_bits())?;
        let mut encoded = Erased([0u8; MAX_PUBLIC_MODULUS_BYTES]);
        self.decode_signature(signature, k, &mut encoded.0)?;
        if encoded.0[..k - em_len].iter().any(|&byte| byte != 0) { return Err(Error::BadSignature); }
        emsa_pss_verify(params, hash, salt, mask, &mut encoded.0[k - em_len..k])
    }

    fn decode_signature(&self, signature: &[u8], k: usize, out: &mut [u8; MAX_PUBLIC_MODULUS_BYTES]) -> Result<(), Error> {
        if signature.len() != k { return Err(Error::BadSignature); }
        let value = PosInt::from_bytes(signature).map_err(|_| Error::BadSignature)?;
        let decoded = self.0.public_op(value).map_err(|_| Error::BadSignature)?;
        let mut bytes = Erased([0u8; MAX_PUBLIC_MODULUS_BYTES]);
        let bytes = decoded.to_bytes(&mut bytes.0)?;
        if bytes.len() < k { return Err(Error::BadSignature); }
        out[..k].copy_from_slice(&bytes[bytes.len() - k..]);
        Ok(())
    }
}
