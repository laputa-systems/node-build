// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use crate::Error;
use crate::high::hash::{Hash, HashContext, Sha256, Sha384, Sha512};
use crate::high::rsa::{SigningKey, VerifyingKey};
use crate::low::{self, Entry, PosInt};
use crate::mid::rng::{RandomSource, SystemRandom};
use crate::mid::sha3::{Sha3_256Context, Sha3_384Context, Sha3_512Context};
use crate::mid::rsa_pub::MAX_PUBLIC_MODULUS_BYTES;
use sha1::Digest;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

/// Hashes supported by RSAES-OAEP and MGF1.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OaepDigest {
    /// SHA-1, retained for interoperability with existing OAEP ciphertexts.
    Sha1,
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

impl OaepDigest {
    fn size(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 | Self::Sha3_256 => 32,
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Sha3_512 => 64,
        }
    }

    fn hash(self, parts: &[&[u8]], output: &mut [u8; 64]) {
        match self {
            Self::Sha1 => {
                let mut ctx = sha1::Sha1::new();
                for part in parts { ctx.update(part); }
                let mut digest = ctx.finalize();
                output[..20].copy_from_slice(&digest);
                low::zeroise(&mut digest);
            }
            Self::Sha256 => {
                let mut ctx = Sha256::new();
                for part in parts { ctx.update(part); }
                let mut digest = ctx.finish();
                output[..32].copy_from_slice(digest.as_ref());
                low::zeroise(digest.as_mut());
            }
            Self::Sha384 => {
                let mut ctx = Sha384::new();
                for part in parts { ctx.update(part); }
                let mut digest = ctx.finish();
                output[..48].copy_from_slice(digest.as_ref());
                low::zeroise(digest.as_mut());
            }
            Self::Sha512 => {
                let mut ctx = Sha512::new();
                for part in parts { ctx.update(part); }
                let mut digest = ctx.finish();
                output.copy_from_slice(digest.as_ref());
                low::zeroise(digest.as_mut());
            }
            Self::Sha3_256 => {
                let mut ctx = Sha3_256Context::new();
                for part in parts { ctx.update(part); }
                let mut digest = ctx.finish();
                output[..32].copy_from_slice(&digest);
                low::zeroise(&mut digest);
            }
            Self::Sha3_384 => {
                let mut ctx = Sha3_384Context::new();
                for part in parts { ctx.update(part); }
                let mut digest = ctx.finish();
                output[..48].copy_from_slice(&digest);
                low::zeroise(&mut digest);
            }
            Self::Sha3_512 => {
                let mut ctx = Sha3_512Context::new();
                for part in parts { ctx.update(part); }
                let mut digest = ctx.finish();
                output.copy_from_slice(&digest);
                low::zeroise(&mut digest);
            }
        }
    }
}

/// OAEP's message hash and independently selected MGF1 hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OaepParameters {
    /// Hash used for the label and seed length.
    pub digest: OaepDigest,
    /// Hash used by MGF1.
    pub mgf1_digest: OaepDigest,
}

struct SecretBytes<const N: usize>([u8; N]);
impl<const N: usize> Drop for SecretBytes<N> {
    fn drop(&mut self) { low::zeroise(&mut self.0); }
}

fn mgf1_xor(hash: OaepDigest, seed: &[u8], out: &mut [u8]) {
    let mut digest = SecretBytes([0; 64]);
    for (counter, chunk) in out.chunks_mut(hash.size()).enumerate() {
        hash.hash(&[seed, &(counter as u32).to_be_bytes()], &mut digest.0);
        for (value, mask) in chunk.iter_mut().zip(&digest.0) { *value ^= *mask; }
    }
}

/// An RSA public key for OAEP encryption.
pub struct OaepPublicKey(VerifyingKey);

impl core::fmt::Debug for OaepPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OaepPublicKey").finish_non_exhaustive()
    }
}

impl OaepPublicKey {
    /// Parse a PKCS#1 DER public key.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, Error> {
        VerifyingKey::from_pkcs1_der(der).map(Self)
    }

    /// The ciphertext size in bytes.
    pub fn modulus_len_bytes(&self) -> usize { self.0.0.modulus_len_bytes() }

    /// Encrypt one message with a fresh random OAEP seed into `out`.
    ///
    /// Returns `WrongLength` if the message or output buffer does not fit.
    /// Returns `RngFailed` if the system random source fails.
    pub fn encrypt<'a>(&self, message: &[u8], label: &[u8], params: OaepParameters,
                       out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        let k = self.modulus_len_bytes();
        let h = params.digest.size();
        if out.len() < k || message.len() > k.saturating_sub(2 * h + 2) || k < 2 * h + 2 {
            return Err(Error::WrongLength);
        }
        let mut encoded = SecretBytes([0u8; MAX_PUBLIC_MODULUS_BYTES]);
        let em = &mut encoded.0[..k];
        let (_, tail) = em.split_at_mut(1);
        let (seed, db) = tail.split_at_mut(h);
        let mut label_hash = SecretBytes([0u8; 64]);
        params.digest.hash(&[label], &mut label_hash.0);
        db[..h].copy_from_slice(&label_hash.0[..h]);
        let separator = db.len() - message.len() - 1;
        db[separator] = 1;
        db[separator + 1..].copy_from_slice(message);
        SystemRandom.fill(seed)?;
        mgf1_xor(params.mgf1_digest, seed, db);
        mgf1_xor(params.mgf1_digest, db, seed);
        low::ct::secret_slice(em);
        let value = PosInt::from_bytes_at_width(em, &self.0.0.n)?;
        let ciphertext = low::ct::into_public(self.0.0.public_op_reduced(value));
        let mut encoded_ciphertext = [0u8; MAX_PUBLIC_MODULUS_BYTES];
        let bytes = ciphertext.to_bytes(&mut encoded_ciphertext)?;
        out[..k].copy_from_slice(&bytes[bytes.len() - k..]);
        Ok(&out[..k])
    }
}

/// An RSA private key for OAEP decryption.
pub struct OaepPrivateKey(SigningKey);

impl core::fmt::Debug for OaepPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OaepPrivateKey").finish_non_exhaustive()
    }
}

impl OaepPrivateKey {
    /// Parse a PKCS#1 DER private key.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, Error> {
        SigningKey::from_pkcs1_der(der).map(Self)
    }

    /// Parse a PKCS#8 DER private key.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        SigningKey::from_pkcs8_der(der).map(Self)
    }

    /// Return the corresponding public encryption key.
    pub fn public_key(&self) -> OaepPublicKey { OaepPublicKey(self.0.public_key()) }

    /// The ciphertext size in bytes.
    pub fn modulus_len_bytes(&self) -> usize { self.0.modulus_len_bytes() }

    /// Decrypt one message. Invalid ciphertext, label, or padding returns `DecryptFailed`.
    /// The plaintext is written only after validation succeeds.
    pub fn decrypt<'a>(&self, ciphertext: &[u8], label: &[u8], params: OaepParameters,
                       out: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let _entry = Entry::new_secret();
        let k = self.modulus_len_bytes();
        let h = params.digest.size();
        if ciphertext.len() != k || k < 2 * h + 2 { return Err(Error::DecryptFailed); }
        let value = PosInt::from_bytes(ciphertext).map_err(|_| Error::DecryptFailed)?;
        let plaintext = self.0.0.blinded_private_op(&value).map_err(|_| Error::DecryptFailed)?;
        let mut encoded = SecretBytes([0u8; MAX_PUBLIC_MODULUS_BYTES]);
        let len = plaintext.to_bytes(&mut encoded.0).map_err(|_| Error::DecryptFailed)?.len();
        let em = &mut encoded.0[len - k..len];
        let (leading, tail) = em.split_at_mut(1);
        let (seed, db) = tail.split_at_mut(h);
        mgf1_xor(params.mgf1_digest, db, seed);
        mgf1_xor(params.mgf1_digest, seed, db);
        let mut label_hash = SecretBytes([0u8; 64]);
        params.digest.hash(&[label], &mut label_hash.0);
        let mut valid = leading[0].ct_eq(&0) & db[..h].ct_eq(&label_hash.0[..h]);
        let mut looking = Choice::from(1);
        let mut start = 0u32;
        for (index, byte) in db[h..].iter().enumerate() {
            let zero = byte.ct_eq(&0);
            let one = byte.ct_eq(&1);
            valid &= !looking | zero | one;
            start = u32::conditional_select(&start, &((index + 1) as u32), looking & one);
            looking &= !one;
        }
        valid &= !looking;
        if !low::ct::into_public(bool::from(valid)) { return Err(Error::DecryptFailed); }
        let start = low::ct::into_public(start);
        let message = &db[h + start as usize..];
        if out.len() < message.len() { return Err(Error::WrongLength); }
        out[..message.len()].copy_from_slice(message);
        low::ct::public_slice(&out[..message.len()]);
        Ok(&out[..message.len()])
    }
}

#[cfg(all(test, feature = "__ctgrind"))]
mod ct_tests {
    use super::{OaepDigest, OaepParameters, OaepPrivateKey};
    use crate::Error;

    #[test]
    fn decrypt_valid_vector_and_reject_wrong_label() {
        let key = OaepPrivateKey::from_pkcs8_der(include_bytes!("../../tests/fixtures/wycheproof-oaep-sha256-sha1.pk8")).unwrap();
        let ciphertext = include_bytes!("../../tests/fixtures/wycheproof-oaep-sha256-sha1-9.ct");
        let label: Vec<u8> = (0..20).collect();
        let params = OaepParameters { digest: OaepDigest::Sha256, mgf1_digest: OaepDigest::Sha1 };
        let mut out = [0u8; 256];
        assert_eq!(key.decrypt(ciphertext, &label, params, &mut out).unwrap(), b"123400");
        assert_eq!(key.decrypt(ciphertext, b"wrong label", params, &mut out), Err(Error::DecryptFailed));
    }
}
