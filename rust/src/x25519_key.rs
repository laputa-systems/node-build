use graviola::key_agreement::x25519::{PublicKey, StaticPrivateKey};
use zeroize::Zeroizing;
use x509_parser::der_parser::asn1_rs::{FromBer, Oid};

enum KeyMaterial {
    Private(StaticPrivateKey),
    Public(PublicKey),
}

pub struct X25519Key(KeyMaterial);

impl core::fmt::Debug for X25519Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("X25519Key(..)")
    }
}

impl X25519Key {
    pub(crate) fn generate() -> Option<Self> {
        StaticPrivateKey::new_random().ok().map(|key| Self(KeyMaterial::Private(key)))
    }

    pub(crate) fn private(bytes: &[u8]) -> Option<Self> {
        StaticPrivateKey::try_from_slice(bytes).ok().map(|key| Self(KeyMaterial::Private(key)))
    }

    pub(crate) fn public(bytes: &[u8]) -> Option<Self> {
        PublicKey::try_from_slice(bytes).ok().map(|key| Self(KeyMaterial::Public(key)))
    }

    pub(crate) fn import_spki(der: &[u8]) -> Result<Option<Self>, ()> {
        let (0x30, content, _) = crate::x509::tlv(der).ok_or(())? else { return Err(()) };
        let (0x30, algorithm, rest) = crate::x509::tlv(content).ok_or(())? else { return Err(()) };
        let (parameters, oid) = Oid::from_ber(algorithm).map_err(|_| ())?;
        if !oid.iter().is_some_and(|arcs| arcs.eq([1, 3, 101, 110])) { return Ok(None); }
        if !parameters.is_empty() { return Err(()); }
        let (tag, content, rest) = crate::x509::tlv(rest).ok_or(())?;
        let mut bits = Vec::new();
        if !rest.is_empty() || crate::keys::append_spki_bits(tag, content, 0, &mut bits).is_none() {
            return Err(());
        }
        Self::public(&bits).map(Some).ok_or(())
    }

    pub(crate) fn import_pkcs8(input: &[u8]) -> Result<Self, crate::keys::PrivateKeyError> {
        use crate::key_classifier::{pkcs8_attributes, take};
        use crate::keys::PrivateKeyError::{InvalidKey, InvalidVersion};
        let (body, _, _) = take(input, 0x30).ok_or(InvalidKey)?;
        let (version, _, rest) = take(body, 0x02).ok_or(InvalidKey)?;
        let (algorithm, _, rest) = take(rest, 0x30).ok_or(InvalidKey)?;
        let (parameters, oid) = Oid::from_ber(algorithm).map_err(|_| InvalidKey)?;
        if !parameters.is_empty() || !oid.iter().is_some_and(|arcs| arcs.eq([1, 3, 101, 110])) {
            return Err(InvalidKey);
        }
        let (tag, payload, mut rest) = crate::x509::tlv(rest).ok_or(InvalidKey)?;
        let mut encoded = Zeroizing::new(Vec::with_capacity(34));
        crate::keys::append_private_octets(tag, payload, 0, &mut encoded).ok_or(InvalidKey)?;
        let seed = encoded.strip_prefix(&[0x04, 32]).ok_or(InvalidKey)?;
        if rest.first() == Some(&0xa0) {
            let (_, encoded, remaining) = take(rest, 0xa0).ok_or(InvalidKey)?;
            pkcs8_attributes(encoded).ok_or(InvalidKey)?;
            rest = remaining;
        }
        if version != [0] && version != [1] { return Err(InvalidVersion); }
        let key = Self::private(seed).ok_or(InvalidKey)?;
        if rest.is_empty() { return Ok(key); }
        let (bits, _, trailing) = take(rest, 0x81).ok_or(InvalidKey)?;
        if !trailing.is_empty() { return Err(InvalidKey); }
        if version != [1] { return Err(InvalidVersion); }
        if bits.strip_prefix(&[0]) != Some(&key.public_bytes()) { return Err(InvalidKey); }
        Ok(key)
    }

    pub(crate) fn public_bytes(&self) -> [u8; 32] {
        match &self.0 {
            KeyMaterial::Private(key) => key.public_key().as_bytes(),
            KeyMaterial::Public(key) => key.as_bytes(),
        }
    }

    pub(crate) fn private_bytes(&self) -> Option<Zeroizing<[u8; 32]>> {
        match &self.0 {
            KeyMaterial::Private(key) => Some(Zeroizing::new(key.as_bytes())),
            KeyMaterial::Public(_) => None,
        }
    }

    pub(crate) fn agree(&self, peer: &Self) -> Option<Zeroizing<[u8; 32]>> {
        let KeyMaterial::Private(key) = &self.0 else { return None };
        let peer = PublicKey::from_array(&peer.public_bytes());
        key.diffie_hellman(&peer).ok().map(|secret| Zeroizing::new(secret.as_bytes()))
    }

    fn kem_secret(&self, peer: &Self, ciphertext: &[u8; 32], recipient: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
        let dh = self.agree(peer)?;
        let mut ikm = Zeroizing::new(Vec::from(&b"HPKE-v1KEM\x00\x20eae_prk"[..]));
        ikm.extend_from_slice(&*dh);
        let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(None, &ikm);
        let mut info = Vec::from(&b"\x00\x20HPKE-v1KEM\x00\x20shared_secret"[..]);
        info.extend_from_slice(ciphertext);
        info.extend_from_slice(recipient);
        let mut secret = Zeroizing::new([0; 32]);
        hkdf.expand(&info, &mut *secret).ok()?;
        Some(secret)
    }

    pub(crate) fn encapsulate(&self) -> Option<([u8; 32], Zeroizing<[u8; 32]>)> {
        let ephemeral = Self::generate()?;
        let ciphertext = ephemeral.public_bytes();
        let secret = ephemeral.kem_secret(self, &ciphertext, &self.public_bytes())?;
        Some((ciphertext, secret))
    }

    pub(crate) fn decapsulate(&self, ciphertext: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        let ciphertext: &[u8; 32] = ciphertext.try_into().ok()?;
        let peer = Self::public(ciphertext)?;
        self.kem_secret(&peer, ciphertext, &self.public_bytes())
    }

    pub(crate) fn public_spki(&self) -> Vec<u8> {
        let mut result = Vec::from([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00]);
        result.extend_from_slice(&self.public_bytes());
        result
    }

    pub(crate) fn private_pkcs8(&self) -> Option<Zeroizing<Vec<u8>>> {
        let mut result = Zeroizing::new(Vec::from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03,
                                                  0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]));
        result.extend_from_slice(&*self.private_bytes()?);
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::X25519Key;

    #[test]
    fn rfc7748_agreement_and_zero_peer() {
        let scalar = b"\xa5\x46\xe3\x6b\xf0\x52\x7c\x9d\x3b\x16\x15\x4b\x82\x46\x5e\xdd\x62\x14\x4c\x0a\xc1\xfc\x5a\x18\x50\x6a\x22\x44\xba\x44\x9a\xc4";
        let point = b"\xe6\xdb\x68\x67\x58\x30\x30\xdb\x35\x94\xc1\xa4\x24\xb1\x5f\x7c\x72\x66\x24\xec\x26\xb3\x35\x3b\x10\xa9\x03\xa6\xd0\xab\x1c\x4c";
        let private = X25519Key::private(scalar).unwrap();
        let peer = X25519Key::public(point).unwrap();
        assert_eq!(&private.agree(&peer).unwrap()[..], b"\xc3\xda\x55\x37\x9d\xe9\xc6\x90\x8e\x94\xea\x4d\xf2\x8d\x08\x4f\x32\xec\xcf\x03\x49\x1c\x71\xf7\x54\xb4\x07\x55\x77\xa2\x85\x52");
        assert!(private.agree(&X25519Key::public(&[0; 32]).unwrap()).is_none());
        assert!(peer.agree(&private).is_none());
    }

    #[test]
    fn generated_keys_agree_and_export_raw() {
        let alice = X25519Key::generate().unwrap();
        let bob = X25519Key::generate().unwrap();
        let alice_public = X25519Key::public(&alice.public_bytes()).unwrap();
        let bob_public = X25519Key::public(&bob.public_bytes()).unwrap();
        assert_eq!(&*alice.agree(&bob_public).unwrap(), &*bob.agree(&alice_public).unwrap());
        assert!(X25519Key::private(&[0; 31]).is_none());
        assert!(X25519Key::public(&[0; 33]).is_none());
        assert!(alice_public.private_bytes().is_none());
        assert_eq!(X25519Key::private(&*alice.private_bytes().unwrap()).unwrap().public_bytes(), alice.public_bytes());
        assert_eq!(X25519Key::import_spki(&alice.public_spki()).unwrap().unwrap().public_bytes(), alice.public_bytes());
        assert_eq!(X25519Key::import_pkcs8(&alice.private_pkcs8().unwrap()).ok().unwrap().public_bytes(), alice.public_bytes());
        let (ciphertext, secret) = alice_public.encapsulate().unwrap();
        assert_eq!(&*secret, &*alice.decapsulate(&ciphertext).unwrap());
        assert!(alice_public.decapsulate(&ciphertext).is_none());
        assert!(alice.decapsulate(&ciphertext[..31]).is_none());
        assert!(alice.decapsulate(&[0; 32]).is_none());
    }

    #[test]
    fn ffi_handles_agree_and_refuse_private_export_from_public() {
        use crate::{gshim_x25519_agree, gshim_x25519_export, gshim_x25519_free,
                    gshim_x25519_generate, gshim_x25519_public_only, gshim_x25519_public_raw};
        let alice = gshim_x25519_generate();
        let bob = gshim_x25519_generate();
        assert!(!alice.is_null() && !bob.is_null());
        // SAFETY: handles remain live and all fixed-size buffers have the required lengths.
        unsafe {
            let alice_public = gshim_x25519_public_only(alice);
            let bob_public = gshim_x25519_public_only(bob);
            let mut first = [0; 32];
            let mut second = [0; 32];
            assert_eq!(gshim_x25519_agree(alice, bob_public, first.as_mut_ptr()), 1);
            assert_eq!(gshim_x25519_agree(bob, alice_public, second.as_mut_ptr()), 1);
            assert_eq!(first, second);
            assert_eq!(gshim_x25519_export(alice_public, 2, first.as_mut_ptr(), 32), 0);
            let zero = gshim_x25519_public_raw([0; 32].as_ptr());
            assert_eq!(gshim_x25519_agree(alice, zero, first.as_mut_ptr()), 0);
            for key in [alice, bob, alice_public, bob_public, zero] { gshim_x25519_free(key); }
        }
    }
}
