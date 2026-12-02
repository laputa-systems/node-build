use pkcs8::der::{Encode, asn1::OctetStringRef};
use pkcs8::pkcs5::{EncryptionScheme, pbes2};
use zeroize::{Zeroize, Zeroizing};

use crate::keys::Ed25519Key;

pub struct EncryptedPrivateKey(pub(crate) Vec<u8>);
pub struct DecryptedPrivateKey(pub(crate) Zeroizing<Vec<u8>>);

pub(crate) enum PlaintextResult {
    Key(DecryptedPrivateKey),
    Unsupported,
    Invalid,
}

pub(crate) enum DecryptResult {
    Ed25519(Ed25519Key),
    Other,
    Unsupported,
    Invalid,
}

pub(crate) fn decrypt_der(der: &[u8], password: &[u8]) -> PlaintextResult {
    let Ok(info) = pkcs8::EncryptedPrivateKeyInfoRef::try_from(der) else { return PlaintextResult::Unsupported };
    let EncryptionScheme::Pbes2(params) = info.encryption_algorithm else { return PlaintextResult::Unsupported };
    if !matches!(params.encryption,
        pbes2::EncryptionScheme::Aes128Cbc { .. } |
        pbes2::EncryptionScheme::Aes192Cbc { .. } |
        pbes2::EncryptionScheme::Aes256Cbc { .. }) {
        return PlaintextResult::Unsupported;
    }
    match &params.kdf {
        pbes2::Kdf::Pbkdf2(kdf) => {
            if kdf.iteration_count == 0 || kdf.iteration_count > pbes2::Pbkdf2Params::MAX_ITERATION_COUNT {
                return PlaintextResult::Unsupported;
            }
        }
        pbes2::Kdf::Scrypt(kdf) => {
            if crate::scrypt_params(kdf.cost_parameter, u64::from(kdf.block_size), u64::from(kdf.parallelization), 0).is_none() {
                return PlaintextResult::Unsupported;
            }
        }
        _ => return PlaintextResult::Unsupported,
    }
    let mut buffer = Zeroizing::new(info.encrypted_data.as_bytes().to_vec());
    let Ok(plaintext) = params.decrypt_in_place(password, &mut buffer) else { return PlaintextResult::Invalid };
    let len = plaintext.len();
    if pkcs8::PrivateKeyInfoRef::try_from(plaintext).is_err() { return PlaintextResult::Invalid; }
    buffer[len..].zeroize();
    buffer.truncate(len);
    PlaintextResult::Key(DecryptedPrivateKey(buffer))
}

pub(crate) fn decrypt(der: &[u8], password: &[u8]) -> DecryptResult {
    let plaintext = match decrypt_der(der, password) {
        PlaintextResult::Key(value) => value,
        PlaintextResult::Unsupported => return DecryptResult::Unsupported,
        PlaintextResult::Invalid => return DecryptResult::Invalid,
    };
    let Ok(private) = pkcs8::PrivateKeyInfoRef::try_from(plaintext.0.as_slice()) else { return DecryptResult::Invalid };
    if private.algorithm.oid != pkcs8::ObjectIdentifier::new_unwrap("1.3.101.112") {
        return DecryptResult::Other;
    }
    match Ed25519Key::private_pkcs8(&plaintext.0) {
        Some(key) => DecryptResult::Ed25519(key),
        None => DecryptResult::Invalid,
    }
}

pub(crate) fn encrypt(key: &Ed25519Key, cipher: i32, password: &[u8]) -> Option<EncryptedPrivateKey> {
    let plaintext = key.export_private_pkcs8()?;
    encrypt_der(&plaintext, cipher, password)
}

pub(crate) fn encrypt_der(plaintext: &[u8], cipher: i32, password: &[u8]) -> Option<EncryptedPrivateKey> {
    pkcs8::PrivateKeyInfoRef::try_from(plaintext).ok()?;
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    graviola::random::fill(&mut salt).ok()?;
    graviola::random::fill(&mut iv).ok()?;
    let kdf = pbes2::Pbkdf2Params::hmac_sha256(2048, &salt).ok()?.into();
    let encryption = match cipher {
        1 => pbes2::EncryptionScheme::Aes128Cbc { iv },
        2 => pbes2::EncryptionScheme::Aes192Cbc { iv },
        3 => pbes2::EncryptionScheme::Aes256Cbc { iv },
        _ => return None,
    };
    let params = pbes2::Parameters { kdf, encryption };
    let mut buffer = Zeroizing::new(vec![0u8; plaintext.len().checked_add(16)?]);
    buffer[..plaintext.len()].copy_from_slice(&plaintext);
    let ciphertext = params.encrypt_in_place(password, &mut buffer, plaintext.len()).ok()?;
    let info = pkcs8::EncryptedPrivateKeyInfo {
        encryption_algorithm: params.into(),
        encrypted_data: OctetStringRef::new(ciphertext).ok()?,
    };
    Some(EncryptedPrivateKey(info.to_der().ok()?))
}

#[cfg(test)]
mod tests {
    use super::{DecryptResult, decrypt, encrypt, encrypt_der};
    use crate::keys::Ed25519Key;

    #[test]
    fn imports_openssl_pkcs8_and_rejects_wrong_password() {
        let encoded = "3081a3305f06092a864886f70d01050d3052303106092a864886f70d01050c302404105e04e7760098a4c85847d4e621db2dfd02020800300c06082a864886f70d02090500301d060960864801650304012a04103dd043bb42c14429af2cd9cecb00b8cb0440a9e5758c79e057dd171db35275dbe5a3490b1429d3c6b3836d2d9d326a9c900acc9800c0403c95874e4a0efb6016d0b7800543b0ea40d5900c0ed05ed614b539";
        let der: Vec<u8> = encoded.as_bytes().as_chunks::<2>().0.iter().map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()
        }).collect();
        let DecryptResult::Ed25519(key) = decrypt(&der, b"test-passphrase") else { panic!("valid PKCS8") };
        assert_eq!(key.public_bytes(), [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
            0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
        ]);
        assert!(matches!(decrypt(&der, b"wrong"), DecryptResult::Invalid));
    }

    #[test]
    fn identifies_an_encrypted_non_ed25519_key() {
        use pkcs8::der::{Encode, asn1::OctetStringRef};
        use pkcs8::pkcs5::pbes2;
        use zeroize::Zeroizing;

        let key = Ed25519Key::private_seed(&[42; 32]).unwrap();
        let mut plaintext = key.export_private_pkcs8().unwrap();
        plaintext[11] = 0x6e;
        let params = pbes2::Parameters::generate_pbkdf2_sha256_aes256cbc(2048, &[7; 16], [8; 16]).unwrap();
        let mut buffer = Zeroizing::new(vec![0u8; plaintext.len() + 16]);
        buffer[..plaintext.len()].copy_from_slice(&plaintext);
        let ciphertext = params.encrypt_in_place(b"password", &mut buffer, plaintext.len()).unwrap();
        let info = pkcs8::EncryptedPrivateKeyInfo {
            encryption_algorithm: params.into(),
            encrypted_data: OctetStringRef::new(ciphertext).unwrap(),
        };
        assert!(matches!(decrypt(&info.to_der().unwrap(), b"password"), DecryptResult::Other));
    }

    #[test]
    fn generic_decryption_borrows_plaintext_until_free() {
        use crate::{gshim_pbe_decrypt_pkcs8, gshim_pbe_decrypted_data, gshim_pbe_decrypted_free};
        let key = Ed25519Key::private_seed(&[42; 32]).unwrap();
        let original = key.export_private_pkcs8().unwrap();
        let encrypted = encrypt_der(&original, 3, b"a\0b").unwrap();
        let mut handle = core::ptr::null_mut();
        // SAFETY: live input buffers and a distinct writable slot are supplied.
        unsafe {
            assert_eq!(gshim_pbe_decrypt_pkcs8(encrypted.0.as_ptr(), encrypted.0.len(), b"a\0b".as_ptr(), 3, &mut handle), 1);
            let mut len = 0;
            let data = gshim_pbe_decrypted_data(handle, &mut len);
            assert_eq!(core::slice::from_raw_parts(data, len), original.as_slice());
            gshim_pbe_decrypted_free(handle);
            handle = core::ptr::dangling_mut();
            assert_eq!(gshim_pbe_decrypt_pkcs8(encrypted.0.as_ptr(), encrypted.0.len(), b"bad".as_ptr(), 3, &mut handle), -1);
            assert!(handle.is_null());
        }
    }

    #[test]
    fn aes_cbc_roundtrips_with_binary_and_empty_passwords() {
        let key = Ed25519Key::private_seed(&[42; 32]).unwrap();
        for cipher in 1..=3 {
            for password in [&b""[..], &b"test\0password"[..]] {
                let encrypted = encrypt(&key, cipher, password).unwrap();
                let DecryptResult::Ed25519(result) = decrypt(&encrypted.0, password) else { panic!("valid PKCS8") };
                assert_eq!(result.public_bytes(), key.public_bytes());
            }
        }
        assert!(encrypt(&key, 0, b"password").is_none());
        assert!(encrypt_der(b"invalid PKCS8", 1, b"password").is_none());
        let plaintext = key.export_private_pkcs8().unwrap();
        let encoded = encrypt_der(&plaintext, 3, b"password").unwrap();
        assert!(matches!(decrypt(&encoded.0, b"password"), DecryptResult::Ed25519(_)));
    }
}
