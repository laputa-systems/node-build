use crate::rsa_key::{RsaMaterial, gshim_rsa_free, gshim_rsa_import_pkcs1, gshim_rsa_oaep_key, gshim_rsa_public_only};

#[test]
fn experimental_owned_generation_keeps_odd_width_and_pss_restrictions() {
    let key = crate::rsa_key::gshim_rsa_generate(2049, 3, 1, 1, 2, 32);
    assert!(!key.is_null());
    let (mut bits, mut exponent) = (0, 0);
    // SAFETY: key and the disjoint output pointers remain live for the call.
    assert_eq!(unsafe { crate::rsa_key::gshim_rsa_public_details(key, &mut bits, &mut exponent) }, 1);
    assert_eq!((bits, exponent), (2049, 3));
    let (mut hash, mut mgf, mut salt) = (0, 0, 0);
    // SAFETY: key and disjoint output pointers remain live for the call.
    assert_eq!(unsafe { crate::rsa_key::gshim_rsa_pss_details(key, &mut hash, &mut mgf, &mut salt) }, 2);
    assert_eq!((hash, mgf, salt), (1, 2, 32));
    // SAFETY: the key is released exactly once.
    unsafe { gshim_rsa_free(key); }
    assert!(crate::rsa_key::gshim_rsa_generate(2047, 65537, 0, 0, 0, -1).is_null());
    assert!(crate::rsa_key::gshim_rsa_generate(2049, 2, 0, 0, 0, -1).is_null());
}

#[test]
fn generated_projection_retains_charge_after_job_and_private_release() {
    let key = crate::rsa_key::gshim_rsa_generate(2048, 65537, 0, 0, 0, -1);
    assert!(!key.is_null());
    // SAFETY: key remains live through both operations.
    let public = unsafe { gshim_rsa_public_only(key) };
    assert!(!public.is_null());
    // SAFETY: key is a live generated private handle.
    unsafe { crate::rsa_key::gshim_rsa_generation_finish(key); }
    // SAFETY: key and public are independent owned handles, released once.
    unsafe { gshim_rsa_free(key); }
    let (mut bits, mut exponent) = (0, 0);
    // SAFETY: the public handle remains live and outputs are disjoint.
    assert_eq!(unsafe { crate::rsa_key::gshim_rsa_public_details(public, &mut bits, &mut exponent) }, 1);
    assert_eq!((bits, exponent), (2048, 65537));
    unsafe { gshim_rsa_free(public); }
}

#[test]
fn experimental_wide_key_matches_stock_signature_and_oaep() {
    use sha2::{Digest, Sha256};
    let der = include_bytes!("../../tests/fixtures/crypto/rsa8256.stock.pkcs1.der");
    // SAFETY: fixture bytes are readable for the call.
    let key = unsafe { gshim_rsa_import_pkcs1(1, der.as_ptr(), der.len()) };
    assert!(!key.is_null());
    let (mut bits, mut exponent) = (0, 0);
    // SAFETY: key and disjoint outputs remain live.
    assert_eq!(unsafe { crate::rsa_key::gshim_rsa_public_details(key, &mut bits, &mut exponent) }, 1);
    assert_eq!((bits, exponent), (8256, 65537));
    let hash = Sha256::digest(b"wide rsa interop");
    let mut signature = [0u8; 1032];
    let mut length = 0;
    // SAFETY: the key and disjoint buffers remain valid for the call.
    assert_eq!(unsafe { crate::rsa_key::gshim_rsa_sign_prehashed(key, 1, 1, -1,
        hash.as_ptr(), hash.len(), signature.as_mut_ptr(), signature.len(), &mut length) }, 1);
    assert_eq!(&signature[..length], include_bytes!("../../tests/fixtures/crypto/rsa8256.stock.pkcs1.sig"));
    // SAFETY: the key and input buffers remain readable.
    assert_eq!(unsafe { crate::rsa_key::gshim_rsa_verify_prehashed(key, 1, 1, -1,
        hash.as_ptr(), hash.len(), signature.as_ptr(), length) }, 1);
    let stock_pss = include_bytes!("../../tests/fixtures/crypto/rsa8256.stock.pss.sig");
    // SAFETY: the key and input buffers remain readable.
    assert_eq!(unsafe { crate::rsa_key::gshim_rsa_verify_prehashed(key, 1, 6, 32,
        hash.as_ptr(), hash.len(), stock_pss.as_ptr(), stock_pss.len()) }, 1);
    let message = b"wide raw message";
    // SAFETY: the key and disjoint buffers remain valid.
    assert_eq!(unsafe { crate::rsa_key::gshim_rsa_pkcs1_message(key, 1, message.as_ptr(), message.len(),
        signature.as_mut_ptr(), signature.len(), &mut length) }, 1);
    assert_eq!(&signature[..length], include_bytes!("../../tests/fixtures/crypto/rsa8256.stock.message.sig"));
    let ciphertext = include_bytes!("../../tests/fixtures/crypto/rsa8256.stock.oaep.bin");
    let label = b"wide label";
    let mut plaintext = [0xa5u8; 64];
    // SAFETY: the key and disjoint buffers remain valid for the call.
    assert_eq!(unsafe { gshim_rsa_oaep_key(key, 0, 2, 2, label.as_ptr(), label.len(),
        ciphertext.as_ptr(), ciphertext.len(), plaintext.as_mut_ptr(), plaintext.len(), &mut length) }, 1);
    assert_eq!(&plaintext[..length], b"wide oaep stock");
    // SAFETY: the key is released exactly once.
    unsafe { gshim_rsa_free(key); }
}

#[test]
fn experimental_raw_rsa_keeps_outputs_on_failure() {
    let der = include_bytes!("../../tests/fixtures/oaep-rsa-private.der");
    // SAFETY: fixture bytes remain readable.
    let key = unsafe { gshim_rsa_import_pkcs1(1, der.as_ptr(), der.len()) };
    assert!(!key.is_null());
    // SAFETY: the key remains live for the call.
    let width = unsafe { crate::rsa_key::gshim_rsa_modulus_len(key) };
    let mut input = vec![0u8; width];
    input[width - 1] = 42;
    let mut output = vec![0xa5; width];
    let mut length = 99;
    // SAFETY: all buffers and outputs are valid and disjoint.
    assert_eq!(unsafe { crate::rsa_key::gshim_rsa_raw(key, 1, input.as_ptr(), width,
        output.as_mut_ptr(), width - 1, &mut length) }, 0);
    assert_eq!(length, 0);
    assert!(output.iter().all(|&b| b == 0xa5));
    input.fill(0xff);
    // SAFETY: all buffers and outputs are valid and disjoint.
    assert_eq!(unsafe { crate::rsa_key::gshim_rsa_raw(key, 1, input.as_ptr(), width,
        output.as_mut_ptr(), width, &mut length) }, 2);
    assert_eq!(length, 0);
    assert!(output.iter().all(|&b| b == 0xa5));
    // SAFETY: the key is released exactly once.
    unsafe { gshim_rsa_free(key); }
}

#[test]
fn experimental_public_operations_preserve_stock_16384_bit_boundary() {
    for bits in [16384usize, 16385] {
        let width = bits.div_ceil(8);
        let mut modulus = vec![0u8; width];
        modulus[0] = 1 << ((bits - 1) % 8);
        *modulus.last_mut().unwrap() = 1;
        let pad = usize::from(modulus[0] & 0x80 != 0);
        let encoded_modulus = width + pad;
        let mut body = vec![0x02, 0x82, (encoded_modulus >> 8) as u8, encoded_modulus as u8];
        if pad != 0 { body.push(0); }
        body.extend_from_slice(&modulus);
        body.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
        let mut der = vec![0x30, 0x82, (body.len() >> 8) as u8, body.len() as u8];
        der.extend_from_slice(&body);
        // SAFETY: the synthetic public-key bytes remain readable.
        let key = unsafe { gshim_rsa_import_pkcs1(0, der.as_ptr(), der.len()) };
        assert!(!key.is_null());
        let mut output = vec![0u8; width];
        let mut length = 0;
        // SAFETY: the key and disjoint buffers are valid for the call.
        let result = unsafe { gshim_rsa_oaep_key(key, 1, 2, 2, core::ptr::null(), 0,
            b"x".as_ptr(), 1, output.as_mut_ptr(), output.len(), &mut length) };
        assert_eq!(result, i32::from(bits == 16384));
        // SAFETY: the key is released exactly once.
        unsafe { gshim_rsa_free(key); }
    }
}

#[test]
fn import_and_public_projection_own_independent_handles() {
    let private_der = include_bytes!("../../tests/fixtures/oaep-rsa-private.der");
    let public_der = include_bytes!("../../tests/fixtures/oaep-rsa-public.der");
    // SAFETY: the immutable fixture bytes are valid for the call.
    let private = unsafe { gshim_rsa_import_pkcs1(1, private_der.as_ptr(), private_der.len()) };
    assert!(!private.is_null());
    let mut trailing = private_der.to_vec();
    trailing.extend_from_slice(b"trailing");
    // SAFETY: the input bytes remain readable for the call.
    let trailing_key = unsafe { gshim_rsa_import_pkcs1(1, trailing.as_ptr(), trailing.len()) };
    assert!(!trailing_key.is_null());
    // SAFETY: trailing_key is released once.
    unsafe { gshim_rsa_free(trailing_key); }
    use zeroize::Zeroize;
    trailing.zeroize();
    // SAFETY: private is live and retained for the call.
    let public = unsafe { gshim_rsa_public_only(private) };
    assert!(!public.is_null());
    let (mut bits, mut exponent) = (0, 0);
    // SAFETY: the handle and disjoint output pointers are valid.
    assert_eq!(unsafe { crate::rsa_key::gshim_rsa_public_details(public, &mut bits, &mut exponent) }, 1);
    assert_eq!((bits, exponent), (2048, 65537));
    // SAFETY: both handles are live; null is also accepted by the query.
    assert_eq!(unsafe { crate::rsa_key::gshim_rsa_modulus_len(private) }, 256);
    assert_eq!(unsafe { crate::rsa_key::gshim_rsa_modulus_len(public) }, 256);
    assert_eq!(unsafe { crate::rsa_key::gshim_rsa_modulus_len(core::ptr::null()) }, 0);
    // SAFETY: public is a live handle.
    assert!(matches!(unsafe { &*public }.material, RsaMaterial::Public(_) | RsaMaterial::Projected(_)));
    // SAFETY: public is live and retained for the call.
    let second_public = unsafe { gshim_rsa_public_only(public) };
    assert!(!second_public.is_null());
    let mut ciphertext = [0u8; 256];
    let mut length = 0;
    let mut wide_output = [0xa5u8; 1025];
    // SAFETY: the output is writable and larger than the live key modulus.
    assert_eq!(unsafe { gshim_rsa_oaep_key(public, 1, 2, 2, core::ptr::null(), 0,
        b"owned key".as_ptr(), 9, wide_output.as_mut_ptr(), wide_output.len(), &mut length) }, 1);
    assert_eq!(length, 256);
    assert!(wide_output[256..].iter().all(|&byte| byte == 0xa5));
    let mut too_short = [0xa5u8; 255];
    // SAFETY: the short output is writable and disjoint from the inputs.
    assert_eq!(unsafe { gshim_rsa_oaep_key(public, 1, 2, 2, core::ptr::null(), 0,
        b"owned key".as_ptr(), 9, too_short.as_mut_ptr(), too_short.len(), &mut length) }, 0);
    assert_eq!(too_short, [0xa5; 255]);
    // SAFETY: handles are live and all buffers are valid and disjoint.
    assert_eq!(unsafe { gshim_rsa_oaep_key(public, 1, 2, 2, core::ptr::null(), 0,
        b"owned key".as_ptr(), 9, ciphertext.as_mut_ptr(), ciphertext.len(), &mut length) }, 1);
    let mut small_plaintext = [0xa5u8; 9];
    let mut small_len = 0;
    // SAFETY: the nine-byte output is writable and disjoint from the ciphertext.
    assert_eq!(unsafe { gshim_rsa_oaep_key(private, 0, 2, 2, core::ptr::null(), 0,
        ciphertext.as_ptr(), length, small_plaintext.as_mut_ptr(), small_plaintext.len(), &mut small_len) }, 1);
    assert_eq!(&small_plaintext, b"owned key");
    assert_eq!(small_len, 9);
    let mut out = [0xa5u8; 256];
    let mut out_len = 0;
    // SAFETY: handles are live and all buffers are valid and disjoint.
    assert_eq!(unsafe { gshim_rsa_oaep_key(public, 0, 2, 2, core::ptr::null(), 0,
        ciphertext.as_ptr(), length, out.as_mut_ptr(), out.len(), &mut out_len) }, 0);
    assert_eq!(out, [0xa5; 256]);
    // SAFETY: handles are live and all buffers are valid and disjoint.
    assert_eq!(unsafe { gshim_rsa_oaep_key(private, 0, 2, 2, core::ptr::null(), 0,
        ciphertext.as_ptr(), length, out.as_mut_ptr(), out.len(), &mut out_len) }, 1);
    assert_eq!(&out[..out_len], b"owned key");
    // SAFETY: all handles are distinct and released once.
    unsafe { gshim_rsa_free(private); }
    // SAFETY: public remains owned after releasing private.
    unsafe { gshim_rsa_free(public); }
    // SAFETY: the second public handle remains independently owned.
    unsafe { gshim_rsa_free(second_public); }
    // SAFETY: the fixture bytes are valid for the call.
    let imported = unsafe { gshim_rsa_import_pkcs1(0, public_der.as_ptr(), public_der.len()) };
    assert!(!imported.is_null());
    // SAFETY: imported is released exactly once.
    unsafe { gshim_rsa_free(imported); }
    // SAFETY: the fixture bytes are valid and null is accepted by free.
    let wrong_type = unsafe { gshim_rsa_import_pkcs1(1, public_der.as_ptr(), public_der.len()) };
    assert!(wrong_type.is_null());
    // SAFETY: null is accepted by free.
    unsafe { gshim_rsa_free(wrong_type); }
}

#[test]
fn der_formats_roundtrip_and_public_cannot_export_private() {
    use crate::rsa_key::{gshim_rsa_export_der, gshim_rsa_import_der};
    let fixture = include_bytes!("../../tests/fixtures/oaep-rsa-private.der");
    // SAFETY: the fixture is readable for the call.
    let private = unsafe { gshim_rsa_import_der(2, fixture.as_ptr(), fixture.len()) };
    assert!(!private.is_null());
    // SAFETY: private is live.
    let public = unsafe { gshim_rsa_public_only(private) };
    assert!(!public.is_null());
    let mut der = [0u8; 8192];
    for format in 0..4 {
        let mut length = 0;
        // SAFETY: handle and disjoint output buffers are valid.
        assert_eq!(unsafe { gshim_rsa_export_der(private, format, der.as_mut_ptr(), der.len(), &mut length) }, 1);
        // SAFETY: encoded bytes are readable and remain valid.
        let imported = unsafe { gshim_rsa_import_der(format, der.as_ptr(), length) };
        assert!(!imported.is_null(), "format {format}");
        // SAFETY: imported is released once.
        unsafe { gshim_rsa_free(imported); }
    }
    der.fill(0xa5);
    let mut length = 1;
    // SAFETY: handle and disjoint output buffers are valid.
    assert_eq!(unsafe { gshim_rsa_export_der(private, 3, der.as_mut_ptr(), 8, &mut length) }, 0);
    assert_eq!(length, 0);
    assert_eq!(der, [0xa5; 8192]);
    length = 1;
    // SAFETY: handle and disjoint output buffers are valid.
    assert_eq!(unsafe { gshim_rsa_export_der(public, 3, der.as_mut_ptr(), der.len(), &mut length) }, 0);
    assert_eq!(length, 0);
    assert_eq!(der, [0xa5; 8192]);
    // SAFETY: both handles are released once.
    unsafe { gshim_rsa_free(public); }
    // SAFETY: the private handle is separately owned and released once.
    unsafe { gshim_rsa_free(private); }
}

#[test]
fn signature_modes_reject_invalid_signatures_and_public_signing() {
    use crate::rsa_key::{gshim_rsa_sign_prehashed, gshim_rsa_verify_prehashed};
    let fixture = include_bytes!("../../tests/fixtures/oaep-rsa-private.der");
    // SAFETY: fixture and returned handle are valid for these calls.
    let private = unsafe { gshim_rsa_import_pkcs1(1, fixture.as_ptr(), fixture.len()) };
    assert!(!private.is_null());
    // SAFETY: private is retained for the call.
    let public = unsafe { gshim_rsa_public_only(private) };
    assert!(!public.is_null());
    let hash = [0x42; 32];
    let mut short = [0xa5; 255];
    let mut length = usize::MAX;
    // SAFETY: the live key, digest, short output, and length slot are disjoint.
    assert_eq!(unsafe { gshim_rsa_sign_prehashed(private, 1, 1, -1, hash.as_ptr(), hash.len(),
        short.as_mut_ptr(), short.len(), &mut length) }, 0);
    assert_eq!(length, 0);
    assert_eq!(short, [0xa5; 255]);
    for (digest, hash_len) in [(1, 32), (2, 48), (3, 64), (4, 32), (5, 64), (8, 48)] {
        let hash = [0x42u8; 64];
        for (padding, salt) in [(1, -1), (6, -1), (6, -2), (6, 0)] {
            let mut signature = [0u8; 256];
            let mut length = 0;
            // SAFETY: all handles and buffers are live and disjoint.
            assert_eq!(unsafe { gshim_rsa_sign_prehashed(private, digest, padding, salt,
                hash.as_ptr(), hash_len, signature.as_mut_ptr(), signature.len(), &mut length) }, 1);
            // SAFETY: inputs are valid for the call.
            assert_eq!(unsafe { gshim_rsa_verify_prehashed(public, digest, padding, salt,
                hash.as_ptr(), hash_len, signature.as_ptr(), length) }, 1);
            signature[0] ^= 1;
            // SAFETY: inputs are valid for the call.
            assert_eq!(unsafe { gshim_rsa_verify_prehashed(public, digest, padding, salt,
                hash.as_ptr(), hash_len, signature.as_ptr(), length) }, 0);
            signature.fill(0xa5);
            length = 1;
            // SAFETY: all handles and buffers are live and disjoint.
            assert_eq!(unsafe { gshim_rsa_sign_prehashed(public, digest, padding, salt,
                hash.as_ptr(), hash_len, signature.as_mut_ptr(), signature.len(), &mut length) }, 0);
            assert_eq!(length, 0);
            assert_eq!(signature, [0xa5; 256]);
        }
    }
    // SAFETY: both handles are released exactly once.
    unsafe { gshim_rsa_free(public); }
    // SAFETY: the private handle is separately owned and released once.
    unsafe { gshim_rsa_free(private); }
}

#[test]
fn pkcs1_message_recovers_signature_data_and_preserves_failed_output() {
    use crate::rsa_key::gshim_rsa_pkcs1_message;
    let fixture = include_bytes!("../../tests/fixtures/oaep-rsa-private.der");
    // SAFETY: fixture is readable for the call.
    let private = unsafe { gshim_rsa_import_pkcs1(1, fixture.as_ptr(), fixture.len()) };
    assert!(!private.is_null());
    // SAFETY: private remains live for the call.
    let public = unsafe { gshim_rsa_public_only(private) };
    let mut signature = [0u8; 256];
    let mut length = 0;
    // SAFETY: handles and disjoint buffers are valid.
    assert_eq!(unsafe { gshim_rsa_pkcs1_message(private, 1, b"message".as_ptr(), 7,
        signature.as_mut_ptr(), signature.len(), &mut length) }, 1);
    let mut output = [0xa5; 256];
    let mut out_len = 0;
    // SAFETY: handles and disjoint buffers are valid.
    assert_eq!(unsafe { gshim_rsa_pkcs1_message(public, 2, signature.as_ptr(), length,
        output.as_mut_ptr(), output.len(), &mut out_len) }, 1);
    assert_eq!(&output[..out_len], b"message");
    let mut short = [0xa5; 6];
    // SAFETY: the live key, signature, short output, and length slot are disjoint.
    assert_eq!(unsafe { gshim_rsa_pkcs1_message(public, 2, signature.as_ptr(), length,
        short.as_mut_ptr(), short.len(), &mut out_len) }, 0);
    assert_eq!(out_len, 0);
    assert_eq!(short, [0xa5; 6]);
    signature[0] ^= 1;
    output.fill(0xa5);
    // SAFETY: handles and disjoint buffers are valid.
    assert_eq!(unsafe { gshim_rsa_pkcs1_message(public, 2, signature.as_ptr(), length,
        output.as_mut_ptr(), output.len(), &mut out_len) }, 0);
    assert_eq!(out_len, 0);
    assert_eq!(output, [0xa5; 256]);
    // SAFETY: both handles are separately owned and released once.
    unsafe { gshim_rsa_free(public); }
    // SAFETY: the private handle is separately owned and released once.
    unsafe { gshim_rsa_free(private); }
}

#[test]
fn pss_restrictions_survive_import_projection_export_and_operations() {
    use crate::rsa_key::{gshim_rsa_export_der, gshim_rsa_import_der, gshim_rsa_pkcs1_message,
                         gshim_rsa_pss_details, gshim_rsa_sign_prehashed, gshim_rsa_verify_prehashed};
    use sha2::{Digest, Sha256};
    let pk8 = include_bytes!("../../tests/fixtures/crypto/stock-pss-mgf384.pk8");
    let spki = include_bytes!("../../tests/fixtures/crypto/stock-pss-mgf384.spki");
    let signature = include_bytes!("../../tests/fixtures/crypto/stock-pss-mgf384.sig");
    let message = include_bytes!("../../tests/fixtures/crypto/stock-pss-mgf384.msg");
    let hash = Sha256::digest(message);
    // SAFETY: fixture bytes are readable during the call.
    let private = unsafe { gshim_rsa_import_der(3, pk8.as_ptr(), pk8.len()) };
    assert!(!private.is_null());
    // SAFETY: private is live for the call.
    let public = unsafe { gshim_rsa_public_only(private) };
    assert!(!public.is_null());
    for key in [private, public] {
        let (mut digest, mut mgf, mut salt) = (0, 0, 0);
        // SAFETY: key and disjoint output pointers are valid.
        assert_eq!(unsafe { gshim_rsa_pss_details(key, &mut digest, &mut mgf, &mut salt) }, 2);
        assert_eq!((digest, mgf, salt), (1, 2, 32));
        // SAFETY: key and readable input buffers are valid.
        assert_eq!(unsafe { gshim_rsa_verify_prehashed(key, 1, 6, -2,
            hash.as_ptr(), hash.len(), signature.as_ptr(), signature.len()) }, 1);
        // SAFETY: key and readable input buffers are valid.
        assert_eq!(unsafe { gshim_rsa_verify_prehashed(key, 1, 6, 48,
            hash.as_ptr(), hash.len(), signature.as_ptr(), signature.len()) }, 0);
        // SAFETY: key and readable input buffers are valid.
        assert_eq!(unsafe { gshim_rsa_verify_prehashed(key, 1, 1, -2,
            hash.as_ptr(), hash.len(), signature.as_ptr(), signature.len()) }, 0);
    }
    let mut der = [0u8; 8192];
    let mut len = 0;
    // SAFETY: handle and disjoint output buffers are valid.
    assert_eq!(unsafe { gshim_rsa_export_der(private, 3, der.as_mut_ptr(), der.len(), &mut len) }, 1);
    assert_eq!(&der[..len], pk8);
    // SAFETY: handle and disjoint output buffers are valid.
    assert_eq!(unsafe { gshim_rsa_export_der(public, 1, der.as_mut_ptr(), der.len(), &mut len) }, 1);
    assert_eq!(&der[..len], spki);
    // SAFETY: handle and disjoint output buffers are valid.
    assert_eq!(unsafe { gshim_rsa_export_der(private, 2, der.as_mut_ptr(), der.len(), &mut len) }, 0);
    let mut signed = [0u8; 256];
    // SAFETY: handle and disjoint input/output buffers are valid.
    assert_eq!(unsafe { gshim_rsa_oaep_key(public, 1, 2, 2, core::ptr::null(), 0,
        hash.as_ptr(), hash.len(), signed.as_mut_ptr(), signed.len(), &mut len) }, 0);
    // SAFETY: handle and disjoint input/output buffers are valid.
    assert_eq!(unsafe { gshim_rsa_sign_prehashed(private, 1, 6, 31, hash.as_ptr(), hash.len(),
        signed.as_mut_ptr(), signed.len(), &mut len) }, 0);
    // SAFETY: handle and disjoint input/output buffers are valid.
    assert_eq!(unsafe { gshim_rsa_sign_prehashed(private, 1, 6, -2, hash.as_ptr(), hash.len(),
        signed.as_mut_ptr(), signed.len(), &mut len) }, 0);
    // SAFETY: handle and disjoint input/output buffers are valid.
    assert_eq!(unsafe { gshim_rsa_sign_prehashed(private, 1, 6, -3, hash.as_ptr(), hash.len(),
        signed.as_mut_ptr(), signed.len(), &mut len) }, 1);
    // SAFETY: handle and readable buffers are valid.
    assert_eq!(unsafe { gshim_rsa_verify_prehashed(public, 1, 6, -2, hash.as_ptr(), hash.len(), signed.as_ptr(), len) }, 1);
    // SAFETY: handle and readable buffers are valid.
    assert_eq!(unsafe { gshim_rsa_verify_prehashed(public, 1, 6, -3, hash.as_ptr(), hash.len(), signed.as_ptr(), len) }, 1);
    // SAFETY: handle and disjoint input/output buffers are valid.
    assert_eq!(unsafe { gshim_rsa_sign_prehashed(private, 1, 6, 32, hash.as_ptr(), hash.len(),
        signed.as_mut_ptr(), signed.len(), &mut len) }, 1);
    // SAFETY: handle and readable buffers are valid.
    assert_eq!(unsafe { gshim_rsa_verify_prehashed(public, 1, 6, 32, hash.as_ptr(), hash.len(), signed.as_ptr(), len) }, 1);
    // SAFETY: handle and disjoint input/output buffers are valid.
    assert_eq!(unsafe { gshim_rsa_pkcs1_message(private, 1, hash.as_ptr(), hash.len(),
        signed.as_mut_ptr(), signed.len(), &mut len) }, 0);
    // SAFETY: handles are distinct and released once.
    unsafe { gshim_rsa_free(public); }
    // SAFETY: private is independently owned and released once.
    unsafe { gshim_rsa_free(private); }
}

#[test]
fn pss_restriction_identity_and_unrestricted_type_are_preserved() {
    use crate::rsa_key::{gshim_rsa_import_der, gshim_rsa_public_equals, gshim_rsa_pss_details};
    let restricted = include_bytes!("../../tests/fixtures/crypto/stock-pss-mgf384.spki");
    let mut alternate = restricted.to_vec();
    let pattern = [0xa2, 3, 2, 1, 32];
    let at = alternate.windows(pattern.len()).position(|bytes| bytes == pattern).unwrap();
    alternate[at + 4] = 48;
    let rsa = include_bytes!("../../tests/fixtures/crypto/stock-pss-mgf384.pk1");
    // SAFETY: all fixture byte ranges are readable for the calls.
    let first = unsafe { gshim_rsa_import_der(1, restricted.as_ptr(), restricted.len()) };
    // SAFETY: alternate remains readable for the call.
    let second = unsafe { gshim_rsa_import_der(1, alternate.as_ptr(), alternate.len()) };
    // SAFETY: the private fixture remains readable for the call.
    let ordinary = unsafe { gshim_rsa_import_der(2, rsa.as_ptr(), rsa.len()) };
    assert!(!first.is_null() && !second.is_null() && !ordinary.is_null());
    // SAFETY: both handles are live.
    assert_eq!(unsafe { gshim_rsa_public_equals(first, second) }, 1);
    // SAFETY: both handles are live.
    assert_eq!(unsafe { gshim_rsa_public_equals(first, ordinary) }, 0);
    let der = include_bytes!("../../tests/fixtures/crypto/stock-pss-unrestricted.spki");
    // SAFETY: fixture remains readable for the call.
    let unrestricted = unsafe { gshim_rsa_import_der(1, der.as_ptr(), der.len()) };
    assert!(!unrestricted.is_null());
    let (mut hash, mut mgf, mut salt) = (7, 7, 7);
    // SAFETY: the handle and disjoint outputs are valid.
    assert_eq!(unsafe { gshim_rsa_pss_details(unrestricted, &mut hash, &mut mgf, &mut salt) }, 1);
    assert_eq!((hash, mgf, salt), (7, 7, 7));
    // SAFETY: the distinct handles are each released once.
    unsafe { gshim_rsa_free(first); }
    // SAFETY: second is released once.
    unsafe { gshim_rsa_free(second); }
    // SAFETY: ordinary is released once.
    unsafe { gshim_rsa_free(ordinary); }
    // SAFETY: unrestricted is released once.
    unsafe { gshim_rsa_free(unrestricted); }
}

#[test]
fn legacy_import_is_explicit_and_short_signature_inputs_fail_cleanly() {
    use crate::rsa_key::{gshim_rsa_import_der, gshim_rsa_sign_prehashed, gshim_rsa_verify_prehashed};
    use graviola::signing::rsa::{SigningKey, VerifyingKey};
    let pairs: &[(&[u8], &[u8])] = &[
        (include_bytes!("../../tests/fixtures/crypto/rsa-legacy-512.spki.der"), include_bytes!("../../tests/fixtures/crypto/rsa-legacy-512.pkcs8.der")),
        (include_bytes!("../../tests/fixtures/crypto/rsa-legacy-513.spki.der"), include_bytes!("../../tests/fixtures/crypto/rsa-legacy-513.pkcs8.der")),
        (include_bytes!("../../tests/fixtures/crypto/rsa-legacy-1024.spki.der"), include_bytes!("../../tests/fixtures/crypto/rsa-legacy-1024.pkcs8.der")),
    ];
    for &(spki, pkcs8) in pairs {
        assert!(VerifyingKey::from_spki_der(spki).is_err());
        assert!(SigningKey::from_pkcs8_der(pkcs8).is_err());
        // SAFETY: fixture slices remain readable for each call.
        let public = unsafe { gshim_rsa_import_der(1, spki.as_ptr(), spki.len()) };
        let private = unsafe { gshim_rsa_import_der(3, pkcs8.as_ptr(), pkcs8.len()) };
        assert!(!public.is_null() && !private.is_null());
        if spki == pairs[0].0 {
            let hash = [0u8; 64];
            let mut signature = [0u8; 64];
            let mut length = 0;
            // SAFETY: the handles are live and all buffers are valid and disjoint.
            assert_eq!(unsafe { gshim_rsa_sign_prehashed(private, 3, 1, 0, hash.as_ptr(), hash.len(),
                signature.as_mut_ptr(), signature.len(), &mut length) }, 0);
            // SAFETY: the handle and input buffers are valid.
            assert_eq!(unsafe { gshim_rsa_verify_prehashed(public, 3, 1, 0, hash.as_ptr(), hash.len(),
                signature.as_ptr(), signature.len()) }, 0);
        }
        // SAFETY: handles are distinct and freed once.
        unsafe { gshim_rsa_free(public); gshim_rsa_free(private); }
    }
}

#[test]
fn full_exponent_details_are_exact_and_tls_constructor_stays_strict() {
    use crate::rsa_key::{gshim_rsa_import_der, gshim_rsa_public_details_full};
    use graviola::signing::rsa::{SigningKey, VerifyingKey};
    let public_der = include_bytes!("../../tests/fixtures/crypto/rsa-wide-exponent.spki.der");
    let private_der = include_bytes!("../../tests/fixtures/crypto/rsa-wide-exponent.pkcs8.der");
    assert!(VerifyingKey::from_spki_der(public_der).is_err());
    assert!(SigningKey::from_pkcs8_der(private_der).is_err());
    // SAFETY: fixture bytes are readable for each call.
    let public = unsafe { gshim_rsa_import_der(1, public_der.as_ptr(), public_der.len()) };
    let private = unsafe { gshim_rsa_import_der(3, private_der.as_ptr(), private_der.len()) };
    assert!(!public.is_null() && !private.is_null());
    let mut bits = 0;
    let mut exponent = [0u8; 1024];
    let mut length = 0;
    // SAFETY: the live handle and disjoint output buffers are valid.
    assert_eq!(unsafe { gshim_rsa_public_details_full(public, &mut bits, exponent.as_mut_ptr(), exponent.len(), &mut length) }, 1);
    assert_eq!(bits, 768);
    assert_eq!(length, 96);
    let mut short = [0xa5u8; 1];
    // SAFETY: the live handle and disjoint output buffers are valid.
    assert_eq!(unsafe { gshim_rsa_public_details_full(public, &mut bits, short.as_mut_ptr(), short.len(), &mut length) }, 0);
    assert_eq!(short, [0xa5]);
    // SAFETY: a null key is accepted and other outputs remain valid.
    assert_eq!(unsafe { gshim_rsa_public_details_full(core::ptr::null(), &mut bits, exponent.as_mut_ptr(), exponent.len(), &mut length) }, 0);
    // SAFETY: a null output is accepted and other arguments remain valid.
    assert_eq!(unsafe { gshim_rsa_public_details_full(public, &mut bits, core::ptr::null_mut(), 0, &mut length) }, 0);
    // SAFETY: both handles are distinct and freed once.
    unsafe { gshim_rsa_free(public); gshim_rsa_free(private); }
}

#[test]
fn wide_exponent_tls_constructor_boundary_at_supported_modulus_size() {
    use crate::rsa_key::gshim_rsa_import_der;
    use graviola::signing::rsa::{SigningKey, VerifyingKey};
    let private = include_bytes!("../../tests/fixtures/crypto/rsa-wide-exponent-tls.pkcs8.der");
    let public = include_bytes!("../../tests/fixtures/crypto/rsa-wide-exponent-tls.spki.der");
    assert!(SigningKey::from_pkcs8_der(private).is_err());
    assert!(VerifyingKey::from_spki_der(public).is_err());
    assert!(SigningKey::from_pkcs1_der(include_bytes!("../../tests/fixtures/oaep-rsa-private.der")).is_ok());
    assert!(VerifyingKey::from_pkcs1_der(include_bytes!("../../tests/fixtures/oaep-rsa-public.der")).is_ok());
    // SAFETY: both fixture buffers are readable during these calls.
    let private = unsafe { gshim_rsa_import_der(3, private.as_ptr(), private.len()) };
    // SAFETY: the public fixture buffer is readable during this call.
    let public = unsafe { gshim_rsa_import_der(1, public.as_ptr(), public.len()) };
    assert!(!private.is_null() && !public.is_null());
    // SAFETY: handles are separately owned and released once.
    unsafe { gshim_rsa_free(private); gshim_rsa_free(public); }
}
