use super::{gshim_aead_aad, gshim_aead_final, gshim_aead_free, gshim_aead_get_tag, gshim_aead_new,
            gshim_aead_set_tag, gshim_aead_update};

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes().chunks_exact(2).map(|b| {
        u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap()
    }).collect()
}

#[test]
fn encrypt_streams_and_decrypt_waits_for_authentication() {
    for (algorithm, key_len, expected) in [
        (1, 16, "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"),
        (2, 32, "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"),
        (3, 32, "9f07e7be5551387a98ba977c732d080dc34a88047320f52aa2c6683ef8084d2f"),
    ] {
        let key = vec![0; key_len];
        let nonce = [0; 12];
        let plaintext = [0; 16];
        let expected = hex(expected);
        let mut ciphertext = [0u8; 16];
        let mut tag = [0u8; 16];
        let mut len = 99;
        // SAFETY: buffers do not overlap, are valid for their lengths, and handles are freed once.
        unsafe {
            let enc = gshim_aead_new(algorithm, 1, key.as_ptr(), key.len(), nonce.as_ptr(), nonce.len());
            assert_eq!(gshim_aead_update(enc, plaintext.as_ptr(), 0, ciphertext.as_mut_ptr(), 0, &mut len), 1);
            assert_eq!(gshim_aead_aad(enc, std::ptr::null(), 0), 1);
            assert_eq!(gshim_aead_update(enc, plaintext.as_ptr(), 7, ciphertext.as_mut_ptr(), 7, &mut len), 1);
            assert_eq!(len, 7);
            assert_eq!(gshim_aead_update(enc, plaintext[7..].as_ptr(), 9, ciphertext[7..].as_mut_ptr(), 9, &mut len), 1);
            assert_eq!(len, 9);
            assert_eq!(gshim_aead_aad(enc, b"late".as_ptr(), 4), 0);
            assert_eq!(gshim_aead_final(enc, std::ptr::null_mut(), 0, &mut len), 1);
            assert_eq!(len, 0);
            assert_eq!(gshim_aead_get_tag(enc, tag.as_mut_ptr(), tag.len()), 1);
            assert_eq!(ciphertext.as_slice(), &expected[..16]);
            assert_eq!(tag.as_slice(), &expected[16..]);
            let dec = gshim_aead_new(algorithm, 0, key.as_ptr(), key.len(), nonce.as_ptr(), nonce.len());
            let mut opened = [0x55u8; 16];
            assert_eq!(gshim_aead_update(dec, ciphertext.as_ptr(), 16, opened.as_mut_ptr(), 16, &mut len), 1);
            assert_eq!(len, 0);
            assert_eq!(opened, [0x55; 16]);
            assert_eq!(gshim_aead_set_tag(dec, tag.as_ptr(), tag.len()), 1);
            assert_eq!(gshim_aead_final(dec, opened.as_mut_ptr(), opened.len(), &mut len), 1);
            assert_eq!(len, 16);
            assert_eq!(opened, plaintext);
            let bad = gshim_aead_new(algorithm, 0, key.as_ptr(), key.len(), nonce.as_ptr(), nonce.len());
            opened.fill(0x55);
            assert_eq!(gshim_aead_update(bad, ciphertext.as_ptr(), 16, opened.as_mut_ptr(), 16, &mut len), 1);
            tag[0] ^= 1;
            assert_eq!(gshim_aead_set_tag(bad, tag.as_ptr(), tag.len()), 1);
            assert_eq!(gshim_aead_final(bad, opened.as_mut_ptr(), opened.len(), &mut len), 0);
            assert_eq!(len, 0);
            assert_eq!(opened, [0x55; 16]);
            gshim_aead_free(enc);
            gshim_aead_free(dec);
            gshim_aead_free(bad);
        }
    }
}

#[test]
fn empty_message_finalizes_without_update() {
    for (algorithm, key_len, expected) in [
        (1, 16, "58e2fccefa7e3061367f1d57a4e7455a"),
        (2, 32, "530f8afbc74536b9a963b4f1c4cb738b"),
        (3, 32, "4eb972c9a8fb3a1b382bb4d36f5ffad1"),
    ] {
        let key = vec![0; key_len];
        let nonce = [0; 12];
        let mut tag = [0u8; 16];
        let mut written = 99;
        // SAFETY: input and output buffers are valid, distinct, and handles are freed once.
        unsafe {
            let enc = gshim_aead_new(algorithm, 1, key.as_ptr(), key.len(), nonce.as_ptr(), nonce.len());
            assert_eq!(gshim_aead_final(enc, std::ptr::null_mut(), 0, &mut written), 1);
            assert_eq!(written, 0);
            assert_eq!(gshim_aead_get_tag(enc, tag.as_mut_ptr(), tag.len()), 1);
            assert_eq!(tag.as_slice(), hex(expected));
            let dec = gshim_aead_new(algorithm, 0, key.as_ptr(), key.len(), nonce.as_ptr(), nonce.len());
            assert_eq!(gshim_aead_set_tag(dec, tag.as_ptr(), tag.len()), 1);
            assert_eq!(gshim_aead_final(dec, std::ptr::null_mut(), 0, &mut written), 1);
            assert_eq!(written, 0);
            gshim_aead_free(enc);
            gshim_aead_free(dec);
        }
    }
}
