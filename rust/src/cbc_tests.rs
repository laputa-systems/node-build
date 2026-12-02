use super::cbc::Cbc;

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes().chunks_exact(2).map(|b| {
        u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap()
    }).collect()
}

#[test]
fn nist_sp800_38a_streaming() {
    let iv = hex("000102030405060708090a0b0c0d0e0f");
    let plain = hex(concat!("6bc1bee22e409f96e93d7e117393172a", "ae2d8a571e03ac9c9eb76fac45af8e51"));
    for (key, expected) in [
        ("2b7e151628aed2a6abf7158809cf4f3c", "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"),
        ("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a"),
        ("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"),
    ] {
        let key = hex(key);
        let expected = hex(expected);
        for (encrypt, input, expected) in [(true, &plain, &expected), (false, &expected, &plain)] {
            let mut c = Cbc::new(encrypt, &key, &iv).unwrap();
            c.set_padding(false);
            let mut output = Vec::new();
            for chunk in input.chunks(7) { output.extend(c.update(chunk).unwrap()); }
            output.extend(c.finish().unwrap());
            assert_eq!(&output, expected);
        }
    }
}

#[test]
fn padding_stream_and_failures() {
    let key = [3; 16];
    let iv = [7; 16];
    for length in 0..65 {
        let plain = vec![42; length];
        let mut enc = Cbc::new(true, &key, &iv).unwrap();
        let mut sealed = Vec::new();
        for chunk in plain.chunks(3) { sealed.extend(enc.update(chunk).unwrap()); }
        sealed.extend(enc.finish().unwrap());
        let mut dec = Cbc::new(false, &key, &iv).unwrap();
        let mut opened = Vec::new();
        for chunk in sealed.chunks(5) { opened.extend(dec.update(chunk).unwrap()); }
        opened.extend(dec.finish().unwrap());
        assert_eq!(opened, plain);
    }
    let mut dec = Cbc::new(false, &key, &iv).unwrap();
    dec.update(&[0; 15]).unwrap();
    assert!(dec.finish().is_err());
    let mut enc = Cbc::new(true, &key, &iv).unwrap();
    enc.set_padding(false);
    enc.update(&[0; 15]).unwrap();
    assert!(enc.finish().is_err());
    let mut enc = Cbc::new(true, &key, &iv).unwrap();
    enc.set_padding(false);
    let invalid = enc.update(&[0; 16]).unwrap();
    let mut dec = Cbc::new(false, &key, &iv).unwrap();
    assert!(dec.update(&invalid).unwrap().is_empty());
    assert!(dec.finish().is_err());
}

#[test]
fn ffi_capacity_lifecycle_and_padding_switch() {
    use super::{gshim_cbc_final, gshim_cbc_free, gshim_cbc_new, gshim_cbc_set_padding, gshim_cbc_update};
    let key = [0u8; 16];
    let iv = [0u8; 16];
    let mut output = [0u8; 32];
    let mut written = 99;
    // SAFETY: all pointers are valid for their stated lengths and handles are freed once.
    unsafe {
        let enc = gshim_cbc_new(1, key.as_ptr(), key.len(), iv.as_ptr(), iv.len());
        assert!(!enc.is_null());
        assert_eq!(gshim_cbc_set_padding(enc, 0), 1);
        assert_eq!(gshim_cbc_update(enc, key.as_ptr(), key.len(), output.as_mut_ptr(), 31, &mut written), 0);
        assert_eq!(gshim_cbc_update(enc, key.as_ptr(), key.len(), output.as_mut_ptr(), 32, &mut written), 1);
        assert_eq!(written, 16);
        assert_eq!(gshim_cbc_final(enc, output[16..].as_mut_ptr(), 16, &mut written), 1);
        assert_eq!(written, 0);
        let dec = gshim_cbc_new(0, key.as_ptr(), key.len(), iv.as_ptr(), iv.len());
        let input = output;
        assert_eq!(gshim_cbc_update(dec, input.as_ptr(), 16, output.as_mut_ptr(), 32, &mut written), 1);
        assert_eq!(written, 0);
        assert_eq!(gshim_cbc_set_padding(dec, 0), 1);
        assert_eq!(gshim_cbc_final(dec, output.as_mut_ptr(), 16, &mut written), 1);
        assert_eq!(written, 16);
        assert_eq!(&output[..16], &key);
        let bad_padding = gshim_cbc_new(0, key.as_ptr(), key.len(), iv.as_ptr(), iv.len());
        assert_eq!(gshim_cbc_update(bad_padding, input.as_ptr(), 16, output.as_mut_ptr(), 32, &mut written), 1);
        assert_eq!(gshim_cbc_final(bad_padding, output.as_mut_ptr(), 16, &mut written), 2);
        let truncated = gshim_cbc_new(0, key.as_ptr(), key.len(), iv.as_ptr(), iv.len());
        assert_eq!(gshim_cbc_update(truncated, input.as_ptr(), 15, output.as_mut_ptr(), 32, &mut written), 1);
        assert_eq!(gshim_cbc_final(truncated, output.as_mut_ptr(), 16, &mut written), 3);
        gshim_cbc_free(bad_padding);
        gshim_cbc_free(truncated);
        assert_eq!(gshim_cbc_final(dec, output.as_mut_ptr(), 16, &mut written), 0);
        assert_eq!(gshim_cbc_update(dec, input.as_ptr(), 16, output.as_mut_ptr(), 32, &mut written), 0);
        assert_eq!(gshim_cbc_set_padding(dec, 1), 0);
        gshim_cbc_free(enc);
        gshim_cbc_free(dec);
        assert!(gshim_cbc_new(1, key.as_ptr(), 15, iv.as_ptr(), iv.len()).is_null());
    }
}
