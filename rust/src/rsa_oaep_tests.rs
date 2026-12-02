use crate::rsa_oaep::gshim_rsa_oaep;

#[test]
fn vector_roundtrip_and_fail_closed() {
    let private = include_bytes!("../../tests/fixtures/oaep-rsa-private.der");
    let public = include_bytes!("../../tests/fixtures/oaep-rsa-public.der");
    let vector = include_bytes!("../../tests/fixtures/oaep-wycheproof-9.ct");
    let invalid = include_bytes!("../../tests/fixtures/oaep-wycheproof-18.ct");
    let label: Vec<u8> = (0..20).collect();
    let mut out = [0xa5; 256];
    let mut len = 0;
    // SAFETY: the fixture and output buffers are valid and disjoint.
    assert_eq!(unsafe { gshim_rsa_oaep(0, private.as_ptr(), private.len(), 2, 1,
        label.as_ptr(), label.len(), vector.as_ptr(), vector.len(), out.as_mut_ptr(), out.len(), &mut len) }, 1);
    assert_eq!(&out[..len], b"123400");
    out.fill(0xa5);
    // SAFETY: the fixture and output buffers are valid and disjoint.
    assert_eq!(unsafe { gshim_rsa_oaep(0, private.as_ptr(), private.len(), 2, 1,
        core::ptr::null(), 0, invalid.as_ptr(), invalid.len(), out.as_mut_ptr(), out.len(), &mut len) }, 0);
    assert_eq!(len, 0);
    assert_eq!(out, [0xa5; 256]);
    let mut ciphertext = [0; 256];
    // SAFETY: the fixture and output buffers are valid and disjoint.
    assert_eq!(unsafe { gshim_rsa_oaep(1, public.as_ptr(), public.len(), 2, 2,
        label.as_ptr(), label.len(), b"hello".as_ptr(), 5, ciphertext.as_mut_ptr(), ciphertext.len(), &mut len) }, 1);
    // SAFETY: the fixture and output buffers are valid and disjoint.
    assert_eq!(unsafe { gshim_rsa_oaep(0, private.as_ptr(), private.len(), 2, 2,
        label.as_ptr(), label.len(), ciphertext.as_ptr(), len, out.as_mut_ptr(), out.len(), &mut len) }, 1);
    assert_eq!(&out[..len], b"hello");
}
