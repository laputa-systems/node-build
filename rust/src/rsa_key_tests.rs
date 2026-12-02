use crate::rsa_key::{RsaMaterial, gshim_rsa_free, gshim_rsa_import_pkcs1, gshim_rsa_oaep_key, gshim_rsa_public_only};

#[test]
fn import_and_public_projection_own_independent_handles() {
    let private_der = include_bytes!("../../tests/fixtures/oaep-rsa-private.der");
    let public_der = include_bytes!("../../tests/fixtures/oaep-rsa-public.der");
    // SAFETY: the immutable fixture bytes are valid for the call.
    let private = unsafe { gshim_rsa_import_pkcs1(1, private_der.as_ptr(), private_der.len()) };
    assert!(!private.is_null());
    // SAFETY: private is live and retained for the call.
    let public = unsafe { gshim_rsa_public_only(private) };
    assert!(!public.is_null());
    // SAFETY: public is a live handle.
    assert!(matches!(unsafe { &*public }.material, RsaMaterial::Public(_)));
    // SAFETY: public is live and retained for the call.
    let second_public = unsafe { gshim_rsa_public_only(public) };
    assert!(!second_public.is_null());
    let mut ciphertext = [0u8; 256];
    let mut length = 0;
    // SAFETY: handles are live and all buffers are valid and disjoint.
    assert_eq!(unsafe { gshim_rsa_oaep_key(public, 1, 2, 2, core::ptr::null(), 0,
        b"owned key".as_ptr(), 9, ciphertext.as_mut_ptr(), ciphertext.len(), &mut length) }, 1);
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
