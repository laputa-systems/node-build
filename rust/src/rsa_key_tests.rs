use crate::rsa_key::{RsaMaterial, gshim_rsa_free, gshim_rsa_import_pkcs1, gshim_rsa_public_only};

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
