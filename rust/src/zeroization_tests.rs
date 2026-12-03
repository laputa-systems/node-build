use crate::gshim_zeroize;

#[test]
fn wipes_only_the_supplied_writable_range() {
    let mut bytes = [0xa5; 12];
    // SAFETY: the subrange is exclusively held and valid for six bytes.
    unsafe { gshim_zeroize(bytes.as_mut_ptr().add(3), 6) };
    assert_eq!(&bytes[..3], &[0xa5; 3]);
    assert_eq!(&bytes[3..9], &[0; 6]);
    assert_eq!(&bytes[9..], &[0xa5; 3]);
    // SAFETY: a null pointer is allowed for an empty range.
    unsafe { gshim_zeroize(core::ptr::null_mut(), 0) };
}
