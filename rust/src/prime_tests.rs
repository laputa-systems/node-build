use crate::gshim_prime_check;
use core::ffi::c_void;

unsafe extern "C" fn proceed(_: *mut c_void) -> i32 { 1 }
unsafe extern "C" fn cancel(_: *mut c_void) -> i32 { 0 }

#[test]
fn prime_ffi_checks_inputs_and_cancellation() {
    // SAFETY: zero-length input needs no pointer, and callbacks do not unwind.
    assert_eq!(unsafe { gshim_prime_check(core::ptr::null(), 0, 0, Some(proceed), core::ptr::null_mut()) }, 0);
    // SAFETY: null with positive length is explicitly rejected before reading.
    assert_eq!(unsafe { gshim_prime_check(core::ptr::null(), 1, 0, Some(proceed), core::ptr::null_mut()) }, -1);
    let prime = [101u8];
    // SAFETY: prime is readable, callbacks are valid and context is unused.
    assert_eq!(unsafe { gshim_prime_check(prime.as_ptr(), prime.len(), 0, Some(proceed), core::ptr::null_mut()) }, 1);
    // SAFETY: prime is readable, callbacks are valid and context is unused.
    assert_eq!(unsafe { gshim_prime_check(prime.as_ptr(), prime.len(), 0, Some(cancel), core::ptr::null_mut()) }, -1);
    // SAFETY: prime is readable, and the missing callback is rejected.
    assert_eq!(unsafe { gshim_prime_check(prime.as_ptr(), prime.len(), 0, None, core::ptr::null_mut()) }, -1);
}
