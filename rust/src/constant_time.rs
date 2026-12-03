use subtle::ConstantTimeEq;

/// Compare two equally sized byte strings in constant time.
///
/// # Safety
/// Non-null pointers must be readable for `len` bytes when `len` is nonzero and
/// `len` does not exceed `isize::MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_constant_time_equal(left: *const u8, right: *const u8, len: usize) -> i32 {
    // SAFETY: readable input memory is required by the caller's contract.
    let Some(left) = (unsafe { crate::input(left, len) }) else { return -1; };
    // SAFETY: readable input memory is required by the caller's contract.
    let Some(right) = (unsafe { crate::input(right, len) }) else { return -1; };
    i32::from(left.ct_eq(right).unwrap_u8())
}

#[cfg(test)]
mod tests {
    use super::gshim_constant_time_equal;

    #[test]
    fn equal_and_unequal_buffers() {
        let left = [0, 1, 2, 3];
        let equal = [0, 1, 2, 3];
        let different_first = [9, 1, 2, 3];
        let different_last = [0, 1, 2, 9];
        // SAFETY: all pointers refer to four readable bytes.
        unsafe {
            assert_eq!(gshim_constant_time_equal(left.as_ptr(), equal.as_ptr(), 4), 1);
            assert_eq!(gshim_constant_time_equal(left.as_ptr(), different_first.as_ptr(), 4), 0);
            assert_eq!(gshim_constant_time_equal(left.as_ptr(), different_last.as_ptr(), 4), 0);
        }
    }

    #[test]
    fn empty_and_invalid_buffers() {
        let bytes = [1u8];
        // SAFETY: null is permitted as input and rejected for nonzero lengths.
        unsafe {
            assert_eq!(gshim_constant_time_equal(std::ptr::null(), std::ptr::null(), 0), 1);
            assert_eq!(gshim_constant_time_equal(bytes.as_ptr(), std::ptr::null(), 1), -1);
            assert_eq!(gshim_constant_time_equal(std::ptr::null(), bytes.as_ptr(), 1), -1);
            assert_eq!(gshim_constant_time_equal(bytes.as_ptr(), bytes.as_ptr(), usize::MAX), -1);
        }
    }
}
