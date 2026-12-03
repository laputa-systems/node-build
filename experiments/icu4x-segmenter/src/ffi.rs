use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;

use crate::{Granularity, segment};

/// Write grapheme boundaries as UTF-16 offsets, including the initial zero.
///
/// Returns the number of offsets written, or -1 for invalid arguments or a panic.
///
/// # Safety
///
/// Null or misaligned pointers and oversized lengths are rejected before dereference. Otherwise,
/// `input` must point to `len` initialized UTF-16 units in one allocation when
/// `len` is nonzero, and `output` must point to `capacity` writable u32 values
/// in one allocation. The buffers must not overlap or be accessed concurrently
/// and must remain valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_grapheme_boundaries(
    input: *const u16,
    len: usize,
    output: *mut u32,
    capacity: usize,
) -> isize {
    if (len != 0 && (input.is_null() || !input.is_aligned()))
        || output.is_null()
        || !output.is_aligned()
        || len > i32::MAX as usize
        || len >= isize::MAX as usize / size_of::<u32>()
    {
        return -1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let units = if len == 0 {
            &[]
        } else {
            // SAFETY: the caller guarantees a valid input buffer for this call.
            unsafe { slice::from_raw_parts(input, len) }
        };
        let segments = segment(units, Granularity::Grapheme);
        let count = segments.iter().count() + 1;
        if count > capacity {
            return -1;
        }
        // SAFETY: the caller guarantees a separate writable buffer of capacity elements.
        unsafe { output.write(0) };
        for (index, part) in segments.iter().enumerate() {
            // SAFETY: count was checked against capacity, and the caller owns the output.
            unsafe { output.wrapping_add(index + 1).write(part.end as u32) };
        }
        count as isize
    }))
    .unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::node_icu4x_grapheme_boundaries;

    #[test]
    fn ffi_reports_utf16_boundaries_and_rejects_short_buffers() {
        let input = [b'a' as u16, 0xd83d, 0xde00, 0xd800];
        let mut output = [u32::MAX; 5];
        // SAFETY: both arrays remain valid and separate throughout each call.
        let count = unsafe {
            node_icu4x_grapheme_boundaries(input.as_ptr(), input.len(), output.as_mut_ptr(), output.len())
        };
        assert_eq!(count, 4);
        assert_eq!(&output[..4], &[0, 1, 3, 4]);
        // SAFETY: the advertised capacity does not exceed the output array.
        let short = unsafe {
            node_icu4x_grapheme_boundaries(input.as_ptr(), input.len(), output.as_mut_ptr(), 3)
        };
        assert_eq!(short, -1);
        assert_eq!(&output[..4], &[0, 1, 3, 4]);
    }

    #[test]
    fn ffi_accepts_empty_input_and_rejects_null_buffers() {
        let mut output = [u32::MAX];
        // SAFETY: a zero-length input does not dereference its null pointer.
        let count = unsafe {
            node_icu4x_grapheme_boundaries(std::ptr::null(), 0, output.as_mut_ptr(), 1)
        };
        assert_eq!(count, 1);
        assert_eq!(output, [0]);
        // SAFETY: null pointers are rejected before either buffer is dereferenced.
        let invalid_input = unsafe {
            node_icu4x_grapheme_boundaries(std::ptr::null(), 1, output.as_mut_ptr(), 1)
        };
        // SAFETY: null output is rejected before either buffer is dereferenced.
        let invalid_output = unsafe {
            node_icu4x_grapheme_boundaries(std::ptr::null(), 0, std::ptr::null_mut(), 0)
        };
        assert_eq!(invalid_input, -1);
        assert_eq!(invalid_output, -1);
        // SAFETY: misaligned pointers are rejected without dereferencing them.
        let unaligned = unsafe {
            node_icu4x_grapheme_boundaries(std::ptr::without_provenance(1), 1, output.as_mut_ptr(), 1)
        };
        assert_eq!(unaligned, -1);
        // SAFETY: this length is rejected before the input buffer is dereferenced.
        let oversized = unsafe {
            node_icu4x_grapheme_boundaries(output.as_ptr().cast(), i32::MAX as usize + 1, output.as_mut_ptr(), 1)
        };
        assert_eq!(oversized, -1);
    }

    #[test]
    fn ffi_writes_uninitialized_output_storage() {
        let input = [b'a' as u16, b'b' as u16];
        let mut output = [std::mem::MaybeUninit::<u32>::uninit(); 3];
        // SAFETY: input and output are valid, aligned, and disjoint arrays.
        let count = unsafe {
            node_icu4x_grapheme_boundaries(input.as_ptr(), input.len(), output.as_mut_ptr().cast(), output.len())
        };
        assert_eq!(count, 3);
        // SAFETY: a successful call initialized all three output slots.
        let values = output.map(|value| unsafe { value.assume_init() });
        assert_eq!(values, [0, 1, 2]);
    }
}
