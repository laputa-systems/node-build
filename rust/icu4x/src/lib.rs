use std::mem::MaybeUninit;
use std::panic;
use std::slice;
use std::sync::OnceLock;

use icu_provider::DataError;
use icu_segmenter::GraphemeClusterSegmenter;

struct GraphemeData;

include!(concat!(env!("NODE_ICU4X_DATA"), "/mod.rs"));
impl_data_provider!(GraphemeData);

static GRAPHEME: OnceLock<Result<GraphemeClusterSegmenter, DataError>> = OnceLock::new();

/// Writes UTF-16 grapheme boundaries and returns their count, or -1 on failure.
///
/// # Safety
/// For inputs that pass validation, nonempty input must reference `len`
/// initialized units in one allocation and output must reference `len + 1`
/// writable slots in one allocation. The buffers must not overlap. Input
/// must not be mutated and output must not be accessed during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_grapheme_boundaries(
    input: *const u16,
    len: usize,
    output: *mut u32,
    capacity: usize,
) -> isize {
    if len > i32::MAX as usize
        || len >= isize::MAX as usize / size_of::<u32>()
        || capacity <= len
        || output.is_null()
        || !output.is_aligned()
        || (len != 0 && (input.is_null() || !input.is_aligned()))
    {
        return -1;
    }
    panic::catch_unwind(|| {
        let segmenter = match GRAPHEME
            .get_or_init(|| GraphemeClusterSegmenter::try_new_unstable(&GraphemeData))
        {
            Ok(segmenter) => segmenter.as_borrowed(),
            Err(_) => return -1,
        };
        let units = if len == 0 {
            &[]
        } else {
            // SAFETY: the caller provides len readable units in a single allocation.
            unsafe { slice::from_raw_parts(input, len) }
        };
        // SAFETY: the caller provides len + 1 disjoint, writable slots, possibly uninitialized.
        let slots =
            unsafe { slice::from_raw_parts_mut(output.cast::<MaybeUninit<u32>>(), len + 1) };
        let mut count = 0;
        for (slot, offset) in slots.iter_mut().zip(segmenter.segment_utf16(units)) {
            slot.write(offset as u32);
            count += 1;
        }
        count
    })
    .unwrap_or(-1)
}
