use std::borrow::Cow;
use std::panic;
use std::ptr;
use std::slice;
use std::sync::OnceLock;

use icu_normalizer::{ComposingNormalizer, DecomposingNormalizer};
use icu_provider::DataError;

use crate::SegmenterData;

static NFC: OnceLock<Result<ComposingNormalizer, DataError>> = OnceLock::new();
static NFD: OnceLock<Result<DecomposingNormalizer, DataError>> = OnceLock::new();
static NFKC: OnceLock<Result<ComposingNormalizer, DataError>> = OnceLock::new();
static NFKD: OnceLock<Result<DecomposingNormalizer, DataError>> = OnceLock::new();

fn preserve_surrogates(
    input: &[u16],
    normalize: impl Fn(&[u16]) -> Cow<'_, [u16]>,
) -> Option<Vec<u16>> {
    let mut result = None;
    let mut start = 0;
    let mut end = 0;
    while end < input.len() {
        let unit = input[end];
        if (0xd800..=0xdbff).contains(&unit)
            && input.get(end + 1).is_some_and(|low| (0xdc00..=0xdfff).contains(low))
        {
            end += 2;
        } else if (0xd800..=0xdfff).contains(&unit) {
            append_run(input, start, end, &normalize, &mut result);
            if let Some(out) = &mut result {
                out.push(unit);
            }
            end += 1;
            start = end;
        } else {
            end += 1;
        }
    }
    append_run(input, start, end, &normalize, &mut result);
    result
}

fn append_run(
    input: &[u16],
    start: usize,
    end: usize,
    normalize: impl Fn(&[u16]) -> Cow<'_, [u16]>,
    result: &mut Option<Vec<u16>>,
) {
    let run = &input[start..end];
    let normalized = normalize(run);
    if let Some(out) = result {
        out.extend_from_slice(&normalized);
    } else if normalized.as_ref() != run {
        let mut out = normalized.into_owned();
        if start != 0 {
            out.splice(..0, input[..start].iter().copied());
        }
        *result = Some(out);
    }
}

/// # Safety
/// Nonempty input and output buffers must reference disjoint allocations
/// of at least `len` readable and `capacity` writable UTF-16 units respectively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_normalize(
    form: u32,
    input: *const u16,
    len: usize,
    output: *mut u16,
    capacity: usize,
) -> isize {
    let valid = |ptr: *const u16, len| {
        len == 0 || (len <= isize::MAX as usize / size_of::<u16>() && !ptr.is_null() && ptr.is_aligned())
    };
    if !valid(input, len) || !valid(output, capacity) {
        return -1;
    }
    panic::catch_unwind(|| {
        let units = if len == 0 {
            &[]
        } else {
            // SAFETY: validation and the caller guarantee len readable units.
            unsafe { slice::from_raw_parts(input, len) }
        };
        let result = match form {
            0 => NFC.get_or_init(|| ComposingNormalizer::try_new_nfc_unstable(&SegmenterData))
                .as_ref().map(|n| preserve_surrogates(units, |s| n.as_borrowed().normalize_utf16(s))),
            1 => NFD.get_or_init(|| DecomposingNormalizer::try_new_nfd_unstable(&SegmenterData))
                .as_ref().map(|n| preserve_surrogates(units, |s| n.as_borrowed().normalize_utf16(s))),
            2 => NFKC.get_or_init(|| ComposingNormalizer::try_new_nfkc_unstable(&SegmenterData))
                .as_ref().map(|n| preserve_surrogates(units, |s| n.as_borrowed().normalize_utf16(s))),
            3 => NFKD.get_or_init(|| DecomposingNormalizer::try_new_nfkd_unstable(&SegmenterData))
                .as_ref().map(|n| preserve_surrogates(units, |s| n.as_borrowed().normalize_utf16(s))),
            _ => return -1,
        };
        match result {
            Ok(Some(result)) => {
                if !result.is_empty() && result.len() <= capacity {
                    // SAFETY: output has sufficient writable capacity and is disjoint from result.
                    unsafe { ptr::copy_nonoverlapping(result.as_ptr(), output, result.len()) };
                }
                result.len() as isize
            }
            Ok(None) => -2,
            Err(_) => -1,
        }
    })
    .unwrap_or(-1)
}
