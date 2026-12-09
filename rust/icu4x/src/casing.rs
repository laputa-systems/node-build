use std::panic;
use std::ptr;
use std::slice;
use std::sync::OnceLock;

use icu_casemap::CaseMapper;
use icu_locale_core::langid;
use icu_provider::DataError;

use crate::SegmenterData;

mod greek;

static CASE_MAPPER: OnceLock<Result<CaseMapper, DataError>> = OnceLock::new();

fn map_case(input: &[u16], upper: bool, locale: u32) -> Option<Vec<u16>> {
    let greek_upper = upper && locale == 2;
    let locale = match locale {
        0 => langid!("und"),
        1 => langid!("tr"),
        2 => langid!("el"),
        3 => langid!("lt"),
        4 => langid!("az"),
        _ => return None,
    };
    let mapper = CASE_MAPPER
        .get_or_init(|| CaseMapper::try_new_unstable(&SegmenterData))
        .as_ref().ok()?.as_borrowed();
    let mut output = Vec::with_capacity(input.len());
    let mut run = String::with_capacity(input.len());
    let append = |run: &str, output: &mut Vec<u16>| -> Option<()> {
        if greek_upper {
            return greek::uppercase(run, mapper, output);
        }
        let mapped = if upper {
            mapper.uppercase_to_string(run, &locale)
        } else {
            mapper.lowercase_to_string(run, &locale)
        };
        output.extend(mapped.encode_utf16());
        Some(())
    };
    for decoded in char::decode_utf16(input.iter().copied()) {
        match decoded {
            Ok(ch) => run.push(ch),
            Err(error) => {
                append(&run, &mut output)?;
                run.clear();
                output.push(error.unpaired_surrogate());
            }
        }
    }
    append(&run, &mut output)?;
    Some(output)
}

/// Returns the mapped length, or -1 for invalid arguments or unavailable data.
///
/// # Safety
/// Nonempty input and output must point to disjoint allocations of at least
/// `len` readable and `capacity` writable UTF-16 units respectively. The
/// caller must not mutate the input or access the output during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_case(
    upper: u32,
    locale: u32,
    input: *const u16,
    len: usize,
    output: *mut u16,
    capacity: usize,
) -> isize {
    let valid = |ptr: *const u16, len| {
        len == 0 || (len <= isize::MAX as usize / size_of::<u16>() && !ptr.is_null() && ptr.is_aligned())
    };
    if upper > 1 || !valid(input, len) || !valid(output, capacity) {
        return -1;
    }
    panic::catch_unwind(|| {
        let input = if len == 0 {
            &[]
        } else {
            // SAFETY: the caller provides len readable units in one allocation.
            unsafe { slice::from_raw_parts(input, len) }
        };
        let Some(result) = map_case(input, upper == 1, locale) else {
            return -1;
        };
        if !result.is_empty() && result.len() <= capacity {
            // SAFETY: the caller provides capacity writable units disjoint from result.
            unsafe { ptr::copy_nonoverlapping(result.as_ptr(), output, result.len()) };
        }
        result.len() as isize
    })
    .unwrap_or(-1)
}
