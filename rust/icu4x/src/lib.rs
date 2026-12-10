extern crate alloc;

use std::mem::MaybeUninit;
use std::panic;
use std::slice;
use std::sync::OnceLock;

use icu_properties::{CodePointMapData, CodePointMapDataBorrowed, props::WordBreak};
use icu_provider::DataError;
use icu_segmenter::{GraphemeClusterSegmenter, LineSegmenter, SentenceSegmenter, WordSegmenter};

mod casing;
mod collation;
mod currency;
mod datetime;
mod display_fields;
mod display_locale_names;
mod list;
mod locale;
mod number;
mod normalize;
mod plurals;
mod properties;
mod relative;
mod rounding;
mod text_decoder;
mod transcode;

struct SegmenterData;

include!(concat!(env!("NODE_ICU4X_DATA"), "/mod.rs"));
impl_data_provider!(SegmenterData);

static GRAPHEME: OnceLock<Result<GraphemeClusterSegmenter, DataError>> = OnceLock::new();
static WORD: OnceLock<Result<(WordSegmenter, CodePointMapData<WordBreak>), DataError>> =
    OnceLock::new();
static SENTENCE: OnceLock<Result<SentenceSegmenter, DataError>> = OnceLock::new();
static GREEK_SENTENCE: OnceLock<Result<SentenceSegmenter, DataError>> = OnceLock::new();
static LINE: OnceLock<Result<LineSegmenter, DataError>> = OnceLock::new();
const WORD_LIKE: u32 = 1 << 31;

fn greek_sentence() -> Result<SentenceSegmenter, DataError> {
    let greek = icu_locale_core::langid!("el");
    let mut options = icu_segmenter::options::SentenceBreakOptions::default();
    options.content_locale = Some(&greek);
    SentenceSegmenter::try_new_unstable(&SegmenterData, options)
}

fn is_word_like(units: &[u16], properties: CodePointMapDataBorrowed<'_, WordBreak>, word_like: bool) -> bool {
    let mut connectors = 0;
    let mut ends_in_connector = false;
    for ch in char::decode_utf16(units.iter().copied()).filter_map(Result::ok) {
        let property = properties.get(ch);
        if matches!(property, WordBreak::ALetter | WordBreak::HebrewLetter | WordBreak::Numeric
            | WordBreak::Katakana)
        {
            return true;
        }
        ends_in_connector = property == WordBreak::ExtendNumLet;
        connectors += usize::from(ends_in_connector);
    }
    if connectors != 0 {
        connectors > 1 && ends_in_connector
    } else {
        word_like
    }
}

/// Writes UTF-16 boundaries and returns their count, or -1 on failure.
/// A word-like segment sets the high bit on its ending boundary.
///
/// # Safety
/// For inputs that pass validation, nonempty input must reference `len`
/// initialized units in one allocation and output must reference `len + 1`
/// writable slots in one allocation. The buffers must not overlap. Input
/// must not be mutated and output must not be accessed during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_segment_boundaries(
    granularity: u32,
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
        let units = if len == 0 {
            &[]
        } else {
            // SAFETY: the caller provides len readable units in a single allocation.
            unsafe { slice::from_raw_parts(input, len) }
        };
        // SAFETY: the caller provides len + 1 disjoint, writable slots, possibly uninitialized.
        let slots =
            unsafe { slice::from_raw_parts_mut(output.cast::<MaybeUninit<u32>>(), len + 1) };
        match granularity {
            0 => match GRAPHEME.get_or_init(|| GraphemeClusterSegmenter::try_new_unstable(&SegmenterData)) {
                Ok(s) => write_boundaries(slots, s.as_borrowed().segment_utf16(units).map(|i| i as u32)),
                Err(_) => -1,
            },
            1 | 5 => {
                let word = WORD.get_or_init(|| {
                    Ok((
                        WordSegmenter::try_new_dictionary_unstable(&SegmenterData, Default::default())?,
                        CodePointMapData::try_new_unstable(&SegmenterData)?,
                    ))
                });
                let Ok((segmenter, properties)) = word else {
                    return -1;
                };
                let properties = properties.as_borrowed();
                let mut start = 0;
                let boundaries = segmenter.as_borrowed().segment_utf16(units).iter_with_word_type()
                    .map(|(end, kind)| {
                        let segment = &units[start..end];
                        start = end;
                        let word_like = if granularity == 5 {
                            kind.is_word_like()
                        } else {
                            is_word_like(segment, properties, kind.is_word_like())
                        };
                        end as u32 | if word_like { WORD_LIKE } else { 0 }
                    });
                write_boundaries(slots, boundaries)
            }
            2 | 3 => {
                let segmenter = if granularity == 3 {
                    GREEK_SENTENCE.get_or_init(greek_sentence)
                } else {
                    SENTENCE.get_or_init(|| SentenceSegmenter::try_new_unstable(&SegmenterData, Default::default()))
                };
                match segmenter {
                    Ok(s) => write_boundaries(slots, s.as_borrowed().segment_utf16(units).map(|i| i as u32)),
                    Err(_) => -1,
                }
            }
            4 => match LINE.get_or_init(|| LineSegmenter::try_new_dictionary_unstable(&SegmenterData, Default::default())) {
                Ok(s) => write_boundaries(slots, s.as_borrowed().segment_utf16(units).map(|i| i as u32)),
                Err(_) => -1,
            },
            _ => -1,
        }
    })
    .unwrap_or(-1)
}

/// Classifies a legacy word segment.
///
/// # Safety
/// Nonempty input must reference `len` initialized UTF-16 units in one
/// allocation and must not be mutated during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_legacy_word_status(input: *const u16, len: usize) -> u8 {
    if len == 0 || len > isize::MAX as usize / size_of::<u16>()
        || input.is_null() || !input.is_aligned()
    {
        return 0;
    }
    let Some(Ok((_, properties))) = WORD.get() else {
        return 0;
    };
    // SAFETY: the caller supplies the initialized units in one allocation.
    let units = unsafe { slice::from_raw_parts(input, len) };
    let mut status = 0;
    for ch in char::decode_utf16(units.iter().copied()).filter_map(Result::ok) {
        let next = match ch {
            '\u{3041}'..='\u{30ff}' | '\u{3400}'..='\u{4dbf}' |
            '\u{4e00}'..='\u{9fff}' | '\u{f900}'..='\u{faff}' |
            '\u{20000}'..='\u{323af}' | '\u{ff66}'..='\u{ff9f}' => 4,
            _ => match properties.as_borrowed().get(ch) {
                WordBreak::Katakana => 3,
                WordBreak::Numeric => 1,
                WordBreak::ALetter | WordBreak::HebrewLetter => 2,
                _ => 0,
            },
        };
        status = status.max(next);
    }
    if status == 0 { 2 } else { status }
}

fn write_boundaries(slots: &mut [MaybeUninit<u32>], boundaries: impl Iterator<Item = u32>) -> isize {
    let mut count = 0;
    for (slot, boundary) in slots.iter_mut().zip(boundaries) {
        slot.write(boundary);
        count += 1;
    }
    count
}
