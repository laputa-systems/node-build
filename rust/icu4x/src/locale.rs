use std::{slice, sync::OnceLock};

use icu_locale::{Locale, LocaleCanonicalizer, LocaleExpander};
use icu_locale::extensions::unicode::{key, value};
use icu_locale::subtags::{Variant, variant};
use icu_locale_core::{LanguageIdentifier, langid};
use icu_provider::DataError;

use crate::SegmenterData;

static CANONICALIZER: OnceLock<Result<LocaleCanonicalizer, DataError>> = OnceLock::new();
static EXPANDER: OnceLock<Result<LocaleExpander, DataError>> = OnceLock::new();
include!(concat!(env!("NODE_ICU4X_DATA"), "/locale_aliases.rs"));

fn unicode_keyword_alias(key: &str, value: &str) -> Option<&'static str> {
    KEYWORD_ALIASES
        .binary_search_by(|&(tag, _)| tag.cmp(&("u", key, value)))
        .ok()
        .map(|index| KEYWORD_ALIASES[index].1)
}

fn canonicalize_transform_fields(fields: &mut icu_locale::extensions::transform::Fields) {
    if fields.is_empty() {
        return;
    }
    for &((_, key, alias), preferred) in
        KEYWORD_ALIASES.iter().take_while(|&&((ext, _, _), _)| ext == "t")
    {
        let Ok(key) = key.parse::<icu_locale::extensions::transform::Key>() else {
            continue;
        };
        if fields.get(&key).is_some_and(|value| value.to_string() == alias)
            && let Ok(replacement) = preferred.parse()
        {
            fields.set(key, replacement);
        }
    }
}

fn has_duplicate_variants<'a>(subtags: impl Iterator<Item = &'a [u8]>) -> bool {
    let mut variants = Vec::new();
    for subtag in subtags.skip(1) {
        if let Ok(variant) = Variant::try_from_utf8(subtag) {
            if variants.contains(&variant) {
                return true;
            }
            variants.push(variant);
        }
    }
    false
}

fn structurally_valid(input: &[u8]) -> bool {
    let subtags = input.split(|&byte| byte == b'-');
    if has_duplicate_variants(subtags.clone().take_while(|part| part.len() != 1)) {
        return false;
    }
    // Find the transform extension without reading singleton-looking private
    // use subtags or treating transform field values as language variants.
    let mut subtags = subtags.skip(1);
    while let Some(part) = subtags.next() {
        if part.eq_ignore_ascii_case(b"x") {
            break;
        }
        if part.eq_ignore_ascii_case(b"t") {
            return !has_duplicate_variants(subtags.take_while(|part| {
                part.len() != 1 && !(part.len() == 2 && part[1].is_ascii_digit())
            }));
        }
    }
    true
}

/// Returns the number of canonical UTF-8 bytes, or -1 for an invalid tag.
/// A short destination is not written.
///
/// # Safety
/// The input and output must be valid for their lengths and not overlap.
/// A null output is allowed with zero capacity to query the length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_canonicalize_locale(
    input: *const u8, len: usize, output: *mut u8, capacity: usize,
) -> isize {
    if len == 0 {
        return -1;
    }
    let input = unsafe { slice::from_raw_parts(input, len) };
    if !structurally_valid(input) {
        return -1;
    }
    let Ok(mut locale) = Locale::try_from_utf8(input) else {
        return -1;
    };
    let Ok(canonicalizer) = CANONICALIZER.get_or_init(|| {
        LocaleCanonicalizer::try_new_extended_unstable(&SegmenterData)
    }) else {
        return -1;
    };
    canonicalizer.canonicalize(&mut locale);
    let keywords = &mut locale.extensions.unicode.keywords;
    if locale.id.variants.remove(&variant!("posix")) && keywords.get(&key!("va")).is_none() {
        keywords.set(key!("va"), value!("posix"));
    }
    let mut changes = Vec::new();
    for (key, value) in keywords.iter() {
        let text = value.to_string();
        if text == "yes" {
            changes.push((*key, Default::default()));
        } else if let Some(replacement) = unicode_keyword_alias(key.as_str(), &text)
            .and_then(|alias| alias.parse().ok())
        {
            changes.push((*key, replacement));
        }
    }
    for (key, value) in changes {
        keywords.set(key, value);
    }
    canonicalize_transform_fields(&mut locale.extensions.transform.fields);
    write_locale(&locale, output, capacity)
}

fn write_locale(locale: &Locale, output: *mut u8, capacity: usize) -> isize {
    let tag = locale.to_string();
    if tag.len() <= capacity {
        unsafe { std::ptr::copy_nonoverlapping(tag.as_ptr(), output, tag.len()) };
    }
    tag.len() as isize
}

fn maximize(expander: &LocaleExpander, id: &mut LanguageIdentifier) {
    expander.maximize(id);
    if id.language.is_unknown() {
        let default = langid!("en-Latn-US");
        id.language = default.language;
        id.script = id.script.or(default.script);
        id.region = id.region.or(default.region);
    }
}

fn minimize(expander: &LocaleExpander, id: &mut LanguageIdentifier) {
    for (script, region) in [(None, None), (None, id.region), (id.script, None)] {
        let mut trial = id.clone();
        trial.script = script;
        trial.region = region;
        maximize(expander, &mut trial);
        if trial == *id {
            id.script = script;
            id.region = region;
            return;
        }
    }
}

/// Transforms the base tag while preserving variants and extensions.
/// Returns required UTF-8 bytes, or -1 on failure.
///
/// # Safety
/// The input and output must be valid for their lengths and not overlap.
/// A null output is allowed with zero capacity to query the length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_locale_likely_subtags(
    input: *const u8, len: usize, output: *mut u8, capacity: usize, remove: bool,
) -> isize {
    if len == 0 {
        return -1;
    }
    let Ok(mut locale) = Locale::try_from_utf8(unsafe { slice::from_raw_parts(input, len) }) else {
        return -1;
    };
    let Ok(expander) = EXPANDER.get_or_init(|| {
        LocaleExpander::try_new_extended_unstable(&SegmenterData)
    }) else {
        return -1;
    };
    let original = locale.id.clone();
    let id = &mut locale.id;
    maximize(expander, id);
    if remove {
        if id.script.is_some() && id.region.is_some() {
            minimize(expander, id);
        } else {
            *id = original;
        }
    } else if original.to_string().len() == id.to_string().len()
        || id.script.is_none() || id.region.is_none()
    {
        *id = original;
    }
    write_locale(&locale, output, capacity)
}
