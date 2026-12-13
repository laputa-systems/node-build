use std::sync::OnceLock;

use icu_properties::{
    CodePointMapData, CodePointSetData,
    props::{EastAsianWidth, EmojiModifier, EmojiPresentation, GeneralCategory, IdContinue, IdStart},
};
use icu_provider::DataError;

use crate::SegmenterData;

static ID_START: OnceLock<Result<CodePointSetData, DataError>> = OnceLock::new();
static ID_CONTINUE: OnceLock<Result<CodePointSetData, DataError>> = OnceLock::new();
static CATEGORY: OnceLock<Result<CodePointMapData<GeneralCategory>, DataError>> = OnceLock::new();
static WIDTH: OnceLock<Result<CodePointMapData<EastAsianWidth>, DataError>> = OnceLock::new();
static EMOJI_PRESENTATION: OnceLock<Result<CodePointSetData, DataError>> = OnceLock::new();
static EMOJI_MODIFIER: OnceLock<Result<CodePointSetData, DataError>> = OnceLock::new();

fn category(codepoint: u32) -> Option<GeneralCategory> {
    Some(CATEGORY
        .get_or_init(|| CodePointMapData::try_new_unstable(&SegmenterData))
        .as_ref().ok()?.as_borrowed().get32(codepoint))
}

pub(crate) fn general_category(codepoint: char) -> Option<GeneralCategory> {
    category(codepoint as u32)
}

fn has_property(property: u32, codepoint: u32) -> Option<bool> {
    use GeneralCategory::*;

    Some(match property {
        0 => ID_START.get_or_init(|| CodePointSetData::try_new_unstable::<IdStart>(&SegmenterData))
            .as_ref().ok()?.as_borrowed().contains32(codepoint),
        1 => ID_CONTINUE.get_or_init(|| CodePointSetData::try_new_unstable::<IdContinue>(&SegmenterData))
            .as_ref().ok()?.as_borrowed().contains32(codepoint),
        2 => category(codepoint)? == SpaceSeparator,
        3 => category(codepoint)? == UppercaseLetter,
        4 => matches!(category(codepoint)?,
            UppercaseLetter | LowercaseLetter | TitlecaseLetter | ModifierLetter | OtherLetter),
        _ => return None,
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn node_icu4x_has_property(property: u32, codepoint: u32) -> i32 {
    std::panic::catch_unwind(|| has_property(property, codepoint).map_or(-1, i32::from))
        .unwrap_or(-1)
}

fn width_properties(codepoint: u32) -> Option<i32> {
    use GeneralCategory::*;

    let width = WIDTH.get_or_init(|| CodePointMapData::try_new_unstable(&SegmenterData))
        .as_ref().ok()?.as_borrowed().get32(codepoint);
    let mut flags = match width {
        EastAsianWidth::Fullwidth | EastAsianWidth::Wide => 1,
        EastAsianWidth::Ambiguous => 2,
        EastAsianWidth::Neutral => 4,
        _ => 0,
    };
    if matches!(category(codepoint)?, Control | Format | EnclosingMark | NonspacingMark) {
        flags |= 8;
    }
    if EMOJI_PRESENTATION.get_or_init(|| CodePointSetData::try_new_unstable::<EmojiPresentation>(&SegmenterData))
        .as_ref().ok()?.as_borrowed().contains32(codepoint)
    {
        flags |= 16;
    }
    if EMOJI_MODIFIER.get_or_init(|| CodePointSetData::try_new_unstable::<EmojiModifier>(&SegmenterData))
        .as_ref().ok()?.as_borrowed().contains32(codepoint)
    {
        flags |= 32;
    }
    Some(flags)
}

#[unsafe(no_mangle)]
pub extern "C" fn node_icu4x_width_properties(codepoint: u32) -> i32 {
    std::panic::catch_unwind(|| width_properties(codepoint).unwrap_or(-1)).unwrap_or(-1)
}
