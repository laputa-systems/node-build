//! Locale-invariant UTF-16 segmentation for comparison with V8.
//!
//! This research adapter is not a qualified implementation of Intl.Segmenter.
#![deny(unsafe_op_in_unsafe_fn)]

mod ffi;

use icu_segmenter::{GraphemeClusterSegmenter, SentenceSegmenter, WordSegmenter};
use icu_segmenter::options::WordBreakInvariantOptions;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// The segmentation rule used by the prototype.
pub enum Granularity {
    /// Extended grapheme clusters.
    Grapheme,
    /// Words and intervening non-word segments.
    Word,
    /// Sentences.
    Sentence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// A segment expressed in UTF-16 code-unit offsets.
pub struct Segment {
    /// The inclusive starting offset.
    pub start: usize,
    /// The exclusive ending offset.
    pub end: usize,
    /// The word status, present only for word segmentation.
    pub word_like: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Ordered boundaries for one input and granularity.
pub struct Segments(Vec<Segment>);

impl Segments {
    /// Iterate independently over the segments in input order.
    pub fn iter(&self) -> impl Iterator<Item = &Segment> {
        self.0.iter()
    }

    /// Find the segment containing a UTF-16 code-unit offset.
    pub fn containing(&self, index: usize) -> Option<Segment> {
        let position = self.0.partition_point(|segment| segment.end <= index);
        self.0.get(position).copied().filter(|segment| segment.start <= index)
    }
}

/// Segment UTF-16 input using ICU4X's locale-invariant rules.
pub fn segment(input: &[u16], granularity: Granularity) -> Segments {
    Segments(match granularity {
        Granularity::Grapheme => from_breaks(
            GraphemeClusterSegmenter::new().segment_utf16(input),
        ),
        Granularity::Sentence => from_breaks(
            SentenceSegmenter::new(Default::default()).segment_utf16(input),
        ),
        Granularity::Word => {
            let mut result = Vec::new();
            let mut previous = None;
            let mut iterator = WordSegmenter::new_auto(WordBreakInvariantOptions::default())
                .segment_utf16(input);
            while let Some(end) = iterator.next() {
                if let Some(start) = previous && end > start {
                    result.push(Segment {
                        start,
                        end,
                        word_like: Some(iterator.word_type().is_word_like()),
                    });
                }
                previous = Some(end);
            }
            result
        }
    })
}

fn from_breaks(breaks: impl Iterator<Item = usize>) -> Vec<Segment> {
    let mut previous = None;
    let mut result = Vec::new();
    for end in breaks {
        if let Some(start) = previous && end > start {
            result.push(Segment { start, end, word_like: None });
        }
        previous = Some(end);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{Granularity, Segment, segment};

    #[test]
    fn graphemes_keep_utf16_offsets_and_unpaired_surrogates() {
        let input = [b'a' as u16, 0xd83d, 0xde00, 0xd800, b'b' as u16, 0xdc00];
        let segments = segment(&input, Granularity::Grapheme);
        assert_eq!(segments.iter().map(|s| (s.start, s.end)).collect::<Vec<_>>(),
            vec![(0, 1), (1, 3), (3, 4), (4, 5), (5, 6)]);
        assert_eq!(segments.containing(2), Some(Segment { start: 1, end: 3, word_like: None }));
        assert_eq!(segments.containing(4), Some(Segment { start: 4, end: 5, word_like: None }));
        assert_eq!(segments.containing(6), None);
        assert_eq!(segment(&[], Granularity::Grapheme).iter().count(), 0);
        let mut first = segments.iter();
        let mut second = segments.iter();
        assert_eq!(first.next(), second.next());
        assert_eq!(segments.containing(2), Some(Segment { start: 1, end: 3, word_like: None }));
        assert_eq!(first.next(), second.next());
    }

    #[test]
    fn words_report_wordlike_on_each_end_boundary() {
        let input: Vec<u16> = "Hi, 42!".encode_utf16().collect();
        let segments = segment(&input, Granularity::Word);
        assert_eq!(segments.iter().copied().collect::<Vec<_>>(), vec![
            Segment { start: 0, end: 2, word_like: Some(true) },
            Segment { start: 2, end: 3, word_like: Some(false) },
            Segment { start: 3, end: 4, word_like: Some(false) },
            Segment { start: 4, end: 6, word_like: Some(true) },
            Segment { start: 6, end: 7, word_like: Some(false) },
        ]);
    }

    #[test]
    fn sentences_report_utf16_boundaries_without_word_status() {
        let input: Vec<u16> = "Hi. Bye!".encode_utf16().collect();
        let segments = segment(&input, Granularity::Sentence);
        assert_eq!(segments.iter().copied().collect::<Vec<_>>(), vec![
            Segment { start: 0, end: 4, word_like: None },
            Segment { start: 4, end: 8, word_like: None },
        ]);
    }
}
