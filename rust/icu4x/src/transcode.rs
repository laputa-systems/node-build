use std::slice;

#[derive(Clone, Copy, PartialEq)]
enum Encoding {
    Ascii,
    Latin1,
    Utf8,
    Utf16Le,
}

impl TryFrom<u32> for Encoding {
    type Error = ();

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Ascii),
            1 => Ok(Self::Latin1),
            2 => Ok(Self::Utf8),
            3 => Ok(Self::Utf16Le),
            _ => Err(()),
        }
    }
}

fn ignored_when_unmappable(c: char) -> bool {
    matches!(c as u32,
        0x00ad | 0x034f | 0x061c | 0x115f..=0x1160 | 0x17b4..=0x17b5 |
        0x180b..=0x180f | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x206f |
        0x3164 | 0xfe00..=0xfe0f | 0xfeff | 0xffa0 | 0xfff0..=0xfff8 |
        0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a | 0xe0000..=0xe0fff)
}

fn transcode(
    input: &[u8], from: Encoding, to: Encoding, mut write: impl FnMut(&[u8]) -> bool,
) -> bool {
    let mut emit = |c: char| match to {
        Encoding::Ascii | Encoding::Latin1 => {
            let max = if to == Encoding::Ascii { 0x7f } else { 0xff };
            if (c as u32) <= max {
                write(&[c as u8])
            } else {
                ignored_when_unmappable(c) || write(b"?")
            }
        }
        Encoding::Utf8 => write(c.encode_utf8(&mut [0; 4]).as_bytes()),
        Encoding::Utf16Le => c.encode_utf16(&mut [0; 2]).iter().all(|u| write(&u.to_le_bytes())),
    };

    match from {
        Encoding::Ascii | Encoding::Latin1 => input.iter().all(|&byte| {
            let c = if from == Encoding::Ascii && to != Encoding::Utf16Le && !byte.is_ascii() {
                char::REPLACEMENT_CHARACTER
            } else {
                char::from(byte)
            };
            emit(c)
        }),
        Encoding::Utf8 => input.utf8_chunks().all(|chunk| {
            chunk.valid().chars().all(&mut emit)
                && (chunk.invalid().is_empty() || emit(char::REPLACEMENT_CHARACTER))
        }),
        Encoding::Utf16Le => {
            let units = input.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
            let mut trailing_byte = to == Encoding::Utf16Le && input.len() % 2 != 0;
            // The converter consumes an odd byte as part of a trailing lead surrogate.
            if trailing_byte && units.clone().last().is_some_and(|u| (0xd800..=0xdbff).contains(&u)) {
                trailing_byte = false;
            }
            char::decode_utf16(units).all(|c| emit(c.unwrap_or(char::REPLACEMENT_CHARACTER)))
                && (!trailing_byte || emit(char::REPLACEMENT_CHARACTER))
        }
    }
}

/// Writes bytes in the destination encoding and returns their length, or -1 on failure.
/// Strict UTF-8/UTF-16 cross-conversions remain in Node's simdutf path.
///
/// # Safety
/// For valid lengths, input must be readable and initialized for `len` bytes
/// and output writable for `capacity` bytes, each within a single allocation.
/// The ranges must not overlap or be accessed concurrently during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_transcode(
    from: u32, to: u32, input: *const u8, len: usize, output: *mut u8, capacity: usize,
) -> isize {
    let (Ok(from), Ok(to)) = (Encoding::try_from(from), Encoding::try_from(to)) else {
        return -1;
    };
    if input.is_null() || output.is_null() || len > isize::MAX as usize || capacity > isize::MAX as usize {
        return -1;
    }
    std::panic::catch_unwind(|| {
        // SAFETY: The caller provides a readable, initialized input range.
        let input = unsafe { slice::from_raw_parts(input, len) };
        let mut written = 0;
        if !transcode(input, from, to, |bytes| {
            if bytes.len() > capacity - written {
                return false;
            }
            // SAFETY: The checked offset is within the caller's output allocation.
            let dest = unsafe { output.add(written) };
            // SAFETY: The output has room and does not overlap the encoded bytes.
            unsafe { dest.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
            written += bytes.len();
            true
        }) {
            return -1;
        }
        written as isize
    })
    .unwrap_or(-1)
}
