use std::slice;

#[repr(C)]
pub struct Utf16Decoder {
    lead: u16,
    byte: i16,
    bom_seen: bool,
}

/// Decodes a chunk, returning its UTF-16 length or -1 on malformed fatal input.
///
/// # Safety
/// State must be initialized (lead 0, byte -1, bom_seen false) and exclusive.
/// Input must be readable for len bytes and output writable for len / 2 + 2 u16s,
/// without overlap. A null input pointer is valid only with zero length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn node_icu4x_decode_utf16(
    state: &mut Utf16Decoder, input: *const u8, len: usize, output: *mut u16,
    big_endian: bool, flush: bool, fatal: bool, ignore_bom: bool,
) -> isize {
    let input = if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(input, len) }
    };
    let mut written = 0;
    let mut write = |unit| {
        unsafe { output.add(written).write(unit) };
        written += 1;
    };
    let result = state.decode(input, big_endian, flush, fatal, &mut write);
    let mut count = if result { written as isize } else { -1 };
    if count > 0 && !ignore_bom && !state.bom_seen {
        if unsafe { output.read() } == 0xfeff {
            count -= 1;
            unsafe { std::ptr::copy(output.add(1), output, count as usize) };
        }
        state.bom_seen = true;
    }
    if flush {
        *state = Utf16Decoder { lead: 0, byte: -1, bom_seen: false };
    }
    count
}

impl Utf16Decoder {
    fn decode(
        &mut self, input: &[u8], big_endian: bool, flush: bool, fatal: bool,
        write: &mut impl FnMut(u16),
    ) -> bool {
        let mut bytes = input.iter().copied();
        let mut buffered_lead = self.lead != 0;
        loop {
            let partial = self.byte >= 0;
            let Some(first) = (if partial { Some(self.byte as u8) } else { bytes.next() }) else {
                break;
            };
            let Some(second) = bytes.next() else {
                self.byte = i16::from(first);
                break;
            };
            self.byte = -1;
            let unit = if big_endian {
                u16::from_be_bytes([first, second])
            } else {
                u16::from_le_bytes([first, second])
            };
            let trail = (0xdc00..=0xdfff).contains(&unit);
            if self.lead != 0 {
                let lead = std::mem::take(&mut self.lead);
                if trail {
                    write(lead);
                    write(unit);
                    continue;
                }
                if fatal {
                    // The converter retains the first byte of lookahead after
                    // rejecting a lead surrogate resumed from an earlier chunk.
                    if buffered_lead {
                        self.byte = i16::from(first);
                    }
                    return false;
                }
                write(0xfffd);
            }
            if (0xd800..=0xdbff).contains(&unit) {
                self.lead = unit;
                buffered_lead = partial;
            } else if trail {
                if fatal {
                    return false;
                }
                write(0xfffd);
            } else {
                write(unit);
            }
        }
        if flush && (self.lead != 0 || self.byte >= 0) {
            if fatal {
                return false;
            }
            write(0xfffd);
        }
        true
    }
}
