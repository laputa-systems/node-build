use crate::crl_name::tlv;

fn restrictions(input: &[u8]) -> Option<bool> {
    let (0x30, _, remaining) = tlv(input)? else { return None };
    if remaining.is_empty() { return Some(false); }
    let (0x30, mut aux, _) = tlv(remaining)? else { return None };
    let mut restricted = false;
    let mut previous = None;
    while !aux.is_empty() {
        let (tag, contents, rest) = tlv(aux)?;
        let field = match tag {
            0x30 => 0,        // trust
            0xa0 => 1,        // reject
            0x0c | 0x2c => 2, // alias
            0x04 | 0x24 => 3, // keyid
            0xa1 => 4,        // other
            _ => return None,
        };
        if previous.is_some_and(|index| index >= field) { return None; }
        restricted |= field <= 1 && !contents.is_empty();
        previous = Some(field);
        aux = rest;
    }
    Some(restricted)
}

/// # Safety
/// For nonzero `len`, `data` points to `len` readable bytes that are not mutated during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_aux_restricted(data: *const u8, len: usize) -> i32 {
    // SAFETY: the caller guarantees the input is readable for the call.
    let Some(data) = (unsafe { crate::input(data, len) }) else { return -1 };
    match restrictions(data) {
        Some(false) => 0,
        Some(true) => 1,
        None => -1,
    }
}

#[cfg(test)]
mod tests {
    use super::{gshim_x509_aux_restricted, restrictions};

    #[test]
    fn rejects_invalid_ffi_inputs() {
        // SAFETY: null and empty inputs require no readable memory.
        assert_eq!(unsafe { gshim_x509_aux_restricted(std::ptr::null(), 0) }, -1);
        // SAFETY: a null pointer is rejected before dereference.
        assert_eq!(unsafe { gshim_x509_aux_restricted(std::ptr::null(), 1) }, -1);
        // SAFETY: an overlarge length is rejected before dereference.
        assert_eq!(unsafe { gshim_x509_aux_restricted(std::ptr::dangling(), usize::MAX) }, -1);
    }

    #[test]
    fn auxiliary_trust_and_reject_lists_are_distinguished_from_aliases() {
        let cert = [0x30, 0x00];
        assert_eq!(restrictions(&cert), Some(false));
        for (aux, expected) in [
            (&[0x30, 0x00][..], false),
            (&[0x30, 0x02, 0x30, 0x00], false),
            (&[0x30, 0x02, 0xa0, 0x00], false),
            (&[0x30, 0x03, 0x0c, 0x01, b'a'], false),
            (&[0x30, 0x05, 0x30, 0x03, 0x06, 0x01, 0x2a], true),
            (&[0x30, 0x05, 0xa0, 0x03, 0x06, 0x01, 0x2a], true),
            (&[0x30, 0x07, 0x30, 0x00, 0xa0, 0x03, 0x06, 0x01, 0x2a], true),
            (&[0x30, 0x80, 0xa0, 0x03, 0x06, 0x01, 0x2a, 0x00, 0x00], true),
        ] {
            assert_eq!(restrictions(&[cert.as_slice(), aux].concat()), Some(expected));
        }
        assert_eq!(restrictions(&[0x30, 0, 0x30, 4, 0x0c, 0, 0x30, 0]), None);
        assert_eq!(restrictions(&[0x30, 0x01]), None);
        assert_eq!(restrictions(&[0x30, 0x00, 0x30, 0x02, 0x30]), None);
    }
}
