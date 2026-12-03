use crate::crl_name::tlv;

fn restrictions(input: &[u8]) -> Option<bool> {
    let (0x30, _, remaining) = tlv(input)? else { return None };
    if remaining.is_empty() { return Some(false); }
    let (0x30, mut aux, _) = tlv(remaining)? else { return None };
    for expected in [0x30, 0xa0] {
        if aux.first() == Some(&expected) {
            let (_, contents, rest) = tlv(aux)?;
            if !contents.is_empty() { return Some(true); }
            aux = rest;
        }
    }
    Some(false)
}

/// # Safety
/// The input is readable for `len` bytes for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_aux_restricted(data: *const u8, len: usize) -> i32 {
    let Some(data) = (unsafe { crate::input(data, len) }) else { return -1 };
    match restrictions(data) {
        Some(false) => 0,
        Some(true) => 1,
        None => -1,
    }
}

#[cfg(test)]
mod tests {
    use super::restrictions;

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
        ] {
            assert_eq!(restrictions(&[cert.as_slice(), aux].concat()), Some(expected));
        }
        assert_eq!(restrictions(&[0x30, 0x01]), None);
        assert_eq!(restrictions(&[0x30, 0x00, 0x30, 0x02, 0x30]), None);
    }
}
