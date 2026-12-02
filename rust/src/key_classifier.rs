use x509_parser::der_parser::asn1_rs::{FromBer, Oid};

fn classify(format: i32, der: &[u8]) -> i32 {
    let Some((0x30, mut body, _)) = crate::x509::tlv(der) else { return -1 };
    if format == 3 {
        let Some((0x02, _, rest)) = crate::x509::tlv(body) else { return -1 };
        body = rest;
    } else if format != 1 {
        return -1;
    }
    let Some((0x30, algorithm, _)) = crate::x509::tlv(body) else { return -1 };
    let Ok((_, oid)) = Oid::from_ber(algorithm) else { return -1 };
    match oid.to_id_string().as_str() {
        "1.2.840.113549.1.1.1" => 1,
        "1.2.840.113549.1.1.10" => 2,
        "1.3.101.112" => 3,
        _ => 0,
    }
}

/// # Safety
/// `der` must address `len` readable bytes, retained unmodified for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_key_classify_der(format: i32, der: *const u8, len: usize) -> i32 {
    // SAFETY: the caller provides a readable input range.
    let Some(der) = (unsafe { super::input(der, len) }) else { return -1 };
    classify(format, der)
}

#[cfg(test)]
mod tests {
    use super::classify;

    #[test]
    fn classifies_recognized_oid_before_key_validation() {
        let rsa = [0x30, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        let pss = [0x30, 0x0d, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
        let ed = [0x30, 0x07, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
        let other = [0x30, 0x07, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71];
        assert_eq!(classify(1, &ed), 3);
        assert_eq!(classify(1, &other), 0);
        assert_eq!(classify(1, &rsa), 1);
        assert_eq!(classify(1, &pss), 2);
        assert_eq!(classify(1, &ed[..8]), -1);
        assert_eq!(classify(2, &ed), -1);
        let private_ed = [0x30, 0x0a, 0x02, 0x01, 0, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
        assert_eq!(classify(3, &private_ed), 3);
        let mut with_trailing = ed.to_vec();
        with_trailing.push(0);
        assert_eq!(classify(1, &with_trailing), 3);
    }
}
