use x509_parser::der_parser::asn1_rs::{Any, FromBer, Oid};

pub(crate) fn take(input: &[u8], expected: u8) -> Option<(&[u8], &[u8], &[u8])> {
    let (tag, content, rest) = crate::x509::tlv(input)?;
    if tag != expected { return None; }
    Some((content, &input[..input.len() - rest.len()], rest))
}

pub(crate) fn pkcs8_attributes(input: &[u8]) -> Option<()> {
    let (mut attributes, _, rest) = take(input, 0xa0)?;
    if !rest.is_empty() { return None; }
    while !attributes.is_empty() {
        let (attribute, _, rest) = take(attributes, 0x30)?;
        let (values, _) = Oid::from_ber(attribute).ok()?;
        let (mut values, _, trailing) = take(values, 0x31)?;
        if !trailing.is_empty() { return None; }
        while !values.is_empty() {
            let (rest, _) = Any::from_ber(values).ok()?;
            if rest.len() >= values.len() || values[0] == 0 { return None; }
            let (_, content, _) = crate::x509::tlv(values)?;
            match values[0] {
                2 if content.is_empty() => return None,
                2 if content.len() > 1 &&
                    ((content[0] == 0 && content[1] & 0x80 == 0) ||
                     (content[0] == 0xff && content[1] & 0x80 != 0)) => return None,
                3 if content.is_empty() || content[0] > 7 => return None,
                5 if !content.is_empty() => return None,
                0x1e if content.len() % 2 != 0 => return None,
                _ => (),
            }
            // Validate known primitive ASN.1 types; constructed ANY values remain opaque.
            if matches!(values[0], 1 | 2 | 3 | 5 | 6 | 10) {
                let (parsed_rest, _) = x509_parser::der_parser::ber::parse_ber(values).ok()?;
                if parsed_rest.len() != rest.len() { return None; }
            }
            values = rest;
        }
        attributes = rest;
    }
    Some(())
}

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
