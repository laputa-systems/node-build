use x509_parser::der_parser::asn1_rs::{Any, FromBer, Oid};

pub(crate) fn take(input: &[u8], expected: u8) -> Option<(&[u8], &[u8], &[u8])> {
    let (tag, content, rest) = crate::x509::tlv(input)?;
    if tag != expected { return None; }
    Some((content, &input[..input.len() - rest.len()], rest))
}

fn take_parameter(input: &[u8]) -> Option<&[u8]> {
    let (rest, _) = Any::from_ber(input).ok()?;
    if rest.len() >= input.len() || input[0] == 0 { return None; }
    let (_, content, _) = crate::x509::tlv(input)?;
    match input[0] {
        2 if content.is_empty() => return None,
        2 if content.len() > 1 &&
            ((content[0] == 0 && content[1] & 0x80 == 0) ||
             (content[0] == 0xff && content[1] & 0x80 != 0)) => return None,
        3 if content.is_empty() || content[0] > 7 => return None,
        5 if !content.is_empty() => return None,
        0x1e if content.len() % 2 != 0 => return None,
        _ => (),
    }
    if matches!(input[0], 1 | 2 | 3 | 5 | 6 | 10) {
        let (parsed_rest, _) = x509_parser::der_parser::ber::parse_ber(input).ok()?;
        if parsed_rest.len() != rest.len() { return None; }
    }
    Some(rest)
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
            values = take_parameter(values)?;
        }
        attributes = rest;
    }
    Some(())
}

// Node's password prompt recognizes constructed ciphertext containing arbitrary TLVs.
// The PBES2 decoder independently validates the encrypted data before decryption.
fn complete_chunks(mut content: &[u8], depth: usize) -> bool {
    if depth >= 30 { return false; }
    while !content.is_empty() {
        let Some((tag, bytes, rest)) = crate::x509::tlv(content) else { return false };
        if tag == 0 || (tag & 0x20 != 0 && !complete_chunks(bytes, depth + 1)) { return false; }
        content = rest;
    }
    true
}

fn encrypted_private_key(body: &[u8]) -> bool {
    let Some((algorithm, _, ciphertext)) = take(body, 0x30) else { return false };
    let Some((oid, _, parameters)) = take(algorithm, 0x06) else { return false };
    if oid.is_empty() || oid.last().is_some_and(|byte| byte & 0x80 != 0) ||
        oid.split_inclusive(|byte| byte & 0x80 == 0).any(|arc| arc[0] == 0x80) {
        return false;
    }
    if !parameters.is_empty() && !take_parameter(parameters).is_some_and(<[u8]>::is_empty) {
        return false;
    }
    match crate::x509::tlv(ciphertext) {
        Some((0x04, _, [])) => true,
        Some((0x24, chunks, [])) => complete_chunks(chunks, 0),
        _ => false,
    }
}

fn classify(format: i32, der: &[u8]) -> i32 {
    let Some((0x30, mut body, _)) = crate::x509::tlv(der) else { return -1 };
    if format == 3 {
        if body.first() == Some(&0x30) { return if encrypted_private_key(body) { 4 } else { -1 }; }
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
        "2.16.840.1.101.3.4.4.2" => 5,
        "1.3.101.110" => 6,
        "2.16.840.1.101.3.4.3.20" | "2.16.840.1.101.3.4.3.21" |
        "2.16.840.1.101.3.4.3.22" | "2.16.840.1.101.3.4.3.23" |
        "2.16.840.1.101.3.4.3.24" | "2.16.840.1.101.3.4.3.25" |
        "2.16.840.1.101.3.4.3.26" | "2.16.840.1.101.3.4.3.27" |
        "2.16.840.1.101.3.4.3.28" | "2.16.840.1.101.3.4.3.29" |
        "2.16.840.1.101.3.4.3.30" | "2.16.840.1.101.3.4.3.31" => 7,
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
        for last in 0x14..=0x1f {
            let slh = [0x30, 0x0d, 0x30, 0x0b, 0x06, 0x09,
                       0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last];
            assert_eq!(classify(1, &slh), 7);
        }
        let mut with_trailing = ed.to_vec();
        with_trailing.push(0);
        assert_eq!(classify(1, &with_trailing), 3);
    }
}
