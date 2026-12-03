use x509_parser::der_parser::asn1_rs::{FromBer, Oid, ToDer};

pub(crate) fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    tlv_at_depth(input, 0)
}

fn tlv_at_depth(input: &[u8], depth: usize) -> Option<(u8, &[u8], &[u8])> {
    if depth >= 30 { return None; }
    let (&tag, mut input) = input.split_first()?;
    if tag & 0x1f == 0x1f {
        let mut first_tag_byte = true;
        loop {
            let (&byte, rest) = input.split_first()?;
            if first_tag_byte && byte == 0x80 { return None; }
            first_tag_byte = false;
            input = rest;
            if byte & 0x80 == 0 { break; }
        }
    }
    let (&first, input) = input.split_first()?;
    if first == 0x80 {
        if tag & 0x20 == 0 { return None; }
        let mut rest = input;
        loop {
            if rest.starts_with(&[0, 0]) {
                let consumed = input.len() - rest.len();
                return Some((tag, &input[..consumed], &rest[2..]));
            }
            let (_, _, remaining) = tlv_at_depth(rest, depth + 1)?;
            rest = remaining;
        }
    }
    let (len, input) = if first & 0x80 == 0 {
        (usize::from(first), input)
    } else {
        let count = usize::from(first & 0x7f);
        if count > std::mem::size_of::<usize>() || input.len() < count { return None; }
        let mut len = 0usize;
        for &byte in &input[..count] { len = len.checked_mul(256)?.checked_add(usize::from(byte))?; }
        (len, &input[count..])
    };
    if input.len() < len { return None; }
    Some((tag, &input[..len], &input[len..]))
}

pub(crate) fn der_value(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else {
        let length = content.len().to_be_bytes();
        let start = length.iter().position(|&byte| byte != 0).unwrap_or(length.len());
        out.push(0x80 | (length.len() - start) as u8);
        out.extend_from_slice(&length[start..]);
    }
    out.extend_from_slice(content);
    out
}

pub(crate) fn der_sequence(content: &[u8]) -> Vec<u8> {
    der_value(0x30, content)
}

fn directory_string_parts(mut parts: &[u8], depth: usize, bytes: &mut Vec<u8>) -> Option<()> {
    if depth > 5 { return None; }
    while !parts.is_empty() {
        let (tag, data, rest) = tlv(parts)?;
        if tag & 0x20 == 0 {
            bytes.extend_from_slice(data);
        } else {
            directory_string_parts(data, depth + 1, bytes)?;
        }
        parts = rest;
    }
    Some(())
}

fn directory_attribute_value(encoded: &[u8]) -> Option<Vec<u8>> {
    let (tag, data, rest) = tlv(encoded)?;
    if !rest.is_empty() || tag & 0xc0 != 0 { return None; }
    if tag == 0x30 { return Some(encoded.to_vec()); }
    let primitive = tag & 0x1f;
    let mut parts = Vec::new();
    let bytes = if tag & 0x20 != 0 {
        directory_string_parts(data, 0, &mut parts)?;
        &parts
    } else { data };
    let utf8 = match primitive {
        12 => std::str::from_utf8(bytes).ok()?.as_bytes().to_vec(),
        19 | 20 | 22 => bytes.iter().copied().map(char::from).collect::<String>().into_bytes(),
        28 | 30 => wide_name_value(u32::from(primitive), bytes)?,
        3 => return bit_string_der(&der_value(3, bytes)),
        7..=9 | 11 | 13..=15 | 18 | 29 => return Some(der_value(primitive, bytes)),
        _ => return None,
    };
    let mut normalized = Vec::with_capacity(utf8.len());
    let mut pending_space = false;
    for byte in utf8 {
        if byte.is_ascii_whitespace() || byte == 0x0b {
            pending_space = !normalized.is_empty();
        } else {
            if pending_space { normalized.push(b' '); }
            normalized.push(byte.to_ascii_lowercase());
            pending_space = false;
        }
    }
    Some(der_value(0x0c, &normalized))
}

pub(crate) fn canonical_directory_name(encoded: &[u8]) -> Option<Vec<u8>> {
    let mut rdns = content(encoded, 0x30)?;
    let mut canonical = Vec::new();
    while !rdns.is_empty() {
        let mut rdn = content(take(&mut rdns, 0x31)?, 0x31)?;
        let mut attributes = Vec::new();
        while !rdn.is_empty() {
            let entry = content(take(&mut rdn, 0x30)?, 0x30)?;
            let (value, oid) = Oid::from_ber(entry).ok()?;
            let mut attribute = oid.to_der_vec().ok()?;
            attribute.extend(directory_attribute_value(value)?);
            attributes.push(der_sequence(&attribute));
        }
        if !attributes.is_empty() {
            attributes.sort_unstable();
            canonical.extend(der_value(0x31, &attributes.concat()));
        }
    }
    Some(canonical)
}

pub(crate) fn hashed_directory_name(encoded: &[u8]) -> Option<u32> {
    use sha1::{Digest, Sha1};
    let digest = Sha1::digest(canonical_directory_name(encoded)?);
    Some(u32::from_le_bytes(digest[..4].try_into().ok()?))
}

pub(crate) fn wide_name_value(tag: u32, data: &[u8]) -> Option<Vec<u8>> {
    match tag {
        28 if data.len().is_multiple_of(4) => {
            let mut text = String::new();
            for &bytes in data.as_chunks::<4>().0 { text.push(char::from_u32(u32::from_be_bytes(bytes))?); }
            Some(text.into_bytes())
        }
        30 if data.len().is_multiple_of(2) => {
            let mut text = String::new();
            for &bytes in data.as_chunks::<2>().0 { text.push(char::from_u32(u32::from(u16::from_be_bytes(bytes)))?); }
            Some(text.into_bytes())
        }
        _ => None,
    }
}

pub(crate) fn take<'a>(input: &mut &'a [u8], expected: u8) -> Option<&'a [u8]> {
    let before = *input;
    let (tag, _, rest) = tlv(before)?;
    if tag != expected { return None; }
    *input = rest;
    Some(&before[..before.len() - rest.len()])
}

pub(crate) fn content(input: &[u8], expected: u8) -> Option<&[u8]> {
    let (tag, content, rest) = tlv(input)?;
    if tag != expected || !rest.is_empty() { return None; }
    Some(content)
}

pub(crate) fn append_ber_string(input: &[u8], primitive_tag: u8, depth: usize, out: &mut Vec<u8>) -> Option<()> {
    let (tag, mut value, rest) = tlv(input)?;
    if !rest.is_empty() { return None; }
    if tag == primitive_tag && depth <= 6 {
        out.extend_from_slice(value);
    } else if tag == primitive_tag | 0x20 && depth <= 5 {
        while !value.is_empty() {
            let child_tag = *value.first()?;
            if child_tag != primitive_tag && child_tag != primitive_tag | 0x20 { return None; }
            let child = take(&mut value, child_tag)?;
            append_ber_string(child, primitive_tag, depth + 1, out)?;
        }
    } else { return None; }
    Some(())
}

pub(crate) fn bit_string_der(encoded: &[u8]) -> Option<Vec<u8>> {
    let mut value = Vec::new();
    append_ber_string(encoded, 0x03, 0, &mut value)?;
    if value.is_empty() || value[0] > 7 { return None; }
    if value.len() == 1 {
        value[0] = 0;
    } else {
        let unused = value[0];
        *value.last_mut()? &= u8::MAX << unused;
    }
    Some(der_value(0x03, &value))
}
