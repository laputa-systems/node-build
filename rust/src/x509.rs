use crate::crl_name::{append_ber_string, bit_string_der, canonical_directory_name, content, der_sequence, der_value, hashed_directory_name, take, wide_name_value};
pub(crate) use crate::crl_name::tlv;
use x509_parser::prelude::{FromDer, GeneralName};
use x509_parser::der_parser::asn1_rs::{Any, FromBer, Oid};
use x509_parser::der_parser::asn1_rs::ToDer;

fn escaped(bytes: &[u8], unicode: bool, prefix: Option<&str>) -> Vec<u8> {
    let safe = bytes.iter().all(|&b| {
        !matches!(b, b'"' | b'\\' | b',' | b'\'') &&
            if unicode { b >= b' ' && b != 0x7f } else { (b' '..=b'~').contains(&b) }
    });
    let mut out = Vec::new();
    if !safe { out.push(b'"'); }
    if let Some(prefix) = prefix { out.extend_from_slice(prefix.as_bytes()); out.push(b':'); }
    if safe {
        out.extend_from_slice(bytes);
    } else {
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            match b {
                b'\\' => out.extend_from_slice(b"\\\\"),
                b'"' => out.extend_from_slice(b"\\\""),
                b' '..=b'~' if b != b',' => out.push(b),
                0x80..=0xff if unicode => out.push(b),
                _ => out.extend_from_slice(format!("\\u{b:04x}").as_bytes())
            }
            i += 1;
        }
        out.push(b'"');
    }
    out
}

fn simple_san(tag: u8, bytes: &[u8]) -> Option<Vec<u8>> {
    let prefix = match tag {
        0x81 => "email:",
        0x82 => "DNS:",
        0x86 => "URI:",
        _ => return None,
    };
    let mut output = prefix.as_bytes().to_vec();
    output.extend(escaped(bytes, false, None));
    Some(output)
}

fn object_names(oid: &[u8]) -> Option<(Option<&'static str>, Option<&'static str>)> {
    let objects = super::x509_oids::OBJECT_NAMES;
    let index = objects.binary_search_by(|entry| entry.0.cmp(oid)).ok()?;
    Some((objects[index].1, objects[index].2))
}

fn parse_name(input: &[u8]) -> Option<Vec<Vec<(Oid<'_>, Any<'_>)>>> {
    let mut sequence = content(input, 0x30)?;
    let mut rdns = Vec::new();
    while !sequence.is_empty() {
        let mut set = content(take(&mut sequence, 0x31)?, 0x31)?;
        if set.is_empty() { return None; }
        let mut attrs = Vec::new();
        while !set.is_empty() {
            let mut attribute = content(take(&mut set, 0x30)?, 0x30)?;
            let (rest, oid) = Oid::from_der(attribute).ok()?;
            attribute = rest;
            let (rest, value) = Any::from_der(attribute).ok()?;
            if !rest.is_empty() || value.class() != x509_parser::der_parser::asn1_rs::Class::Universal ||
                !matches!(value.tag().0, 3 | 7..=9 | 11..=16 | 18..=20 | 22 | 28..=30) { return None; }
            match value.tag().0 {
                3 if value.data.first().is_none_or(|&unused| unused > 7) => return None,
                12 => { std::str::from_utf8(value.data).ok()?; }
                tag @ (28 | 30) => { wide_name_value(tag, value.data)?; }
                _ => {}
            }
            attrs.push((oid, value));
        }
        rdns.push(attrs);
    }
    Some(rdns)
}

/// # Safety
/// The input is `len` readable bytes for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_directory_name_hash(data: *const u8, len: usize) -> i64 {
    // SAFETY: input memory is readable by the caller's contract.
    let data = unsafe { super::input(data, len) };
    data.and_then(hashed_directory_name).map_or(-1, i64::from)
}

struct NameEntry {
    rdn: usize,
    oid: String,
    label: String,
    value: Option<Vec<u8>>,
}

fn name_entries(encoded: &[u8]) -> Option<Vec<NameEntry>> {
    let mut entries = Vec::new();
    for (rdn, attrs) in parse_name(encoded)?.into_iter().enumerate() {
        for (oid, any) in attrs {
            let numeric = oid.to_id_string();
            let label = match object_names(oid.as_bytes()) {
                Some((Some(short), _)) => short.to_owned(),
                Some((None, _)) => return None,
                None => numeric.clone(),
            };
            let value = match any.tag().0 {
                12 => Some(std::str::from_utf8(any.data).ok()?.as_bytes().to_vec()),
                18..=20 | 22..=24 | 26 => Some(any.data.iter().map(|&b| char::from(b)).collect::<String>().into_bytes()),
                tag @ (28 | 30) => Some(wide_name_value(tag, any.data)?),
                _ => None,
            };
            entries.push(NameEntry { rdn, oid: numeric, label, value });
        }
    }
    Some(entries)
}

pub(crate) fn name(encoded: &[u8], rfc2253: bool) -> Option<Vec<u8>> {
    let mut rdns = parse_name(encoded)?;
    if rfc2253 { rdns.reverse(); }
    let mut result = Vec::new();
    for (r, mut attrs) in rdns.into_iter().enumerate() {
        if r != 0 { result.extend_from_slice(if rfc2253 { b"," } else { b"\n" }); }
        if rfc2253 { attrs.reverse(); }
        for (a, (oid, any)) in attrs.iter().enumerate() {
            if a != 0 { result.extend_from_slice(if rfc2253 { b"+" } else { b" + " }); }
            let names = object_names(oid.as_bytes());
            let numeric = oid.to_id_string();
            let label = match names {
                Some((Some(short), _)) => short,
                Some((None, _)) => return None,
                None => &numeric,
            };
            result.extend_from_slice(label.as_bytes());
            result.push(b'=');
            let tag = any.tag().0;
            if rfc2253 && (names.is_none() || !matches!(tag, 12 | 18..=20 | 22..=24 | 26 | 28 | 30)) {
                result.push(b'#');
                for b in any.to_der_vec().ok()? { result.extend_from_slice(format!("{b:02X}").as_bytes()); }
                continue;
            }
            let bytes = match tag {
                3 => any.data.get(1..)?.iter().map(|&b| char::from(b)).collect::<String>().into_bytes(),
                12 => any.data.to_vec(),
                tag @ (28 | 30) => wide_name_value(tag, any.data)?,
                _ => any.data.iter().map(|&b| char::from(b)).collect::<String>().into_bytes(),
            };
            for (i, &b) in bytes.iter().enumerate() {
                if b < 32 || b == 127 {
                    if rfc2253 { result.push(b); } else { result.extend_from_slice(format!("\\{b:02X}").as_bytes()); }
                } else if matches!(b, b',' | b'+' | b'"' | b'\\' | b'<' | b'>' | b';') || (i == 0 && matches!(b, b' ' | b'#')) || (i + 1 == bytes.len() && b == b' ') {
                    result.push(b'\\'); result.push(b);
                } else { result.push(b); }
            }
        }
    }
    Some(result)
}

fn general_name(input: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let (tag, content, rest) = tlv(input)?;
    if let Some(simple) = simple_san(tag, content) { return Some((simple, rest)); }
    if tag == 0xa4 {
        let mut out = b"DirName:".to_vec();
        out.extend(escaped(&name(content, true)?, true, None));
        return Some((out, rest));
    }
    let consumed = input.len() - rest.len();
    let (_, parsed) = GeneralName::from_der(&input[..consumed]).ok()?;
    let value = match parsed {
        GeneralName::IPAddress(b) => {
            let address = match b.len() {
                4 => format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
                16 => b.as_chunks::<2>().0.iter().map(|&c| format!("{:X}", u16::from_be_bytes(c))).collect::<Vec<_>>().join(":"),
                n => format!("<invalid length={n}>"),
            };
            format!("IP Address:{address}").into_bytes()
        }
        GeneralName::RegisteredID(oid) => format!("Registered ID:{}", oid.to_id_string()).into_bytes(),
        GeneralName::X400Address(_) => b"X400Name:<unsupported>".to_vec(),
        GeneralName::EDIPartyName(_) => b"EdiPartyName:<unsupported>".to_vec(),
        GeneralName::OtherName(oid, data) => {
            let (tag, wrapped, after) = tlv(data)?;
            if tag != 0xa0 || !after.is_empty() { return None; }
            let (tag, value, after) = tlv(wrapped)?;
            if !after.is_empty() { return None; }
            let (prefix, unicode, value_tag) = match oid.to_id_string().as_str() {
                "1.3.6.1.5.5.7.8.5" => ("XmppAddr", true, 0x0c),
                "1.3.6.1.5.5.7.8.7" => ("SRVName", false, 0x16),
                "1.3.6.1.5.5.7.8.8" => ("NAIRealm", true, 0x0c),
                "1.3.6.1.5.5.7.8.9" => ("SmtpUTF8Mailbox", true, 0x0c),
                "1.3.6.1.4.1.311.20.2.3" => ("UPN", true, 0x0c),
                _ => return Some((b"othername:<unsupported>".to_vec(), rest)),
            };
            if tag != value_tag { b"othername:<unsupported>".to_vec() }
            else {
                let mut out = b"othername:".to_vec();
                out.extend(escaped(value, unicode, Some(prefix))); out
            }
        },
        _ => return None,
    };
    Some((value, rest))
}

pub(crate) fn subject_alt_name(der: &[u8]) -> Option<Vec<u8>> {
    let (tag, mut names, remaining) = tlv(der)?;
    if tag != 0x30 || !remaining.is_empty() || names.is_empty() { return None; }
    let mut out = Vec::new();
    while !names.is_empty() {
        let (value, rest) = general_name(names)?;
        if !out.is_empty() { out.extend_from_slice(b", "); }
        out.extend(value);
        names = rest;
    }
    Some(out)
}

pub(crate) fn info_access(der: &[u8]) -> Option<Vec<u8>> {
    let (tag, mut descriptions, remaining) = tlv(der)?;
    if tag != 0x30 || !remaining.is_empty() || descriptions.is_empty() { return None; }
    let mut out = Vec::new();
    while !descriptions.is_empty() {
        let (tag, description, rest) = tlv(descriptions)?;
        if tag != 0x30 { return None; }
        let (location, oid) = x509_parser::der_parser::Oid::from_der(description).ok()?;
        let numeric = oid.to_id_string();
        let method = match object_names(oid.as_bytes()) {
            Some((short, long)) => long.or(short)?,
            None => &numeric,
        };
        let (value, rest_location) = general_name(location)?;
        if !rest_location.is_empty() { return None; }
        if !out.is_empty() { out.push(b'\n'); }
        out.extend_from_slice(method.as_bytes());
        out.extend_from_slice(b" - ");
        out.extend(value);
        descriptions = rest;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::{escaped, simple_san, tlv};

    fn ber_samples(der: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let (_, outer, _) = tlv(der).unwrap();
        let (_, tbs, tail) = tlv(outer).unwrap();
        assert!(outer.len() < 65536 && tbs.len() < 65536);
        let mut expanded_tbs = vec![0x30, 0x83, 0, (tbs.len() >> 8) as u8, tbs.len() as u8];
        expanded_tbs.extend_from_slice(tbs);
        let mut expanded_outer = expanded_tbs.clone();
        expanded_outer.extend_from_slice(tail);
        let n = expanded_outer.len();
        let mut nonminimal = vec![0x30, 0x83, 0, (n >> 8) as u8, n as u8];
        nonminimal.extend_from_slice(&expanded_outer);
        let mut expected_nonminimal = vec![0x30, 0x82, (n >> 8) as u8, n as u8];
        expected_nonminimal.extend_from_slice(&expanded_outer);
        let mut indefinite_tbs = vec![0x30, 0x80];
        indefinite_tbs.extend_from_slice(tbs);
        indefinite_tbs.extend_from_slice(&[0, 0]);
        let mut indefinite_outer = indefinite_tbs;
        indefinite_outer.extend_from_slice(tail);
        let n = indefinite_outer.len();
        let mut indefinite = vec![0x30, 0x80];
        indefinite.extend_from_slice(&indefinite_outer);
        indefinite.extend_from_slice(&[0, 0]);
        let mut expected_indefinite = vec![0x30, 0x82, (n >> 8) as u8, n as u8];
        expected_indefinite.extend_from_slice(&indefinite_outer);
        let (_, algorithm, signature) = tlv(tail).unwrap();
        assert!(algorithm.len() < 128);
        let mut nonminimal_algorithm = outer[..outer.len() - tail.len()].to_vec();
        nonminimal_algorithm.extend_from_slice(&[0x30, 0x81, algorithm.len() as u8]);
        nonminimal_algorithm.extend_from_slice(algorithm);
        nonminimal_algorithm.extend_from_slice(signature);
        let nonminimal_algorithm = super::der_sequence(&nonminimal_algorithm);
        let mut fields = tbs;
        if fields.first() == Some(&0xa0) { super::take(&mut fields, 0xa0).unwrap(); }
        super::take(&mut fields, 0x02).unwrap();
        super::take(&mut fields, 0x30).unwrap();
        let issuer_offset = tbs.len() - fields.len();
        let issuer = super::take(&mut fields, 0x30).unwrap();
        let issuer_body = super::content(issuer, 0x30).unwrap();
        let mut indefinite_issuer = tbs[..issuer_offset].to_vec();
        indefinite_issuer.extend_from_slice(&[0x30, 0x80]);
        indefinite_issuer.extend_from_slice(issuer_body);
        indefinite_issuer.extend_from_slice(&[0, 0]);
        indefinite_issuer.extend_from_slice(fields);
        let mut indefinite_issuer = super::der_sequence(&indefinite_issuer);
        indefinite_issuer.extend_from_slice(tail);
        let indefinite_issuer = super::der_sequence(&indefinite_issuer);
        let signature_data = super::content(signature, 0x03).unwrap();
        let mut modified_signature = signature_data.to_vec();
        modified_signature[0] = 3;
        *modified_signature.last_mut().unwrap() = 0xff;
        let mut signature_body = outer[..outer.len() - signature.len()].to_vec();
        signature_body.extend(super::der_value(0x03, &modified_signature));
        let bit_padding = super::der_sequence(&signature_body);
        *signature_body.last_mut().unwrap() = 0xf8;
        let expected_padding = super::der_sequence(&signature_body);
        let mut empty_signature_body = outer[..outer.len() - signature.len()].to_vec();
        empty_signature_body.extend_from_slice(&[0x03, 0x01, 0x03]);
        let empty_signature = super::der_sequence(&empty_signature_body);
        *empty_signature_body.last_mut().unwrap() = 0;
        let expected_empty_signature = super::der_sequence(&empty_signature_body);
        let data = &signature_data[1..];
        let split = data.len() / 2;
        let mut first = vec![0];
        first.extend_from_slice(&data[..split]);
        let mut second = vec![0];
        second.extend_from_slice(&data[split..]);
        let mut constructed_signature = vec![0x23, 0x80];
        constructed_signature.extend(super::der_value(0x03, &first));
        constructed_signature.extend(super::der_value(0x03, &second));
        constructed_signature.extend_from_slice(&[0, 0]);
        let mut constructed_body = outer[..outer.len() - signature.len()].to_vec();
        constructed_body.extend(constructed_signature);
        let constructed = super::der_sequence(&constructed_body);
        first.extend(second);
        let mut expected_constructed = outer[..outer.len() - signature.len()].to_vec();
        expected_constructed.extend(super::der_value(0x03, &first));
        let expected_constructed = super::der_sequence(&expected_constructed);
        let mut nested = super::der_value(0x03, signature_data);
        for _ in 0..6 {
            let mut wrapped = vec![0x23, 0x80];
            wrapped.extend(nested);
            wrapped.extend_from_slice(&[0, 0]);
            nested = wrapped;
        }
        let mut nested_body = outer[..outer.len() - signature.len()].to_vec();
        nested_body.extend(nested);
        let nested = super::der_sequence(&nested_body);
        vec![(nonminimal, expected_nonminimal), (indefinite, expected_indefinite), (nonminimal_algorithm, der.to_vec()), (indefinite_issuer.clone(), indefinite_issuer), (bit_padding, expected_padding), (empty_signature, expected_empty_signature), (constructed, expected_constructed), (nested, der.to_vec())]
    }

    fn time_samples(der: &[u8]) -> Vec<Vec<u8>> {
        let (_, outer, _) = tlv(der).unwrap();
        let tbs = super::take(&mut &outer[..], 0x30).unwrap();
        let tail = &outer[tbs.len()..];
        let tbs_body = super::content(tbs, 0x30).unwrap();
        let mut fields = tbs_body;
        if fields.first() == Some(&0xa0) { super::take(&mut fields, 0xa0).unwrap(); }
        super::take(&mut fields, 0x02).unwrap();
        super::take(&mut fields, 0x30).unwrap();
        super::take(&mut fields, 0x30).unwrap();
        let prefix = &tbs_body[..tbs_body.len() - fields.len()];
        let validity = super::take(&mut fields, 0x30).unwrap();
        let mut validity = super::content(validity, 0x30).unwrap();
        let tag = validity[0];
        super::take(&mut validity, tag).unwrap();
        let samples: &[(u8, &[u8])] = &[
            (0x17, b"261026020925Z"), (0x17, b"2610260209+0100"),
            (0x17, b"261026020925+1200"), (0x17, b"261326020925Z"),
            (0x17, b"500101000000Z"), (0x18, b"20260228120000.123Z"),
            (0x18, b"20260228120000.0Z"), (0x18, b"20260229120000Z"),
            (0x18, b"00000101000000Z"), (0x18, b"99991231235959Z"),
            (0x17, b"261026020925+1300"), (0x18, b"202602281200.123Z"),
        ];
        let mut inputs: Vec<_> = samples.iter().map(|(tag, value)| (*tag, value.to_vec())).collect();
        let mut constructed = super::der_value(0x17, b"261026");
        constructed.extend(super::der_value(0x17, b"020925Z"));
        inputs.push((0x37, constructed));
        for year in [0, 49, 50, 99] {
            for month in [0, 1, 2, 12, 13] {
                for day in [0, 1, 28, 29, 30, 31, 32] {
                    inputs.push((0x17, format!("{year:02}{month:02}{day:02}235959Z").into_bytes()));
                }
            }
        }
        for sign in ["+", "-"] {
            for hour in [0, 1, 12, 13] {
                for minute in [0, 30, 59, 60] {
                    inputs.push((0x17, format!("261026020925{sign}{hour:02}{minute:02}").into_bytes()));
                }
            }
        }
        inputs.iter().map(|(tag, value)| {
            let mut times = super::der_value(*tag, value);
            times.extend_from_slice(validity);
            let mut body = prefix.to_vec();
            body.extend(super::der_sequence(&times));
            body.extend_from_slice(fields);
            let mut certificate = super::der_sequence(&body);
            certificate.extend_from_slice(tail);
            super::der_sequence(&certificate)
        }).collect()
    }

    fn usage_samples(der: &[u8]) -> Vec<Vec<u8>> {
        let (_, outer, _) = tlv(der).unwrap();
        let tbs = super::take(&mut &outer[..], 0x30).unwrap();
        let tail = &outer[tbs.len()..];
        let body = super::content(tbs, 0x30).unwrap();
        let mut fields = body;
        if fields.first() == Some(&0xa0) { super::take(&mut fields, 0xa0).unwrap(); }
        for tag in [0x02, 0x30, 0x30, 0x30, 0x30, 0x30] { super::take(&mut fields, tag).unwrap(); }
        let prefix = &body[..body.len() - fields.len()];
        let wrapper = super::take(&mut fields, 0xa3).unwrap();
        let original = super::content(super::content(wrapper, 0xa3).unwrap(), 0x30).unwrap();
        let extension = |value: &[u8]| {
            let mut data = super::der_value(0x06, b"\x55\x1d\x25");
            data.extend(super::der_value(0x04, value));
            super::der_sequence(&data)
        };
        let both = b"\x30\x14\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02";
        let cases = vec![
            vec![extension(both)], vec![extension(b"\x30\x00")],
            vec![extension(b"\x31\x00")], vec![extension(b"\x30\x00\x01\x00")],
            vec![extension(both), extension(both)],
            vec![extension(b"\x30\x80\x06\x02\x2a\x03\x00\x00")],
            vec![extension(b"\x30\x04\x06\x02\x2a\x03")],
        ];
        cases.into_iter().map(|added| {
            let mut all = original.to_vec();
            all.extend(added.concat());
            let mut tbs = prefix.to_vec();
            tbs.extend(super::der_value(0xa3, &super::der_sequence(&all)));
            let mut cert = super::der_sequence(&tbs);
            cert.extend_from_slice(tail);
            super::der_sequence(&cert)
        }).collect()
    }

    fn rsa_samples(der: &[u8]) -> Vec<Vec<u8>> {
        let (_, outer, _) = tlv(der).unwrap();
        let tbs = super::take(&mut &outer[..], 0x30).unwrap();
        let tail = &outer[tbs.len()..];
        let body = super::content(tbs, 0x30).unwrap();
        let mut fields = body;
        if fields.first() == Some(&0xa0) { super::take(&mut fields, 0xa0).unwrap(); }
        for tag in [0x02, 0x30, 0x30, 0x30, 0x30] { super::take(&mut fields, tag).unwrap(); }
        let prefix = &body[..body.len() - fields.len()];
        super::take(&mut fields, 0x30).unwrap();
        let algorithm = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
        let samples: &[&[u8]] = &[b"\x01", b"\x0f", b"\x10", b"\x00\x80", b"\x01\x00"];
        samples.iter().map(|modulus| {
            let mut integers = super::der_value(0x02, modulus);
            integers.extend(super::der_value(0x02, b"\x03"));
            let mut point = vec![0];
            point.extend(super::der_sequence(&integers));
            let mut spki = algorithm.to_vec();
            spki.extend(super::der_value(0x03, &point));
            let mut tbs = prefix.to_vec();
            tbs.extend(super::der_sequence(&spki));
            tbs.extend_from_slice(fields);
            let mut cert = super::der_sequence(&tbs);
            cert.extend_from_slice(tail);
            super::der_sequence(&cert)
        }).collect()
    }

    fn ca_samples(der: &[u8]) -> Vec<Vec<u8>> {
        let (_, outer, _) = tlv(der).unwrap();
        let tbs = super::take(&mut &outer[..], 0x30).unwrap();
        let tail = &outer[tbs.len()..];
        let body = super::content(tbs, 0x30).unwrap();
        let mut fields = body;
        if fields.first() == Some(&0xa0) { super::take(&mut fields, 0xa0).unwrap(); }
        for tag in [0x02, 0x30, 0x30, 0x30, 0x30, 0x30] { super::take(&mut fields, tag).unwrap(); }
        let prefix = &body[..body.len() - fields.len()];
        let ext = |last: u8, value: &[u8]| {
            let mut encoded = super::der_value(0x06, &[0x55, 0x1d, last]);
            encoded.extend(super::der_value(0x04, value));
            super::der_sequence(&encoded)
        };
        let bc = ext(19, b"\x30\x03\x01\x01\xff");
        let cases = vec![
            vec![], vec![bc.clone()], vec![ext(19, b"\x30\x00")],
            vec![bc.clone(), ext(15, b"\x03\x02\x02\x04")],
            vec![bc.clone(), ext(15, b"\x03\x02\x07\x80")],
            vec![bc.clone(), ext(15, b"\x03\x01\x00")],
            vec![bc.clone(), bc.clone()],
            vec![ext(19, b"\x30\x06\x01\x01\xff\x02\x01\xff")],
            vec![bc.clone(), ext(31, b"\x30\x02\x30\x00")],
            vec![bc.clone(), ext(37, b"\x30\x00")],
            vec![bc.clone(), ext(37, b"\x31\x00")],
            vec![bc.clone(), ext(15, b"\x03\x02\x02\x04"), ext(15, b"\x03\x02\x02\x04")],
        ];
        cases.into_iter().map(|extensions| {
            let mut tbs = prefix.to_vec();
            tbs.extend(super::der_value(0xa3, &super::der_sequence(&extensions.concat())));
            let mut cert = super::der_sequence(&tbs);
            cert.extend_from_slice(tail);
            super::der_sequence(&cert)
        }).collect()
    }

    fn extension_samples(der: &[u8]) -> Vec<Vec<u8>> {
        let (_, outer, _) = tlv(der).unwrap();
        let tbs = super::take(&mut &outer[..], 0x30).unwrap();
        let tail = &outer[tbs.len()..];
        let body = super::content(tbs, 0x30).unwrap();
        let mut fields = body;
        if fields.first() == Some(&0xa0) { super::take(&mut fields, 0xa0).unwrap(); }
        for tag in [0x02, 0x30, 0x30, 0x30, 0x30, 0x30] { super::take(&mut fields, tag).unwrap(); }
        let prefix = &body[..body.len() - fields.len()];
        let wrapper = super::take(&mut fields, 0xa3).unwrap();
        assert!(fields.is_empty());
        let original = super::content(super::content(wrapper, 0xa3).unwrap(), 0x30).unwrap();
        let oid = super::der_value(0x06, b"\x2b\xce\x0f\x0c\x22");
        let extension = |critical: bool, value: &[u8]| {
            let mut data = oid.clone();
            if critical { data.extend_from_slice(&[0x01, 0x01, 0xff]); }
            data.extend(super::der_value(0x04, value));
            super::der_sequence(&data)
        };
        let first = extension(false, b"\x00,\xff");
        let second = extension(true, b"\x30\x00");
        let (_, first_body, rest) = tlv(original).unwrap();
        let mut indefinite = vec![0x30, 0x80];
        indefinite.extend_from_slice(first_body);
        indefinite.extend_from_slice(&[0, 0]);
        indefinite.extend_from_slice(rest);
        let mut noncanonical_true = oid.clone();
        noncanonical_true.extend_from_slice(&[0x01, 0x01, 0x01]);
        noncanonical_true.extend(super::der_value(0x04, b"\x30\x00"));
        let noncanonical_true = super::der_sequence(&noncanonical_true);
        let mut pieces = super::der_value(0x04, b"ab");
        pieces.extend(super::der_value(0x04, b"cd"));
        let mut constructed = oid.clone();
        constructed.extend(super::der_value(0x24, &pieces));
        let constructed = super::der_sequence(&constructed);
        let cases = vec![None, Some([original, &first].concat()), Some([original, &first, &second].concat()), Some([original, &second].concat()), Some(indefinite), Some([original, &noncanonical_true].concat()), Some([original, &constructed].concat())];
        cases.into_iter().map(|added| {
            let mut tbs = prefix.to_vec();
            if let Some(all) = added {
                tbs.extend(super::der_value(0xa3, &super::der_sequence(&all)));
            }
            let mut cert = super::der_sequence(&tbs);
            cert.extend_from_slice(tail);
            super::der_sequence(&cert)
        }).collect()
    }

    fn spki_samples(der: &[u8]) -> Vec<Vec<u8>> {
        let (_, outer, _) = tlv(der).unwrap();
        let tbs = super::take(&mut &outer[..], 0x30).unwrap();
        let tail = &outer[tbs.len()..];
        let body = super::content(tbs, 0x30).unwrap();
        let mut fields = body;
        if fields.first() == Some(&0xa0) { super::take(&mut fields, 0xa0).unwrap(); }
        for tag in [0x02, 0x30, 0x30, 0x30, 0x30] { super::take(&mut fields, tag).unwrap(); }
        let prefix = &body[..body.len() - fields.len()];
        let spki = super::take(&mut fields, 0x30).unwrap();
        let spki_body = super::content(spki, 0x30).unwrap();
        let mut parts = spki_body;
        let algorithm = super::take(&mut parts, 0x30).unwrap();
        let key = super::take(&mut parts, 0x03).unwrap();
        assert!(parts.is_empty());
        let mut nonminimal = vec![0x30, 0x83, 0, (spki_body.len() >> 8) as u8, spki_body.len() as u8];
        nonminimal.extend_from_slice(spki_body);
        let mut indefinite = vec![0x30, 0x80];
        indefinite.extend_from_slice(spki_body);
        indefinite.extend_from_slice(&[0, 0]);
        let algorithm_body = super::content(algorithm, 0x30).unwrap();
        assert!(algorithm_body.len() < 128);
        let mut nonminimal_algorithm = vec![0x30, 0x81, algorithm_body.len() as u8];
        nonminimal_algorithm.extend_from_slice(algorithm_body);
        nonminimal_algorithm.extend_from_slice(key);
        let nonminimal_algorithm = super::der_sequence(&nonminimal_algorithm);
        let mut constructed_key = vec![0x23, 0x80];
        constructed_key.extend_from_slice(key);
        constructed_key.extend_from_slice(&[0, 0]);
        let mut constructed = algorithm.to_vec();
        constructed.extend(constructed_key);
        let constructed = super::der_sequence(&constructed);
        [nonminimal, indefinite, nonminimal_algorithm, constructed].into_iter().map(|key| {
            let mut tbs = prefix.to_vec();
            tbs.extend(key);
            tbs.extend_from_slice(fields);
            let mut cert = super::der_sequence(&tbs);
            cert.extend_from_slice(tail);
            super::der_sequence(&cert)
        }).collect()
    }

    fn name_samples(der: &[u8]) -> Vec<Vec<u8>> {
        fn attribute(oid: &[u8], tag: u8, value: &[u8]) -> Vec<u8> {
            let mut content = super::der_value(0x06, oid);
            content.extend(super::der_value(tag, value));
            super::der_sequence(&content)
        }
        fn group(mut attributes: Vec<Vec<u8>>) -> Vec<u8> {
            attributes.sort();
            super::der_value(0x31, &attributes.concat())
        }
        let cn = &[0x55, 0x04, 0x03];
        let org = &[0x55, 0x04, 0x0a];
        let unit = &[0x55, 0x04, 0x0b];
        let unknown = &[0x55, 0x04, 0x7f];
        let names = vec![
            vec![group(vec![attribute(cn, 0x0c, b"alpha")]), group(vec![attribute(cn, 0x0c, b"beta")])],
            vec![group(vec![attribute(org, 0x0c, b"Org"), attribute(unit, 0x0c, b"Unit")])],
            vec![group(vec![attribute(unknown, 0x0c, b"unknown")])],
            vec![group(vec![attribute(cn, 0x03, b"\x00ocalhost")])],
            vec![group(vec![attribute(cn, 0x0c, "München".as_bytes())])],
            vec![group(vec![attribute(cn, 0x14, b"M\xfcnchen")])],
            vec![group(vec![attribute(cn, 0x1e, b"\x00M\x00u\x00n\x00i\x00c\x00h")])],
            vec![group(vec![attribute(cn, 0x1e, b"\xd8\x3d\xde\x00")])],
            vec![group(vec![attribute(cn, 0x0c, b"\xff")])],
            vec![group(vec![attribute(cn, 0x1e, b"\x00")])],
            vec![group(vec![attribute(cn, 0x1c, b"\x00\x11\x00\x00")])],
            vec![group(vec![attribute(cn, 0x03, b"\x08a")])],
            vec![group(vec![attribute(cn, 0x02, b"\x01")])],
        ];
        let (_, outer, _) = tlv(der).unwrap();
        let tbs = super::take(&mut &outer[..], 0x30).unwrap();
        let tail = &outer[tbs.len()..];
        let body = super::content(tbs, 0x30).unwrap();
        let mut fields = body;
        if fields.first() == Some(&0xa0) { super::take(&mut fields, 0xa0).unwrap(); }
        for tag in [0x02, 0x30, 0x30, 0x30] { super::take(&mut fields, tag).unwrap(); }
        let prefix = &body[..body.len() - fields.len()];
        super::take(&mut fields, 0x30).unwrap();
        names.into_iter().map(|groups| {
            let mut tbs = prefix.to_vec();
            tbs.extend(super::der_sequence(&groups.concat()));
            tbs.extend_from_slice(fields);
            let mut cert = super::der_sequence(&tbs);
            cert.extend_from_slice(tail);
            super::der_sequence(&cert)
        }).collect()
    }

    fn serial_samples(der: &[u8]) -> Vec<(Vec<u8>, bool)> {
        let (_, outer, _) = tlv(der).unwrap();
        let tbs = super::take(&mut &outer[..], 0x30).unwrap();
        let tail = &outer[tbs.len()..];
        let body = super::content(tbs, 0x30).unwrap();
        let mut fields = body;
        if fields.first() == Some(&0xa0) { super::take(&mut fields, 0xa0).unwrap(); }
        let prefix = &body[..body.len() - fields.len()];
        super::take(&mut fields, 0x02).unwrap();
        let samples: &[(&[u8], bool)] = &[
            (b"\x00", true), (b"\x01", true), (b"\x7f", true), (b"\x00\x80", true),
            (b"\x00\xff", true), (b"\x01\x00", true), (b"\xff", true), (b"\x80", true),
            (b"\xff\x7f", true), (b"\xff\x00", true), (b"\x00\x80\x00", true),
            (b"\x00\x01", false), (b"\xff\x80", false), (b"\x00\xff\x00", true), (b"\xff\x7f\x00", true),
        ];
        samples.iter().map(|(value, valid)| {
            let mut tbs = prefix.to_vec();
            tbs.extend(super::der_value(0x02, value));
            tbs.extend_from_slice(fields);
            let mut certificate = super::der_sequence(&tbs);
            certificate.extend_from_slice(tail);
            (super::der_sequence(&certificate), *valid)
        }).collect()
    }

    #[test]
    fn directory_hash_matches_openssl_name_canonicalization() {
        fn attribute(oid: u8, tag: u8, data: &[u8]) -> Vec<u8> {
            let mut entry = super::der_value(6, &[0x55, 0x04, oid]);
            entry.extend(super::der_value(tag, data));
            super::der_sequence(&entry)
        }
        fn hash(rdns: &[Vec<u8>]) -> Option<u32> {
            super::hashed_directory_name(&super::der_sequence(&rdns.concat()))
        }
        for (tag, data, expected) in [
            (12, &b"  A\x0bB\tC\r\nD\x0cE  "[..], 0x189f75d6),
            (19, b"A B C D E", 0x189f75d6),
            (22, b"a b c d e", 0x189f75d6),
            (20, b"M\xfcnchen", 0x355d96b0),
            (12, "München".as_bytes(), 0x355d96b0),
            (30, b"\0M\0\xfc\0n\0c\0h\0e\0n", 0x355d96b0),
            (18, b"123 ", 0xba54c498),
            (3, b"\x04\xaf", 0xf240cb7e),
        ] {
            assert_eq!(hash(&[super::der_value(0x31, &attribute(3, tag, data))]), Some(expected));
        }
        let org = attribute(10, 12, b"B");
        let cn = attribute(3, 30, b"\0 \0A\0 ");
        assert_eq!(hash(&[super::der_value(0x31, &[org.clone(), cn.clone()].concat())]), Some(0xd84763ce));
        assert_eq!(hash(&[super::der_value(0x31, &cn), super::der_value(0x31, &org)]), Some(0x0066b574));
        let chunks = [super::der_value(12, b"alpha"), super::der_value(12, b"beta")].concat();
        assert_eq!(hash(&[super::der_value(0x31, &attribute(3, 0x2c, &chunks))]), Some(0x7eed3b2f));
        assert_eq!(hash(&[super::der_value(0x31, &[])]), Some(0xeea339da));
        assert_eq!(hash(&[]), Some(0xeea339da));
    }

    #[test]
    fn ber_lengths_reject_truncation_and_unbounded_indefinite_values() {
        assert_eq!(tlv(&[0x82, 1, b'a', 9]), Some((0x82, &b"a"[..], &b"\x09"[..])));
        assert!(tlv(&[0x82, 2, b'a']).is_none());
        assert_eq!(tlv(&[0x82, 0x81, 1, b'a']), Some((0x82, &b"a"[..], &b""[..])));
        assert!(tlv(&[0x82, 0x80, 0, 0]).is_none());
        let mut nested = vec![0x05, 0x00];
        for _ in 0..30 {
            let mut wrapped = vec![0x30, 0x80];
            wrapped.extend(nested);
            wrapped.extend_from_slice(&[0, 0]);
            nested = wrapped;
        }
        assert!(tlv(&nested).is_none());
        assert!(super::subject_alt_name(&[0x30, 0x0a, 0xa0, 0x08, 0x06, 0x02, 0x2a, 0x03, 0xa0, 0x02, 0x0c, 0x01]).is_none());
    }

    #[test]
    #[ignore = "requires the locked Node source and a stock Node 26.14.0 reference"]
    fn golden_node_certificate_fields() {
        use super::{gshim_x509_ca, gshim_x509_version, gshim_x509_rsa_bits, gshim_x509_peer_eligible, gshim_x509_extension, gshim_x509_extension_count, gshim_x509_free, gshim_x509_get, gshim_x509_key_usage, gshim_x509_key_usage_count, gshim_x509_name_count, gshim_x509_name_entry, gshim_x509_new, gshim_x509_time, gshim_x509_value_data, gshim_x509_value_free};
        use std::{fs, path::{Path, PathBuf}, process::{Child, Command, Output, Stdio}, sync::atomic::{AtomicUsize, Ordering}, thread, time::{Duration, Instant}};
        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
        }
        struct ChildGuard(Option<Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                if let Some(child) = self.0.as_mut() { let _ = child.kill(); let _ = child.wait(); }
            }
        }
        fn output(command: &mut Command) -> Output {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join(".work/tmp");
            fs::create_dir_all(&root).unwrap();
            let scratch = Scratch(root.join(format!("x509-reference-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed))));
            fs::create_dir(&scratch.0).unwrap();
            let stdout = scratch.0.join("stdout");
            let stderr = scratch.0.join("stderr");
            let mut child = ChildGuard(Some(command.stdout(Stdio::from(fs::File::create(&stdout).unwrap())).stderr(Stdio::from(fs::File::create(&stderr).unwrap())).spawn().unwrap()));
            let deadline = Instant::now() + Duration::from_secs(30);
            let status = loop {
                if let Some(status) = child.0.as_mut().unwrap().try_wait().unwrap() { break status; }
                assert!(Instant::now() < deadline, "reference Node exceeded 30 seconds");
                thread::sleep(Duration::from_millis(10));
            };
            child.0.take();
            Output { status, stdout: fs::read(stdout).unwrap(), stderr: fs::read(stderr).unwrap() }
        }
        fn visit(path: &Path, files: &mut Vec<PathBuf>) {
            for entry in fs::read_dir(path).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() { visit(&path, files); }
                else if path.extension().is_some_and(|extension| extension == "cer") || fs::read(&path).unwrap().windows(27).any(|w| w == b"-----BEGIN CERTIFICATE-----") { files.push(path); }
            }
        }
        let source = PathBuf::from(std::env::var_os("NODE_SOURCE").unwrap());
        let reference = PathBuf::from(std::env::var_os("NODE_REFERENCE").unwrap());
        let version = output(Command::new(&reference).args(["-p", "process.versions.node + '/' + process.versions.openssl"]));
        assert!(version.status.success());
        assert_eq!(version.stdout, b"26.14.0/3.5.9\n");
        let mut paths = Vec::new();
        visit(&source.join("test/fixtures/keys"), &mut paths);
        for i in 0..31 { paths.push(source.join(format!("test/fixtures/x509-escaping/alt-{i}-cert.pem"))); }
        for i in 0..5 { paths.push(source.join(format!("test/fixtures/x509-escaping/info-{i}-cert.pem"))); }
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join(".work/tmp");
        fs::create_dir_all(&root).unwrap();
        let ber_scratch = Scratch(root.join(format!("x509-ber-corpus-{}", std::process::id())));
        fs::create_dir(&ber_scratch.0).unwrap();
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        let ed25519 = ber_scratch.0.join("ed25519.cer");
        let generator = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("tests/fixtures/x509/signed.js");
        let generated = output(Command::new(&reference).arg(generator).arg(&ed25519));
        assert!(generated.status.success(), "{}", String::from_utf8_lossy(&generated.stderr));
        paths.push(ed25519);
        let p384 = ber_scratch.0.join("p384.cer");
        let generator = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("tests/fixtures/x509/signed.js");
        let generated = output(Command::new(&reference).arg(generator).arg(&p384).arg("").arg("p384"));
        assert!(generated.status.success(), "{}", String::from_utf8_lossy(&generated.stderr));
        let certificate = super::certificate_envelope(&fs::read(&p384).unwrap()).unwrap();
        assert_eq!(super::p384_public(&certificate.spki_der).unwrap().len(), 97);
        let mut invalid = certificate.spki_der.clone();
        let offset = invalid.len() - 96;
        invalid[offset..offset + 48].fill(0xff);
        assert!(super::p384_public(&invalid).is_none());
        paths.push(p384);
        for (i, (input, _)) in ber_samples(&pem.contents).into_iter().enumerate() {
            let path = ber_scratch.0.join(format!("ber-{i}.cer"));
            fs::write(&path, input).unwrap();
            paths.push(path);
        }
        for (i, input) in time_samples(&pem.contents).into_iter().enumerate() {
            let path = ber_scratch.0.join(format!("time-{i}.cer"));
            fs::write(&path, input).unwrap();
            paths.push(path);
        }
        for (i, input) in usage_samples(&pem.contents).into_iter().enumerate() {
            let path = ber_scratch.0.join(format!("usage-{i}.cer"));
            fs::write(&path, input).unwrap();
            paths.push(path);
        }
        for (i, input) in rsa_samples(&pem.contents).into_iter().enumerate() {
            let path = ber_scratch.0.join(format!("rsa-{i}.cer"));
            fs::write(&path, input).unwrap();
            paths.push(path);
        }
        for (i, input) in ca_samples(&pem.contents).into_iter().enumerate() {
            let path = ber_scratch.0.join(format!("ca-{i}.cer"));
            fs::write(&path, input).unwrap();
            paths.push(path);
        }
        for (i, input) in extension_samples(&pem.contents).into_iter().enumerate() {
            let path = ber_scratch.0.join(format!("extension-{i}.cer"));
            fs::write(&path, input).unwrap();
            paths.push(path);
        }
        for (i, input) in spki_samples(&pem.contents).into_iter().enumerate() {
            let path = ber_scratch.0.join(format!("spki-{i}.cer"));
            fs::write(&path, input).unwrap();
            paths.push(path);
        }
        for (i, input) in name_samples(&pem.contents).into_iter().enumerate() {
            let label = if i < 7 { "name" } else { "invalid-name" };
            let path = ber_scratch.0.join(format!("{label}-{i}.cer"));
            fs::write(&path, input).unwrap();
            paths.push(path);
        }
        for (i, (input, valid)) in serial_samples(&pem.contents).into_iter().enumerate() {
            let label = if valid { "serial" } else { "invalid-serial" };
            let path = ber_scratch.0.join(format!("{label}-{i}.cer"));
            fs::write(&path, input).unwrap();
            paths.push(path);
        }
        paths.sort();
        let mut certificates = Vec::new();
        for path in &paths {
            let bytes = fs::read(path).unwrap();
            if path.extension().is_some_and(|extension| extension == "cer") && !bytes.windows(27).any(|w| w == b"-----BEGIN CERTIFICATE-----") {
                certificates.push((path, bytes));
                continue;
            }
            for pem in x509_parser::pem::Pem::iter_from_buffer(&bytes) {
                let pem = pem.unwrap();
                if pem.label == "CERTIFICATE" { certificates.push((path, pem.contents)); }
            }
        }
        if let Some(directory) = std::env::var_os("NODE_X509_NATIVE_CORPUS") {
            let directory = PathBuf::from(directory);
            fs::create_dir(&directory).unwrap();
            for (index, (_, der)) in certificates.iter().enumerate() {
                fs::write(directory.join(format!("certificate-{index:04}.cer")), der).unwrap();
            }
        }
        let js = r#"const fs=require('fs'),{X509Certificate}=require('crypto'); for(const p of process.argv.slice(1)){const bytes=fs.readFileSync(p);const blocks=bytes.toString('utf8').match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g)||[];if(p.endsWith('.cer')&&blocks.length===0)blocks.push(bytes);for(const block of blocks){try{const c=new X509Certificate(block); let key;try{key=c.publicKey.export({format:'der',type:'spki'})}catch{} const flatten=n=>n.rdns.flatMap((set,i)=>set.map(a=>[i,a.oid,a.value===undefined?'-':Buffer.from(a.value).toString('hex')].join(':'))).join(';'); const vals=[c.subject,c.issuer,c.subjectAltName,c.infoAccess,c.raw,c.validFrom,c.validTo,c.serialNumber,c.fingerprint,c.fingerprint256,c.fingerprint512,c.subjectName.raw,c.issuerName.raw,key,String(c.validFromDate.getTime()/1000),String(c.validToDate.getTime()/1000),flatten(c.subjectName),flatten(c.issuerName),...['subject','issuer'].map(k=>Object.entries(c.toLegacyObject()[k]).map(([key,value])=>Buffer.from(key).toString('hex')+':'+(Array.isArray(value)?value:[value]).map(v=>Buffer.from(v).toString('hex')).join(',')).join(';')),c.extensions.map(e=>[e.oid,e.critical?1:0,e.value.toString('hex')].join(':')).join(';'),c.keyUsage===undefined?undefined:c.keyUsage.join(','),String(Number(c.ca))]; const span=(b,i)=>{let p=i+1;if((b[i]&31)===31){while(b[p++]&128){}}let n=b[p++];if(n===128){while(b[p]!==0||b[p+1]!==0)p=span(b,p);return p+2;}if(n&128){const k=n&127;n=0;for(let j=0;j<k;j++)n=n*256+b[p++];}return p+n;};let p=1,n=c.raw[p++];if(n&128)p+=n&127;let e=span(c.raw,p);vals.push(c.raw.subarray(p,e),c.signatureAlgorithmOid);p=e;e=span(c.raw,p);let sig;try{sig=c.signature.value}catch{}vals.push(sig,c.raw.subarray(p,e),c.signatureAlgorithm,c.version===undefined?undefined:String(c.version));let t=1,z=vals[vals.length-6][t++];if(z&128)t+=z&127;const b=vals[vals.length-6];if(b[t]===0xa0)t=span(b,t);t=span(b,t);vals.push(b.subarray(t,span(b,t)));const legacy=c.toLegacyObject();vals.push(legacy.asn1Curve==='prime256v1'&&legacy.pubkey?.length===65&&legacy.pubkey[0]===4?legacy.pubkey:undefined);const rsa=key&&['rsa','rsa-pss'].includes(c.publicKey.asymmetricKeyType)?legacy:{};vals.push(rsa.modulus,rsa.exponent,rsa.modulus===undefined?undefined:String(rsa.bits));vals.push(legacy.asn1Curve==='secp384r1'&&legacy.pubkey?.length===97&&legacy.pubkey[0]===4?legacy.pubkey:undefined);vals.push(c.toString()); console.log(vals.map(v=>v===undefined?'-':Buffer.from(v).toString('hex')).join(' '));}catch{console.log('error');}}}"#;
        let result = output(Command::new(reference).args(["-e", js]).args(&paths));
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        let reference_output = String::from_utf8(result.stdout).unwrap();
        let lines: Vec<_> = reference_output.lines().collect();
        assert_eq!(lines.len(), certificates.len());
        let mut count = 0;
        let mut spki_count = 0;
        let mut eligible_count = 0;
        for ((path, der), expected) in certificates.iter().zip(lines) {
            // SAFETY: the DER buffer is readable throughout this call.
            let cert = unsafe { gshim_x509_new(der.as_ptr(), der.len()) };
            if path.file_name().is_some_and(|name| name.as_encoded_bytes().starts_with(b"invalid-")) {
                assert_eq!(expected, "error", "reference accepted {}", path.display());
                assert!(cert.is_null(), "candidate accepted {}", path.display());
                continue;
            }
            assert_ne!(expected, "error", "reference rejected {}", path.display());
            assert!(!cert.is_null(), "{}", path.display());
            // SAFETY: cert is a live handle.
            let eligible = unsafe { gshim_x509_peer_eligible(cert) };
            assert!(matches!(eligible, 0 | 1));
            if eligible == 1 { eligible_count += 1; }
            let mut actual = Vec::new();
            let reference_fields: Vec<_> = expected.split(' ').collect();
            for field in 1..=14 {
                if field == 14 && reference_fields[13] == "-" { actual.push("-".to_owned()); continue; }
                if field == 14 { spki_count += 1; }
                let mut value = std::ptr::null_mut();
                // SAFETY: cert is live and value is writable.
                let status = unsafe { gshim_x509_get(cert, field, &mut value) };
                if status == 0 { actual.push("-".to_owned()); continue; }
                assert_eq!(status, 1, "{} field {}", path.display(), field);
                let mut len = 0;
                // SAFETY: value is live and len is writable.
                let data = unsafe { gshim_x509_value_data(value, &mut len) };
                // SAFETY: data points to len bytes owned by value.
                let bytes = unsafe { std::slice::from_raw_parts(data, len) };
                actual.push(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
                // SAFETY: value was returned once by gshim_x509_get.
                unsafe { gshim_x509_value_free(value) };
            }
            for field in [6, 7] {
                let mut seconds = 0;
                // SAFETY: cert is live and seconds is writable.
                let status = unsafe { gshim_x509_time(cert, field, &mut seconds) };
                let text = match status { 0 => "NaN".to_owned(), 1 => seconds.to_string(), _ => panic!("{} time field {}", path.display(), field) };
                actual.push(text.as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>());
            }
            let mut legacy_names = Vec::new();
            for field in [1, 2] {
                let mut count = 0;
                // SAFETY: cert is live and count is writable.
                assert_eq!(unsafe { gshim_x509_name_count(cert, field, &mut count) }, 1);
                let mut flattened = Vec::new();
                let mut legacy: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::new();
                for index in 0..count {
                    let (mut rdn, mut oid, mut label, mut value) = (0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
                    // SAFETY: cert is live and the four output slots are writable and disjoint.
                    assert_eq!(unsafe { gshim_x509_name_entry(cert, field, index, &mut rdn, &mut oid, &mut label, &mut value) }, 1);
                    let mut segments = Vec::new();
                    for handle in [oid, label, value] {
                        if handle.is_null() { segments.push(None); continue; }
                        let mut len = 0;
                        // SAFETY: handle is live and len is writable.
                        let data = unsafe { gshim_x509_value_data(handle, &mut len) };
                        // SAFETY: data points to len readable bytes owned by handle.
                        let bytes = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
                        // SAFETY: handle is live and released once.
                        unsafe { gshim_x509_value_free(handle) };
                        segments.push(Some(bytes));
                    }
                    let oid = String::from_utf8(segments[0].as_ref().unwrap().clone()).unwrap();
                    let value = segments[2].as_ref().map_or_else(|| "-".to_owned(), |bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
                    flattened.push(format!("{rdn}:{oid}:{value}"));
                    if let Some(value) = segments[2].as_ref() {
                        let label = segments[1].as_ref().unwrap();
                        if let Some((_, values)) = legacy.iter_mut().find(|(key, _)| key == label) { values.push(value.clone()); }
                        else { legacy.push((label.clone(), vec![value.clone()])); }
                    }
                }
                let text = flattened.join(";");
                actual.push(text.as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>());
                let legacy = legacy.iter().map(|(label, values)| {
                    let key = label.iter().map(|b| format!("{b:02x}")).collect::<String>();
                    let values = values.iter().map(|value| value.iter().map(|b| format!("{b:02x}")).collect::<String>()).collect::<Vec<_>>().join(",");
                    format!("{key}:{values}")
                }).collect::<Vec<_>>().join(";");
                legacy_names.push(legacy.as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>());
            }
            actual.extend(legacy_names);
            let mut extension_count = 0;
            // SAFETY: cert is live and extension_count is writable.
            assert_eq!(unsafe { gshim_x509_extension_count(cert, &mut extension_count) }, 1);
            let mut extensions = Vec::new();
            for index in 0..extension_count {
                let (mut critical, mut oid, mut value) = (0, std::ptr::null_mut(), std::ptr::null_mut());
                // SAFETY: cert is live and the three output slots are writable and disjoint.
                assert_eq!(unsafe { gshim_x509_extension(cert, index, &mut critical, &mut oid, &mut value) }, 1);
                let mut segments = Vec::new();
                for handle in [oid, value] {
                    let mut len = 0;
                    // SAFETY: handle is live and len is writable.
                    let data = unsafe { gshim_x509_value_data(handle, &mut len) };
                    // SAFETY: data points to len readable bytes owned by handle.
                    let bytes = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
                    // SAFETY: handle is live and released once.
                    unsafe { gshim_x509_value_free(handle) };
                    segments.push(bytes);
                }
                let oid = String::from_utf8(segments[0].clone()).unwrap();
                let value = segments[1].iter().map(|b| format!("{b:02x}")).collect::<String>();
                extensions.push(format!("{oid}:{critical}:{value}"));
            }
            let extensions = extensions.join(";");
            actual.push(extensions.as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>());
            let mut usage_count = 0;
            // SAFETY: cert is live and usage_count is writable.
            let status = unsafe { gshim_x509_key_usage_count(cert, &mut usage_count) };
            if status == 0 { actual.push("-".to_owned()); }
            else {
                assert_eq!(status, 1);
                let mut usages = Vec::new();
                for index in 0..usage_count {
                    let mut value = std::ptr::null_mut();
                    // SAFETY: cert is live and value is writable.
                    assert_eq!(unsafe { gshim_x509_key_usage(cert, index, &mut value) }, 1);
                    let mut len = 0;
                    // SAFETY: value is live and len is writable.
                    let data = unsafe { gshim_x509_value_data(value, &mut len) };
                    // SAFETY: data points to len readable bytes owned by value.
                    let bytes = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
                    // SAFETY: value is live and released once.
                    unsafe { gshim_x509_value_free(value) };
                    usages.push(String::from_utf8(bytes).unwrap());
                }
                let text = usages.join(",");
                actual.push(text.as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>());
            }
            let mut ca = 0;
            // SAFETY: cert is live and ca is writable.
            assert_eq!(unsafe { gshim_x509_ca(cert, &mut ca) }, 1, "{}", path.display());
            actual.push(format!("3{ca}"));
            for field in 15..=19 {
                let mut value = std::ptr::null_mut();
                // SAFETY: cert is live and value is writable.
                let status = unsafe { gshim_x509_get(cert, field, &mut value) };
                if status == 0 { actual.push("-".to_owned()); continue; }
                assert_eq!(status, 1, "{} field {}", path.display(), field);
                let mut len = 0;
                // SAFETY: value is live and len is writable.
                let data = unsafe { gshim_x509_value_data(value, &mut len) };
                // SAFETY: data points to len bytes owned by value.
                let bytes = unsafe { std::slice::from_raw_parts(data, len) };
                actual.push(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
                // SAFETY: value was returned once by gshim_x509_get.
                unsafe { gshim_x509_value_free(value) };
            }
            let mut version = 0;
            // SAFETY: cert is live and version is writable.
            let status = unsafe { gshim_x509_version(cert, &mut version) };
            match status {
                0 => actual.push("-".to_owned()),
                1 => actual.push(format!("3{version}")),
                _ => panic!("{} version", path.display()),
            }
            let mut inner_algorithm = std::ptr::null_mut();
            // SAFETY: cert is live and inner_algorithm is writable.
            assert_eq!(unsafe { gshim_x509_get(cert, 21, &mut inner_algorithm) }, 1);
            let mut len = 0;
            // SAFETY: inner_algorithm is live and len is writable.
            let data = unsafe { gshim_x509_value_data(inner_algorithm, &mut len) };
            // SAFETY: data points to len bytes owned by inner_algorithm.
            let bytes = unsafe { std::slice::from_raw_parts(data, len) };
            actual.push(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
            // SAFETY: the value was returned once by gshim_x509_get.
            unsafe { gshim_x509_value_free(inner_algorithm) };
            let mut point = std::ptr::null_mut();
            // SAFETY: cert is live and point is writable.
            let status = unsafe { gshim_x509_get(cert, 22, &mut point) };
            if status == 0 { actual.push("-".to_owned()); }
            else {
                assert_eq!(status, 1);
                let mut len = 0;
                // SAFETY: point is live and len is writable.
                let data = unsafe { gshim_x509_value_data(point, &mut len) };
                // SAFETY: data points to len bytes owned by point.
                let bytes = unsafe { std::slice::from_raw_parts(data, len) };
                actual.push(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
                // SAFETY: point was returned once by gshim_x509_get.
                unsafe { gshim_x509_value_free(point) };
            }
            for field in 23..=24 {
                let mut value = std::ptr::null_mut();
                // SAFETY: cert is live and value is writable.
                let status = unsafe { gshim_x509_get(cert, field, &mut value) };
                if status == 0 { actual.push("-".to_owned()); continue; }
                assert_eq!(status, 1);
                let mut len = 0;
                // SAFETY: value is live and len is writable.
                let data = unsafe { gshim_x509_value_data(value, &mut len) };
                // SAFETY: data points to len bytes owned by value.
                let bytes = unsafe { std::slice::from_raw_parts(data, len) };
                actual.push(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
                // SAFETY: value was returned once by gshim_x509_get.
                unsafe { gshim_x509_value_free(value) };
            }
            let mut rsa_bits = 0;
            // SAFETY: cert is live and rsa_bits is writable.
            let status = unsafe { gshim_x509_rsa_bits(cert, &mut rsa_bits) };
            if status == 0 { actual.push("-".to_owned()); }
            else {
                assert_eq!(status, 1);
                actual.push(rsa_bits.to_string().as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>());
            }
            let mut p384 = std::ptr::null_mut();
            // SAFETY: cert is live and p384 is writable.
            let status = unsafe { gshim_x509_get(cert, 25, &mut p384) };
            if status == 0 { actual.push("-".to_owned()); }
            else {
                assert_eq!(status, 1);
                let mut len = 0;
                // SAFETY: p384 is live and len is writable.
                let data = unsafe { gshim_x509_value_data(p384, &mut len) };
                // SAFETY: data points to len bytes owned by p384.
                let bytes = unsafe { std::slice::from_raw_parts(data, len) };
                actual.push(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
                // SAFETY: p384 was returned once by gshim_x509_get.
                unsafe { gshim_x509_value_free(p384) };
            }
            let mut pem = std::ptr::null_mut();
            // SAFETY: cert is live and pem is writable.
            assert_eq!(unsafe { gshim_x509_get(cert, 26, &mut pem) }, 1);
            let mut len = 0;
            // SAFETY: pem is live and len is writable.
            let data = unsafe { gshim_x509_value_data(pem, &mut len) };
            // SAFETY: data points to len bytes owned by pem.
            let bytes = unsafe { std::slice::from_raw_parts(data, len) };
            actual.push(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
            // SAFETY: pem was returned once by gshim_x509_get.
            unsafe { gshim_x509_value_free(pem) };
            // SAFETY: cert was returned once by gshim_x509_new.
            unsafe { gshim_x509_free(cert) };
            assert_eq!(actual.join(" "), expected, "{}", path.display());
            count += 1;
        }
        assert!(count >= 339, "only {count} certificates compared");
        assert!(spki_count >= 250, "only {spki_count} public keys compared");
        assert!(eligible_count > 0, "no certificates admitted for peer handles");
        eprintln!("compared {count} certificates and {spki_count} public keys; {eligible_count} passed peer inspection admission");
    }

    #[test]
    fn abi_distinguishes_values_absence_and_errors() {
        use super::{gshim_x509_free, gshim_x509_get, gshim_x509_new, gshim_x509_value_data, gshim_x509_value_free};
        // SAFETY: a null input is valid when the length is zero.
        assert!(unsafe { gshim_x509_new(std::ptr::null(), 0) }.is_null());
        // SAFETY: null handles are accepted by the destructor.
        unsafe { gshim_x509_free(std::ptr::null_mut()) };
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        // SAFETY: the DER bytes remain readable for the call.
        let cert = unsafe { gshim_x509_new(pem.contents.as_ptr(), pem.contents.len()) };
        assert!(!cert.is_null());
        let mut value = std::ptr::null_mut();
        // SAFETY: cert is live and value is a writable slot.
        assert_eq!(unsafe { gshim_x509_get(cert, 3, &mut value) }, 1);
        let mut len = 0;
        // SAFETY: value is live and len is writable.
        let data = unsafe { gshim_x509_value_data(value, &mut len) };
        // SAFETY: data points to len bytes owned by the live value.
        assert_eq!(unsafe { std::slice::from_raw_parts(data, len) }, b"DNS:localhost, IP Address:127.0.0.1");
        let mut invalid = value;
        // SAFETY: the null handle is allowed and invalid is a writable slot.
        assert_eq!(unsafe { gshim_x509_get(std::ptr::null(), 1, &mut invalid) }, -1);
        assert!(invalid.is_null());
        // SAFETY: value was returned once by gshim_x509_get.
        unsafe { gshim_x509_value_free(value) };
        // SAFETY: cert is live and value is writable.
        assert_eq!(unsafe { gshim_x509_get(cert, 4, &mut value) }, 0);
        assert!(value.is_null());
        // SAFETY: cert is live and value is writable.
        assert_eq!(unsafe { gshim_x509_get(cert, 999, &mut value) }, -1);
        assert!(value.is_null());
        // SAFETY: cert was returned once by gshim_x509_new.
        unsafe { gshim_x509_free(cert) };
    }

    #[test]
    fn object_names_match_node_for_known_and_unknown_identifiers() {
        use super::{info_access, name, object_names};
        let names = super::super::x509_oids::OBJECT_NAMES;
        assert!(names.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert_eq!(object_names(&[0x2b]), Some((Some("ORG"), Some("org"))));
        assert_eq!(object_names(&[0x55, 0x04, 0x2a]), Some((Some("GN"), Some("givenName"))));
        assert_eq!(object_names(&[0x55, 0x04, 0x7f]), None);
        assert_eq!(info_access(&[0x30, 0x10, 0x30, 0x0e, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x03, 0x86, 0x02, b'h', b'i']).unwrap(), b"AD Time Stamping - URI:hi");
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        for (attribute, expected) in [(0x2a, "GN=localhost"), (0x7f, "2.5.4.127=localhost")] {
            let mut der = pem.contents.clone();
            let indices: Vec<_> = der.windows(5).enumerate().filter_map(|(i, bytes)| (bytes == [6, 3, 0x55, 4, 3]).then_some(i)).collect();
            assert_eq!(indices.len(), 2);
            for i in indices { der[i + 4] = attribute; }
            let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
            assert_eq!(name(cert.subject().as_raw(), false).unwrap(), expected.as_bytes());
            assert_eq!(name(cert.issuer().as_raw(), false).unwrap(), expected.as_bytes());
        }
    }

    #[test]
    fn ber_envelopes_preserve_tbs_encoding_and_canonicalize_the_outer_length() {
        use super::{gshim_x509_free, gshim_x509_get, gshim_x509_new, gshim_x509_value_data, gshim_x509_value_free};
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        for (input, expected) in ber_samples(&pem.contents) {
            // SAFETY: input is readable throughout the call.
            let cert = unsafe { gshim_x509_new(input.as_ptr(), input.len()) };
            assert!(!cert.is_null());
            let mut value = std::ptr::null_mut();
            // SAFETY: cert is live and value is writable.
            assert_eq!(unsafe { gshim_x509_get(cert, 5, &mut value) }, 1);
            let mut len = 0;
            // SAFETY: value is live and len is writable.
            let data = unsafe { gshim_x509_value_data(value, &mut len) };
            // SAFETY: data points to len readable bytes owned by value.
            assert_eq!(unsafe { std::slice::from_raw_parts(data, len) }, expected);
            // SAFETY: both handles are live and released once.
            unsafe { gshim_x509_value_free(value) };
            // SAFETY: cert is an unreleased handle.
            unsafe { gshim_x509_free(cert) };
        }
    }

    #[test]
    fn signed_fields_preserve_tbs_and_gate_non_byte_aligned_signatures() {
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        let (_, mut outer, _) = tlv(&pem.contents).unwrap();
        let tbs = super::take(&mut outer, 0x30).unwrap();
        let algorithm = super::take(&mut outer, 0x30).unwrap();
        let signature = super::take(&mut outer, 0x03).unwrap();
        let cert = super::certificate_envelope(&pem.contents).unwrap();
        assert_eq!(super::field_value(&cert, 15).unwrap().unwrap(), tbs);
        assert_eq!(super::field_value(&cert, 16).unwrap().unwrap(), b"1.2.840.113549.1.1.11");
        assert_eq!(super::field_value(&cert, 18).unwrap().unwrap(), algorithm);
        assert_eq!(super::field_value(&cert, 21).unwrap().unwrap(), algorithm);
        let tbs_body = super::content(tbs, 0x30).unwrap();
        let mut rest = tbs_body;
        if rest.first() == Some(&0xa0) { super::take(&mut rest, 0xa0).unwrap(); }
        super::take(&mut rest, 0x02).unwrap();
        let prefix = &tbs_body[..tbs_body.len() - rest.len()];
        super::take(&mut rest, 0x30).unwrap();
        let ed25519 = b"\x30\x05\x06\x03\x2b\x65\x70";
        let mut mismatched_tbs = prefix.to_vec();
        mismatched_tbs.extend_from_slice(ed25519);
        mismatched_tbs.extend_from_slice(rest);
        let mut mismatch = super::der_sequence(&mismatched_tbs);
        mismatch.extend_from_slice(algorithm);
        mismatch.extend_from_slice(signature);
        let mismatch = super::certificate_envelope(&super::der_sequence(&mismatch)).unwrap();
        assert_eq!(super::field_value(&mismatch, 21).unwrap().unwrap(), ed25519);
        assert_eq!(super::field_value(&mismatch, 18).unwrap().unwrap(), algorithm);
        assert_eq!(super::field_value(&cert, 19).unwrap().unwrap(), b"sha256WithRSAEncryption");
        assert_eq!(super::field_value(&cert, 20).unwrap().unwrap(), b"\x05\x00");
        let bits = super::content(signature, 0x03).unwrap();
        assert_eq!(super::field_value(&cert, 17).unwrap().unwrap(), bits[1..]);
        let mut unaligned = bits.to_vec();
        unaligned[0] = 1;
        let mut body = tbs.to_vec();
        body.extend_from_slice(algorithm);
        body.extend(super::der_value(0x03, &unaligned));
        let cert = super::certificate_envelope(&super::der_sequence(&body)).unwrap();
        assert!(super::field_value(&cert, 17).unwrap().is_none());
    }

    #[test]
    fn ip_matching_requires_decodable_unique_san() {
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        let mut cert = super::certificate_envelope(&pem.contents).unwrap();
        assert_eq!(super::check_ip(&cert, &[127, 0, 0, 1]), Ok(true));
        assert_eq!(super::check_ip(&cert, &[127, 0, 0, 2]), Ok(false));
        assert!(super::check_ip(&cert, &[127, 0, 0]).is_err());
        let extension = cert.extensions.iter().find(|entry| entry.oid == "2.5.29.17").unwrap();
        cert.extensions.push(super::CertificateExtension { oid: extension.oid.clone(), critical: extension.critical, value: extension.value.clone() });
        assert!(super::check_ip(&cert, &[127, 0, 0, 1]).is_err());
        cert.extensions.pop();
        cert.extensions.iter_mut().find(|entry| entry.oid == "2.5.29.17").unwrap().value = b"\x30\x00".to_vec();
        assert!(super::check_ip(&cert, &[127, 0, 0, 1]).is_err());
    }

    #[test]
    fn email_matching_requires_unique_supported_san() {
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        let mut cert = super::certificate_envelope(&pem.contents).unwrap();
        let extension = cert.extensions.iter_mut().find(|entry| entry.oid == "2.5.29.17").unwrap();
        extension.value = super::der_sequence(&super::der_value(0x81, b"Alice@example.test"));
        assert_eq!(super::check_email(&cert, b"Alice@EXAMPLE.TEST", 0), Ok(true));
        assert_eq!(super::check_email(&cert, b"alice@example.test", 0), Ok(false));
        assert_eq!(super::checked_name_input(b"Alice@example.test\0"), Some(&b"Alice@example.test"[..]));
        let extension = cert.extensions.iter().find(|entry| entry.oid == "2.5.29.17").unwrap();
        cert.extensions.push(super::CertificateExtension { oid: extension.oid.clone(), critical: extension.critical, value: extension.value.clone() });
        assert_eq!(super::check_email(&cert, b"Alice@example.test", 0), Err(()));
    }

    #[test]
    fn host_matching_returns_san_for_wildcards_and_subdomains() {
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        let mut cert = super::certificate_envelope(&pem.contents).unwrap();
        let extension = cert.extensions.iter_mut().find(|entry| entry.oid == "2.5.29.17").unwrap();
        extension.value = super::der_sequence(&super::der_value(0x82, b"Example.test"));
        assert_eq!(super::check_host(&cert, b"example.TEST", 0), Ok(Some(&b"Example.test"[..])));
        assert_eq!(super::check_host(&cert, b"other.test", 0), Ok(None));
        assert_eq!(super::check_host(&cert, b".test", 0), Ok(Some(&b"Example.test"[..])));
        let extension = cert.extensions.iter_mut().find(|entry| entry.oid == "2.5.29.17").unwrap();
        extension.value = super::der_sequence(&super::der_value(0x82, b"*.example.test"));
        assert_eq!(super::check_host(&cert, b"www.example.test", 0), Ok(Some(&b"*.example.test"[..])));
    }

    #[test]
    fn direct_input_admission_preserves_pem_precedence() {
        let pem = include_bytes!("../../tests/fixtures/test-cert.pem");
        let decoded = x509_parser::pem::Pem::iter_from_buffer(pem).next().unwrap().unwrap();
        assert!(super::input_certificate(pem).is_some());
        assert!(super::input_certificate(&decoded.contents).is_some());
        let mut trailing = decoded.contents.clone();
        trailing.extend_from_slice(b"tail");
        assert!(super::input_certificate(&trailing).is_some());
        trailing.extend_from_slice(b"-----BEGIN CERTIFICATE-----");
        assert!(super::input_certificate(&trailing).is_none());
        assert!(super::input_certificate(&[pem.as_slice(), pem.as_slice()].concat()).is_none());
        let mismatch = String::from_utf8(pem.to_vec()).unwrap().replace("-----END CERTIFICATE-----", "-----END OTHER-----");
        assert!(super::input_certificate(mismatch.as_bytes()).is_none());
        assert!(super::input_certificate(&[b"prefix".as_slice(), pem.as_slice()].concat()).is_none());
    }

    #[test]
    fn peer_handle_admission_requires_supported_complete_inspection() {
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        let mut cert = super::certificate_envelope(&pem.contents).unwrap();
        assert!(super::peer_eligible(&cert));
        cert.valid_from.value = b"not-a-date".to_vec();
        assert!(!super::peer_eligible(&cert));
        cert.valid_from.value = b"261026020925Z".to_vec();
        cert.spki_der[0] = 0x31;
        cert.rsa_public = std::sync::OnceLock::new();
        assert!(!super::peer_eligible(&cert));
        let mut bad_name = name_samples(&pem.contents)[3].clone();
        let pattern = b"\x06\x03\x55\x04\x03\x03";
        let offset = bad_name.windows(pattern.len()).position(|window| window == pattern).unwrap();
        bad_name[offset + pattern.len() - 1] = 0x02;
        assert!(super::certificate_envelope(&bad_name).is_none());
        assert!(super::input_certificate(&bad_name).is_none());
    }

    #[test]
    fn rsa_peer_public_fields_require_positive_canonical_integers() {
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        let cert = super::certificate_envelope(&pem.contents).unwrap();
        let rsa = super::rsa_public(&cert.spki_der).unwrap();
        assert_eq!(rsa.exponent, "0x10001");
        assert_eq!(rsa.bits, 2048);
        assert!(rsa.modulus.starts_with("C2BBE6DA"));
        let algorithm = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
        let key = |modulus: &[u8]| {
            let mut integers = super::der_value(0x02, modulus);
            integers.extend(super::der_value(0x02, b"\x03"));
            let mut value = vec![0];
            value.extend(super::der_sequence(&integers));
            let mut spki = algorithm.to_vec();
            spki.extend(super::der_value(0x03, &value));
            super::der_sequence(&spki)
        };
        let small = super::rsa_public(&key(b"\x0f")).unwrap();
        assert_eq!(small.modulus, "F");
        assert_eq!(small.exponent, "0x3");
        assert_eq!(small.bits, 4);
        assert!(super::rsa_public(&key(b"\xff")).is_none());
        assert!(super::rsa_public(&key(b"\x00\x0f")).is_none());
        assert!(super::rsa_public(&key(b"\x00")).is_none());
    }

    #[test]
    fn standalone_pss_admission_preserves_legacy_fields_without_peer_admission() {
        for (pem, legacy) in [
            (include_bytes!("../../tests/fixtures/x509/pss/restricted.pem").as_slice(), include_bytes!("../../tests/fixtures/x509/pss/restricted-legacy.spki").as_slice()),
            (include_bytes!("../../tests/fixtures/x509/pss/unrestricted.pem").as_slice(), include_bytes!("../../tests/fixtures/x509/pss/unrestricted-legacy.spki").as_slice()),
        ] {
            let cert = super::input_certificate(pem).unwrap();
            assert!(!super::peer_eligible(&cert));
            assert_eq!(super::pss_legacy_public(&cert.spki_der).as_deref(), Some(legacy));
            let rsa = super::pss_rsa_public(&cert.spki_der).unwrap();
            assert_eq!(rsa.bits, 2048);
            assert_eq!(rsa.exponent, "0x10001");
            assert!(super::input_certificate(&cert.raw_der).is_some());
            let mut malformed = cert.spki_der.clone();
            malformed[0] = 0x31;
            assert!(super::pss_rsa_public(&malformed).is_none());
        }
    }

    #[test]
    fn standalone_x25519_admission_is_canonical_and_excludes_peers() {
        let pem = include_bytes!("../../tests/fixtures/crypto/x25519-fixture-cert.pem");
        let mut cert = super::input_certificate(pem).unwrap();
        assert!(!super::peer_eligible(&cert));
        assert!(super::input_certificate(&cert.raw_der).is_some());
        cert.spki_der.push(0);
        assert!(!super::certificate_eligible(&cert, true));
        cert.spki_der.pop();
        cert.spki_der[8] = 0x6f;
        assert!(!super::certificate_eligible(&cert, true));
    }

    #[test]
    fn p256_peer_public_key_requires_a_valid_uncompressed_point() {
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/tls/server.pem")).next().unwrap().unwrap();
        let cert = super::certificate_envelope(&pem.contents).unwrap();
        let point = super::p256_public(&cert.spki_der).unwrap();
        assert_eq!(point.len(), 65);
        assert_eq!(point[0], 4);
        let mut invalid = cert.spki_der.clone();
        let offset = invalid.len() - 64;
        invalid[offset..offset + 32].fill(0xff);
        assert!(super::p256_public(&invalid).is_none());
        invalid[0] = 0x31;
        assert!(super::p256_public(&invalid).is_none());
    }

    #[test]
    fn ca_status_requires_constraints_and_certificate_signing_usage() {
        use super::{CertificateExtension, ca_status};
        let extension = |oid: &str, value: &[u8]| CertificateExtension { oid: oid.to_owned(), critical: false, value: value.to_vec() };
        let bc = || extension("2.5.29.19", b"\x30\x03\x01\x01\xff");
        let ku = |value: &[u8]| extension("2.5.29.15", value);
        assert_eq!(ca_status(&[]), Some(false));
        assert_eq!(ca_status(&[bc()]), Some(true));
        assert_eq!(ca_status(&[extension("2.5.29.19", b"\x30\x00")]), Some(false));
        assert_eq!(ca_status(&[bc(), ku(b"\x03\x02\x02\x04")]), Some(true));
        assert_eq!(ca_status(&[bc(), ku(b"\x03\x02\x07\x80")]), Some(false));
        assert_eq!(ca_status(&[bc(), ku(b"\x03\x01\x00")]), Some(false));
        assert_eq!(ca_status(&[bc(), bc()]), Some(false));
        assert_eq!(ca_status(&[extension("2.5.29.19", b"\x30\x06\x01\x01\xff\x02\x01\xff")]), Some(false));
    }

    #[test]
    fn ca_abi_reports_unclassifiable_extensions() {
        use super::{CertificateExtension, gshim_x509_ca};
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        let mut cert = super::certificate_envelope(&pem.contents).unwrap();
        cert.extensions = vec![
            CertificateExtension { oid: "2.5.29.19".to_owned(), critical: false, value: b"\x30\x03\x01\x01\xff".to_vec() },
            CertificateExtension { oid: "1.3.6.1.5.5.7.1.7".to_owned(), critical: false, value: vec![] },
        ];
        let mut ca = 7;
        // SAFETY: cert and the output are live and disjoint.
        assert_eq!(unsafe { gshim_x509_ca(&cert, &mut ca) }, -1);
        assert_eq!(ca, 0);
        // SAFETY: null is accepted and ca is writable.
        assert_eq!(unsafe { gshim_x509_ca(std::ptr::null(), &mut ca) }, -1);
    }

    #[test]
    fn extended_key_usage_preserves_oids_and_distinguishes_empty_and_invalid() {
        use super::{CertificateExtension, key_usages};
        let extension = |value: &[u8]| CertificateExtension { oid: "2.5.29.37".to_owned(), critical: false, value: value.to_vec() };
        let both = extension(b"\x30\x14\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02");
        assert_eq!(key_usages(&[both]).unwrap(), ["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"]);
        assert_eq!(key_usages(&[extension(b"\x30\x00")]), Some(Vec::new()));
        assert!(key_usages(&[]).is_none());
        assert!(key_usages(&[extension(b"\x31\x00")]).is_none());
        assert!(key_usages(&[extension(b"\x30\x00"), extension(b"\x30\x00")]).is_none());
    }

    #[test]
    fn extended_key_usage_abi_distinguishes_empty_absent_and_values() {
        use super::{gshim_x509_free, gshim_x509_key_usage, gshim_x509_key_usage_count, gshim_x509_new, gshim_x509_value_data, gshim_x509_value_free};
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        let samples = usage_samples(&pem.contents);
        for (index, expected_status, expected_count) in [(0, 1, 2), (1, 1, 0), (2, 0, 0), (4, 0, 0)] {
            let der = &samples[index];
            // SAFETY: DER is readable for this call.
            let cert = unsafe { gshim_x509_new(der.as_ptr(), der.len()) };
            assert!(!cert.is_null());
            let mut count = usize::MAX;
            // SAFETY: cert is live and count is writable.
            assert_eq!(unsafe { gshim_x509_key_usage_count(cert, &mut count) }, expected_status);
            assert_eq!(count, expected_count);
            let mut value = std::ptr::null_mut();
            // SAFETY: cert is live and value is writable.
            let status = unsafe { gshim_x509_key_usage(cert, 0, &mut value) };
            if expected_count == 0 { assert_eq!(status, 0); assert!(value.is_null()); }
            else {
                assert_eq!(status, 1);
                let mut len = 0;
                // SAFETY: value is live and len is writable.
                let data = unsafe { gshim_x509_value_data(value, &mut len) };
                // SAFETY: data points to len readable bytes owned by value.
                assert_eq!(unsafe { std::slice::from_raw_parts(data, len) }, b"1.3.6.1.5.5.7.3.1");
                // SAFETY: value is live and released once.
                unsafe { gshim_x509_value_free(value) };
            }
            // SAFETY: cert is live and released once.
            unsafe { gshim_x509_free(cert) };
        }
    }

    #[test]
    fn structured_extensions_keep_order_criticality_and_raw_bytes() {
        use super::{gshim_x509_extension, gshim_x509_extension_count, gshim_x509_free, gshim_x509_new, gshim_x509_value_data, gshim_x509_value_free};
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        // SAFETY: DER is readable for this call.
        let cert = unsafe { gshim_x509_new(pem.contents.as_ptr(), pem.contents.len()) };
        assert!(!cert.is_null());
        let mut count = 0;
        // SAFETY: cert is live and count is writable.
        assert_eq!(unsafe { gshim_x509_extension_count(cert, &mut count) }, 1);
        assert_eq!(count, 3);
        let (mut critical, mut oid, mut value) = (0, std::ptr::null_mut(), std::ptr::null_mut());
        // SAFETY: cert is live and the output slots are writable and disjoint.
        assert_eq!(unsafe { gshim_x509_extension(cert, 1, &mut critical, &mut oid, &mut value) }, 1);
        assert_eq!(critical, 1);
        let mut len = 0;
        // SAFETY: oid is live and len is writable.
        let data = unsafe { gshim_x509_value_data(oid, &mut len) };
        // SAFETY: data points to len readable bytes owned by oid.
        assert_eq!(unsafe { std::slice::from_raw_parts(data, len) }, b"2.5.29.19");
        // SAFETY: value is live and len is writable.
        let data = unsafe { gshim_x509_value_data(value, &mut len) };
        // SAFETY: data points to len readable bytes owned by value.
        assert_eq!(unsafe { std::slice::from_raw_parts(data, len) }, b"\x30\x03\x01\x01\xff");
        // SAFETY: oid is live and released once.
        unsafe { gshim_x509_value_free(oid) };
        // SAFETY: value is live and released once.
        unsafe { gshim_x509_value_free(value) };
        // SAFETY: cert is live and the output slots are writable and disjoint.
        assert_eq!(unsafe { gshim_x509_extension(cert, 3, &mut critical, &mut oid, &mut value) }, 0);
        assert!(oid.is_null() && value.is_null());
        // SAFETY: cert is live and released once.
        unsafe { gshim_x509_free(cert) };
    }

    #[test]
    fn spki_der_reencodes_the_sequence_and_bit_string() {
        use super::spki_der;
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&pem.contents).unwrap();
        let original = parsed.public_key().raw;
        let (_, body, _) = tlv(original).unwrap();
        let mut nonminimal = vec![0x30, 0x83, 0, (body.len() >> 8) as u8, body.len() as u8];
        nonminimal.extend_from_slice(body);
        assert_eq!(spki_der(&nonminimal).unwrap(), original);
    }

    #[test]
    fn structured_name_keeps_rdn_and_omits_non_string_values() {
        use super::name_entries;
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&pem.contents).unwrap();
        let entries = name_entries(parsed.subject().as_raw()).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].rdn, 0);
        assert_eq!(entries[0].oid, "2.5.4.3");
        assert_eq!(entries[0].label, "CN");
        assert_eq!(entries[0].value.as_deref(), Some(&b"localhost"[..]));
        let mut der = pem.contents;
        let pattern = b"\x06\x03\x55\x04\x03\x0c\x09localhost";
        let offset = der.windows(pattern.len()).rposition(|bytes| bytes == pattern).unwrap();
        der[offset + 5] = 3;
        der[offset + 7] = 0;
        let cert = super::certificate_envelope(&der).unwrap();
        let entries = name_entries(&cert.subject).unwrap();
        assert_eq!(entries[0].label, "CN");
        assert_eq!(entries[0].value, None);
    }

    #[test]
    fn structured_name_abi_reports_missing_entries_and_non_string_values() {
        use super::{gshim_x509_free, gshim_x509_name_count, gshim_x509_name_entry, gshim_x509_new, gshim_x509_value_free};
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        let mut der = pem.contents;
        let pattern = b"\x06\x03\x55\x04\x03\x0c\x09localhost";
        let offset = der.windows(pattern.len()).rposition(|bytes| bytes == pattern).unwrap();
        der[offset + 5] = 3;
        der[offset + 7] = 0;
        // SAFETY: DER is readable for this call.
        let cert = unsafe { gshim_x509_new(der.as_ptr(), der.len()) };
        assert!(!cert.is_null());
        let mut count = 0;
        // SAFETY: cert is live and count is writable.
        assert_eq!(unsafe { gshim_x509_name_count(cert, 1, &mut count) }, 1);
        assert_eq!(count, 1);
        let (mut rdn, mut oid, mut label, mut value) = (0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
        // SAFETY: cert is live and all four output slots are writable and disjoint.
        assert_eq!(unsafe { gshim_x509_name_entry(cert, 1, 0, &mut rdn, &mut oid, &mut label, &mut value) }, 1);
        assert_eq!(rdn, 0);
        assert!(!oid.is_null());
        assert!(!label.is_null());
        assert!(value.is_null());
        // SAFETY: oid and label are independent, live values and each is released once.
        unsafe { gshim_x509_value_free(oid) };
        // SAFETY: label is an unreleased value.
        unsafe { gshim_x509_value_free(label) };
        // SAFETY: cert is live and all four output slots are writable and disjoint.
        assert_eq!(unsafe { gshim_x509_name_entry(cert, 1, 1, &mut rdn, &mut oid, &mut label, &mut value) }, 0);
        assert!(oid.is_null() && label.is_null() && value.is_null());
        // SAFETY: cert is an unreleased handle.
        unsafe { gshim_x509_free(cert) };
    }

    #[test]
    fn fingerprints_match_node_for_all_supported_digests() {
        use super::fingerprint;
        use crate::DigestAlg;
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        assert_eq!(fingerprint(&pem.contents, DigestAlg::Sha1), "3F:7C:69:32:BC:F8:23:23:C4:F7:74:CA:E1:8B:22:50:D7:03:3F:D1");
        assert_eq!(fingerprint(&pem.contents, DigestAlg::Sha256), "44:6A:84:0C:32:A3:31:8D:90:87:BC:B3:6D:26:05:A8:B7:1D:57:44:BA:CB:54:CC:B6:39:E2:17:31:9D:57:84");
        assert_eq!(fingerprint(&pem.contents, DigestAlg::Sha512), "C0:35:2A:63:39:F7:17:27:0B:A6:59:5B:60:99:AA:68:D0:A3:B4:94:83:34:6D:6C:D1:BD:E5:DE:99:64:AE:DA:53:01:26:CE:31:40:25:C7:63:61:AE:44:5F:BC:4A:1C:C4:33:61:DD:07:A1:22:DC:5F:40:31:A4:43:92:94:5A");
    }

    #[test]
    fn raw_fingerprint_ffi_hashes_exact_bytes_and_checks_buffers() {
        use super::{fingerprint, gshim_x509_fingerprint};
        use crate::DigestAlg;
        let data = b"not a certificate";
        for (field, algorithm) in [(9, DigestAlg::Sha1), (10, DigestAlg::Sha256), (11, DigestAlg::Sha512)] {
            let mut output = [0u8; 191];
            let mut written = 0;
            // SAFETY: input, output, and length are live and disjoint.
            assert_eq!(unsafe { gshim_x509_fingerprint(data.as_ptr(), data.len(), field, output.as_mut_ptr(), output.len(), &mut written) }, 1);
            assert_eq!(&output[..written], fingerprint(data, algorithm).as_bytes());
        }
        let mut output = [0x55u8; 191];
        let mut written = 99;
        // SAFETY: input, output, and length are live and disjoint.
        assert_eq!(unsafe { gshim_x509_fingerprint(data.as_ptr(), data.len(), 99, output.as_mut_ptr(), output.len(), &mut written) }, -1);
        assert_eq!(written, 0);
        // SAFETY: input, output, and length are live and disjoint.
        assert_eq!(unsafe { gshim_x509_fingerprint(data.as_ptr(), data.len(), 11, output.as_mut_ptr(), 190, &mut written) }, -1);
        assert_eq!(written, 0);
        assert!(output.iter().all(|&byte| byte == 0x55));
        // SAFETY: a zero-length input does not dereference its pointer.
        assert_eq!(unsafe { gshim_x509_fingerprint(std::ptr::null(), 0, 9, output.as_mut_ptr(), output.len(), &mut written) }, 1);
        assert_eq!(&output[..written], fingerprint(&[], DigestAlg::Sha1).as_bytes());
    }

    #[test]
    fn serial_numbers_match_node_for_sign_and_minimal_integer_encoding() {
        use super::serial_number;
        for (bytes, expected) in [
            (&b"\x00"[..], "0"), (&b"\x01"[..], "01"), (&b"\x7f"[..], "7F"),
            (&b"\x00\x80"[..], "80"), (&b"\x00\xff"[..], "FF"),
            (&b"\x01\x00"[..], "0100"), (&b"\xff"[..], "-01"),
            (&b"\x80"[..], "-80"), (&b"\xff\x7f"[..], "-81"),
            (&b"\xff\x00"[..], "-0100"), (&b"\x00\x80\x00"[..], "8000"),
        ] {
            assert_eq!(serial_number(bytes), Some(expected.to_owned()));
        }
        for bytes in [&b""[..], &b"\x00\x01"[..], &b"\xff\x80"[..]] {
            assert!(serial_number(bytes).is_none());
        }
    }

    #[test]
    fn time_format_and_epoch_match_node_for_offsets_fractions_and_invalid_dates() {
        use super::time_value;
        for (tag, input, expected, epoch) in [
            (0x17, &b"261026020925Z"[..], "Oct 26 02:09:25 2026 GMT", 1792980565),
            (0x17, &b"2610260209+0100"[..], "Oct 26 01:09:00 2026 GMT", 1792976940),
            (0x17, &b"261026020925+1200"[..], "Oct 25 14:09:25 2026 GMT", 1792937365),
            (0x17, &b"500101000000Z"[..], "Jan  1 00:00:00 1950 GMT", -631152000),
            (0x18, &b"20260228120000.123Z"[..], "Feb 28 12:00:00.123 2026 GMT", 1772280000),
            (0x18, &b"00000101000000Z"[..], "Jan  1 00:00:00 0 GMT", -62167219200),
            (0x18, &b"99991231235959Z"[..], "Dec 31 23:59:59 9999 GMT", 253402300799),
        ] {
            assert_eq!(time_value(tag, input), Some((expected.to_owned(), epoch)));
        }
        for (tag, input) in [(0x17, &b"261326020925Z"[..]), (0x18, &b"20260229120000Z"[..]), (0x17, &b"2610260209Z"[..]), (0x18, &b"20260228120000.Z"[..]), (0x18, &b"202602281200.123Z"[..])] {
            assert!(time_value(tag, input).is_none());
        }
    }

    #[test]
    fn constructed_signature_nesting_matches_reference_limit() {
        use super::{gshim_x509_free, gshim_x509_new};
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        let (accepted, _) = ber_samples(&pem.contents).pop().unwrap();
        // SAFETY: accepted is readable for this call.
        let cert = unsafe { gshim_x509_new(accepted.as_ptr(), accepted.len()) };
        assert!(!cert.is_null());
        // SAFETY: cert is live and released once.
        unsafe { gshim_x509_free(cert) };
        let mut outer = super::content(&accepted, 0x30).unwrap();
        let tbs = super::take(&mut outer, 0x30).unwrap();
        let algorithm = super::take(&mut outer, 0x30).unwrap();
        let mut nested = vec![0x23, 0x80];
        nested.extend_from_slice(outer);
        nested.extend_from_slice(&[0, 0]);
        let mut body = tbs.to_vec();
        body.extend_from_slice(algorithm);
        body.extend(nested);
        let rejected = super::der_sequence(&body);
        // SAFETY: rejected is readable for this call.
        assert!(unsafe { gshim_x509_new(rejected.as_ptr(), rejected.len()) }.is_null());
    }

    #[test]
    fn non_string_subject_is_accepted_and_printed() {
        use super::{gshim_x509_free, gshim_x509_get, gshim_x509_new, gshim_x509_value_data, gshim_x509_value_free};
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        let mut der = pem.contents;
        let pattern = b"\x06\x03\x55\x04\x03\x0c\x09localhost";
        let offset = der.windows(pattern.len()).rposition(|bytes| bytes == pattern).unwrap();
        der[offset + 5] = 3;
        der[offset + 7] = 0;
        // SAFETY: DER is readable for this call.
        let cert = unsafe { gshim_x509_new(der.as_ptr(), der.len()) };
        assert!(!cert.is_null());
        let mut value = std::ptr::null_mut();
        // SAFETY: cert is live and value is writable.
        assert_eq!(unsafe { gshim_x509_get(cert, 1, &mut value) }, 1);
        let mut len = 0;
        // SAFETY: value is live and len is writable.
        let data = unsafe { gshim_x509_value_data(value, &mut len) };
        // SAFETY: data points to len bytes owned by value.
        assert_eq!(unsafe { std::slice::from_raw_parts(data, len) }, b"CN=ocalhost");
        // SAFETY: each handle is released once.
        unsafe { gshim_x509_value_free(value) };
        // SAFETY: cert is an unreleased handle.
        unsafe { gshim_x509_free(cert) };
    }

    #[test]
    fn malformed_validity_does_not_hide_names_or_san() {
        use super::{gshim_x509_free, gshim_x509_get, gshim_x509_new, gshim_x509_time, gshim_x509_value_data, gshim_x509_value_free};
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        let mut der = pem.contents;
        let offset = der.windows(13).position(|bytes| bytes == b"261026020925Z").unwrap();
        der[offset + 2..offset + 4].copy_from_slice(b"13");
        assert!(x509_parser::parse_x509_certificate(&der).is_err());
        // SAFETY: DER is readable for this call.
        let cert = unsafe { gshim_x509_new(der.as_ptr(), der.len()) };
        assert!(!cert.is_null());
        for (field, expected) in [(1, &b"CN=localhost"[..]), (3, &b"DNS:localhost, IP Address:127.0.0.1"[..]), (5, der.as_slice())] {
            let mut value = std::ptr::null_mut();
            // SAFETY: cert is live and value is writable.
            assert_eq!(unsafe { gshim_x509_get(cert, field, &mut value) }, 1);
            let mut len = 0;
            // SAFETY: value is live and len is writable.
            let data = unsafe { gshim_x509_value_data(value, &mut len) };
            // SAFETY: data points to len bytes owned by value.
            assert_eq!(unsafe { std::slice::from_raw_parts(data, len) }, expected);
            // SAFETY: value was returned once by gshim_x509_get.
            unsafe { gshim_x509_value_free(value) };
        }
        let mut seconds = 1;
        // SAFETY: cert is live and seconds is writable.
        assert_eq!(unsafe { gshim_x509_time(cert, 6, &mut seconds) }, 0);
        assert_eq!(seconds, 0);
        // SAFETY: cert was returned once by gshim_x509_new.
        unsafe { gshim_x509_free(cert) };
    }

    #[test]
    fn malformed_san_is_not_reported_as_absent() {
        use super::{gshim_x509_free, gshim_x509_get, gshim_x509_new};
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/test-cert.pem")).next().unwrap().unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&pem.contents).unwrap();
        let san = parsed.extensions().iter().find(|e| e.oid.to_id_string() == "2.5.29.17").unwrap().value;
        let offset = pem.contents.windows(san.len()).position(|w| w == san).unwrap();
        for (index, replacement) in [(offset, 0x31), (offset + 1, 0)] {
            let mut der = pem.contents.clone();
            der[index] = replacement;
            // SAFETY: the DER buffer is readable throughout this call.
            let cert = unsafe { gshim_x509_new(der.as_ptr(), der.len()) };
            assert!(!cert.is_null());
            let mut value = std::ptr::null_mut();
            // SAFETY: cert is live and value is writable.
            assert_eq!(unsafe { gshim_x509_get(cert, 3, &mut value) }, -1);
            assert!(value.is_null());
            // SAFETY: cert was returned once by gshim_x509_new.
            unsafe { gshim_x509_free(cert) };
        }
    }

    #[test]
    fn node_alt_name_escaping() {
        assert_eq!(simple_san(0x82, b"ex\xe4mple.com").unwrap(), b"DNS:\"ex\\u00e4mple.com\"");
        assert_eq!(String::from_utf8(escaped(b"good.example.com", false, None)).unwrap(), "good.example.com");
        assert_eq!(String::from_utf8(escaped(b"good.example.com, DNS:evil.example.com", false, None)).unwrap(), "\"good.example.com\\u002c DNS:evil.example.com\"");
        assert_eq!(String::from_utf8(escaped(b"ex\xe4mple.com", false, None)).unwrap(), "\"ex\\u00e4mple.com\"");
        assert_eq!(String::from_utf8(escaped(b"a\0b", false, Some("SRVName"))).unwrap(), "\"SRVName:a\\u0000b\"");
        assert_eq!(String::from_utf8(escaped("München,C=DE".as_bytes(), true, None)).unwrap(), "\"München\\u002cC=DE\"");
    }
}

struct CertificateTime {
    tag: u8,
    value: Vec<u8>,
}

struct RsaPublic {
    modulus: String,
    exponent: String,
    bits: u32,
}

struct CertificateExtension {
    oid: String,
    critical: bool,
    value: Vec<u8>,
}

pub struct X509Handle {
    raw_der: Vec<u8>,
    signed_tbs: Vec<u8>,
    signature_algorithm: Vec<u8>,
    tbs_signature_algorithm: Vec<u8>,
    signature_oid: String,
    signature_name: Option<&'static str>,
    signature_parameters: Option<Vec<u8>>,
    signature_value: Option<Vec<u8>>,
    version: Option<i32>,
    subject_entries: std::sync::OnceLock<Option<Vec<NameEntry>>>,
    issuer_entries: std::sync::OnceLock<Option<Vec<NameEntry>>>,
    key_usages: std::sync::OnceLock<Option<Vec<String>>>,
    rsa_public: std::sync::OnceLock<Option<RsaPublic>>,
    valid_from: CertificateTime,
    valid_to: CertificateTime,
    serial_number: String,
    spki_der: Vec<u8>,
    subject: Vec<u8>,
    issuer: Vec<u8>,
    extensions: Vec<CertificateExtension>,
}

pub struct X509Value {
    bytes: Vec<u8>,
}

fn name_der(input: &[u8]) -> Option<()> {
    parse_name(input).map(|_| ())
}

fn algorithm_der(input: &[u8]) -> Option<Vec<u8>> {
    let content = content(input, 0x30)?;
    let (rest, oid) = Oid::from_ber(content).ok()?;
    let mut encoded = oid.to_der_vec().ok()?;
    if !rest.is_empty() {
        let (rest, parameters) = Any::from_ber(rest).ok()?;
        if !rest.is_empty() { return None; }
        encoded.extend(parameters.to_der_vec().ok()?);
    }
    Some(der_sequence(&encoded))
}

fn key_usages(extensions: &[CertificateExtension]) -> Option<Vec<String>> {
    let mut matching = extensions.iter().filter(|extension| extension.oid == "2.5.29.37");
    let extension = matching.next()?;
    if matching.next().is_some() { return None; }
    let (tag, mut encoded, _) = tlv(&extension.value)?;
    if tag != 0x30 { return None; }
    let mut usages = Vec::new();
    while !encoded.is_empty() {
        let (rest, oid) = Oid::from_ber(encoded).ok()?;
        usages.push(oid.to_id_string());
        encoded = rest;
    }
    Some(usages)
}

fn ca_status(extensions: &[CertificateExtension]) -> Option<bool> {
    let mut constraints = extensions.iter().filter(|e| e.oid == "2.5.29.19");
    let Some(bc) = constraints.next() else { return Some(false) };
    if constraints.next().is_some() { return Some(false); }
    let Some((0x30, mut body, _)) = tlv(&bc.value) else { return Some(false) };
    let ca = if body.first() == Some(&0x01) {
        let Some(encoded) = take(&mut body, 0x01) else { return Some(false) };
        let Some(value) = content(encoded, 0x01) else { return Some(false) };
        if value.len() != 1 { return Some(false); }
        value[0] != 0
    } else { false };
    if body.first() == Some(&0x02) {
        let Some(encoded) = take(&mut body, 0x02) else { return Some(false) };
        let Some(value) = content(encoded, 0x02) else { return Some(false) };
        if serial_number(value).is_none() || value[0] & 0x80 != 0 { return Some(false); }
    }
    if !body.is_empty() || !ca { return Some(false); }
    let cached = ["2.5.29.19", "2.5.29.15", "2.5.29.37", "2.5.29.17", "2.5.29.14", "2.5.29.35", "2.5.29.30", "2.5.29.31", "2.16.840.1.113730.1.1", "1.3.6.1.5.5.7.1.14", "1.3.6.1.5.5.7.1.7", "1.3.6.1.5.5.7.1.8"];
    for oid in cached {
        let mut matches = extensions.iter().filter(|e| e.oid == oid);
        let Some(extension) = matches.next() else { continue };
        if matches.next().is_some() { return Some(false); }
        match oid {
            "2.5.29.19" => (),
            "1.3.6.1.5.5.7.1.14" => return Some(false),
            "2.5.29.15" => {
                let Some((_, _, rest)) = tlv(&extension.value) else { return Some(false) };
                let Some(encoded) = bit_string_der(&extension.value[..extension.value.len() - rest.len()]) else { return Some(false) };
                let value = content(&encoded, 0x03)?;
                if value.get(1).copied().unwrap_or(0) & 0x04 == 0 { return Some(false); }
            }
            "2.5.29.37" => if key_usages(extensions).is_none() { return Some(false); },
            "1.3.6.1.5.5.7.1.7" | "1.3.6.1.5.5.7.1.8" => return None,
            _ => {
                let arcs: Vec<u64> = oid.split('.').map(str::parse).collect::<Result<_, _>>().ok()?;
                let mut body = Oid::from(&arcs).ok()?.to_der_vec().ok()?;
                body.extend(der_value(0x04, &extension.value));
                let encoded = der_sequence(&body);
                let (_, parsed) = x509_parser::extensions::X509Extension::from_der(&encoded).ok()?;
                if parsed.parsed_extension().unsupported() || parsed.parsed_extension().error().is_some() { return None; }
                if let x509_parser::extensions::ParsedExtension::CRLDistributionPoints(points) = parsed.parsed_extension()
                    && points.iter().any(|point| point.distribution_point.is_none() && point.crl_issuer.as_ref().is_none_or(Vec::is_empty)) {
                    return Some(false);
                }
            }
        }
    }
    Some(true)
}

fn rsa_public(spki: &[u8]) -> Option<RsaPublic> {
    let mut sequence = content(spki, 0x30)?;
    const RSA_ALGORITHM: &[u8] = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
    if take(&mut sequence, 0x30)? != RSA_ALGORITHM { return None; }
    let bits = content(take(&mut sequence, 0x03)?, 0x03)?;
    if !sequence.is_empty() || bits.first() != Some(&0) { return None; }
    rsa_integers(&bits[1..])
}

fn rsa_integers(pkcs1: &[u8]) -> Option<RsaPublic> {
    use std::fmt::Write;
    let mut integers = content(pkcs1, 0x30)?;
    let modulus = content(take(&mut integers, 0x02)?, 0x02)?;
    let exponent = content(take(&mut integers, 0x02)?, 0x02)?;
    if !integers.is_empty() { return None; }
    let magnitude = |value: &[u8]| -> Option<Vec<u8>> {
        if value.is_empty() || value[0] & 0x80 != 0 || serial_number(value).is_none() { return None; }
        let first = value.iter().position(|&byte| byte != 0)?;
        Some(value[first..].to_vec())
    };
    let modulus = magnitude(modulus)?;
    let exponent = magnitude(exponent)?;
    let bits = u32::try_from(modulus.len().checked_mul(8)? - modulus[0].leading_zeros() as usize).ok()?;
    let hex = |value: &[u8]| -> Option<String> {
        let mut output = format!("{:X}", value[0]);
        for byte in &value[1..] { write!(output, "{byte:02X}").ok()?; }
        Some(output)
    };
    Some(RsaPublic { modulus: hex(&modulus)?, exponent: format!("0x{}", hex(&exponent)?), bits })
}

fn pss_rsa_public(spki: &[u8]) -> Option<RsaPublic> {
    let (_, pkcs1) = crate::rsa_pss::decode(1, spki)?;
    graviola::public_key_encryption::rsa::OaepPublicKey::from_pkcs1_der(pkcs1).ok()?;
    rsa_integers(pkcs1)
}

// Node's legacy RSA display uses rsaEncryption with normalized PSS parameters,
// while publicKey.export preserves the original RSASSA-PSS SPKI.
fn pss_legacy_public(spki: &[u8]) -> Option<Vec<u8>> {
    use crate::crl_name::{der_sequence, der_value};
    use crate::rsa_pss::{PssHash, RsaAlgorithm};
    let (RsaAlgorithm::Pss { restrictions, .. }, pkcs1) = crate::rsa_pss::decode(1, spki)? else { return None };
    pss_rsa_public(spki)?;
    let mut algorithm = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01".to_vec();
    if let Some(restrictions) = restrictions {
        let hash = |hash| -> Option<Vec<u8>> {
            let oid: &[u8] = match hash {
                PssHash::Sha1 => b"\x06\x05\x2b\x0e\x03\x02\x1a",
                PssHash::Sha256 => b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01",
                PssHash::Sha384 => b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02",
                PssHash::Sha512 => b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03",
                _ => return None,
            };
            Some(der_sequence(oid))
        };
        let mut params = Vec::new();
        if restrictions.hash != PssHash::Sha1 {
            params.extend(der_value(0xa0, &hash(restrictions.hash)?));
        }
        if restrictions.mgf1 != PssHash::Sha1 {
            let mut mgf = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08".to_vec();
            mgf.extend(hash(restrictions.mgf1)?);
            params.extend(der_value(0xa1, &der_sequence(&mgf)));
        }
        if restrictions.minimum_salt != 20 {
            let bytes = restrictions.minimum_salt.to_be_bytes();
            let start = bytes.iter().position(|&byte| byte != 0).unwrap_or(bytes.len() - 1);
            let mut integer = bytes[start..].to_vec();
            if integer[0] & 0x80 != 0 { integer.insert(0, 0); }
            params.extend(der_value(0xa2, &der_value(2, &integer)));
        }
        algorithm.extend(der_sequence(&params));
    }
    let mut sequence = der_sequence(&algorithm);
    let mut bits = vec![0];
    bits.extend_from_slice(pkcs1);
    sequence.extend(der_value(3, &bits));
    Some(der_sequence(&sequence))
}

fn standalone_rsa_public(spki: &[u8]) -> Option<RsaPublic> {
    rsa_public(spki).or_else(|| pss_rsa_public(spki))
}

fn p256_public(spki: &[u8]) -> Option<Vec<u8>> {
    const PREFIX: &[u8] = b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00";
    let point = spki.strip_prefix(PREFIX)?;
    graviola::key_agreement::p256::PublicKey::from_x962_uncompressed(point).ok()?;
    Some(point.to_vec())
}

fn p384_public(spki: &[u8]) -> Option<Vec<u8>> {
    const PREFIX: &[u8] = b"\x30\x76\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x22\x03\x62\x00";
    let point = spki.strip_prefix(PREFIX)?;
    graviola::key_agreement::p384::PublicKey::from_x962_uncompressed(point).ok()?;
    Some(point.to_vec())
}

fn certificate_pem(der: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = Vec::with_capacity(der.len().saturating_mul(4).saturating_div(3) + 64);
    encoded.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
    let mut line = 0;
    for chunk in der.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        let output = [ALPHABET[usize::from(a >> 2)], ALPHABET[usize::from((a & 3) << 4 | b >> 4)],
                      if chunk.len() > 1 { ALPHABET[usize::from((b & 15) << 2 | c >> 6)] } else { b'=' },
                      if chunk.len() > 2 { ALPHABET[usize::from(c & 63)] } else { b'=' }];
        encoded.extend_from_slice(&output);
        line += 4;
        if line == 64 { encoded.push(b'\n'); line = 0; }
    }
    if line != 0 { encoded.push(b'\n'); }
    encoded.extend_from_slice(b"-----END CERTIFICATE-----\n");
    encoded
}

fn fingerprint_algorithm(field: i32) -> Option<super::DigestAlg> {
    match field { 9 => Some(super::DigestAlg::Sha1), 10 => Some(super::DigestAlg::Sha256), 11 => Some(super::DigestAlg::Sha512), _ => None }
}

fn fingerprint_into(data: &[u8], algorithm: super::DigestAlg, output: &mut [u8]) -> Option<usize> {
    let size = algorithm.size();
    let length = size * 3 - 1;
    if output.len() < length { return None; }
    let mut digest = super::DigestState::new(algorithm);
    digest.update(data);
    let mut bytes = [0u8; 64];
    digest.finish_into(&mut bytes[..size]);
    super::record_service(algorithm.name());
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for (i, byte) in bytes[..size].iter().enumerate() {
        if i != 0 { output[i * 3 - 1] = b':'; }
        output[i * 3] = HEX[usize::from(byte >> 4)];
        output[i * 3 + 1] = HEX[usize::from(byte & 0x0f)];
    }
    Some(length)
}

fn fingerprint(data: &[u8], algorithm: super::DigestAlg) -> String {
    let mut output = [0u8; 191];
    let length = fingerprint_into(data, algorithm, &mut output).expect("fingerprint buffer is large enough");
    String::from_utf8(output[..length].to_vec()).expect("fingerprint is ASCII")
}

/// # Safety
/// `data` is readable for `len` bytes, `output` contains `capacity` initialized
/// writable bytes, and `written` is writable; all three spans must be disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_fingerprint(data: *const u8, len: usize, field: i32,
                                                  output: *mut u8, capacity: usize, written: *mut usize) -> i32 {
    // SAFETY: the caller provides a writable output length slot.
    let Some(written) = (unsafe { written.as_mut() }) else { return -1 };
    *written = 0;
    // SAFETY: the caller provides a readable input span disjoint from both outputs.
    let Some(data) = (unsafe { super::input(data, len) }) else { return -1 };
    // SAFETY: the caller provides initialized writable bytes disjoint from the input and length slot.
    let Some(output) = (unsafe { super::output(output, capacity) }) else { return -1 };
    let Some(algorithm) = fingerprint_algorithm(field) else { return -1 };
    let Some(length) = fingerprint_into(data, algorithm, output) else { return -1 };
    *written = length;
    super::record_service("x509:fingerprint-raw");
    1
}

fn serial_number(input: &[u8]) -> Option<String> {
    use std::fmt::Write;
    let (&first, _) = input.split_first()?;
    if input.len() > 1 && ((first == 0 && input[1] & 0x80 == 0) || (first == 0xff && input[1] & 0x80 != 0)) { return None; }
    let negative = first & 0x80 != 0;
    let mut magnitude = input.to_vec();
    if negative {
        let mut carry = true;
        for byte in magnitude.iter_mut().rev() {
            let (value, overflow) = (!*byte).overflowing_add(u8::from(carry));
            *byte = value;
            carry = overflow;
        }
    }
    let start = magnitude.iter().position(|&byte| byte != 0);
    let Some(start) = start else { return Some("0".to_owned()) };
    let mut out = if negative { "-".to_owned() } else { String::new() };
    for byte in &magnitude[start..] { write!(out, "{byte:02X}").ok()?; }
    Some(out)
}

fn digits(input: &mut &[u8], count: usize) -> Option<i32> {
    if input.len() < count { return None; }
    let mut value = 0;
    for &byte in &input[..count] {
        if !byte.is_ascii_digit() { return None; }
        value = value * 10 + i32::from(byte - b'0');
    }
    *input = &input[count..];
    Some(value)
}

fn time_value(tag: u8, input: &[u8]) -> Option<(String, i64)> {
    let (year_digits, minimum) = match tag { 0x17 => (2, 13), 0x18 => (4, 15), _ => return None };
    if input.len() < minimum { return None; }
    let mut rest = input;
    let mut year = digits(&mut rest, year_digits)?;
    if tag == 0x17 { year += if year < 50 { 2000 } else { 1900 }; }
    let month = u8::try_from(digits(&mut rest, 2)?).ok()?;
    let day = u8::try_from(digits(&mut rest, 2)?).ok()?;
    let hour = u8::try_from(digits(&mut rest, 2)?).ok()?;
    let minute = u8::try_from(digits(&mut rest, 2)?).ok()?;
    let has_seconds = rest.first().is_some_and(u8::is_ascii_digit);
    let second = if has_seconds { u8::try_from(digits(&mut rest, 2)?).ok()? } else { 0 };
    let fraction = if tag == 0x18 && rest.first() == Some(&b'.') {
        if !has_seconds { return None; }
        rest = &rest[1..];
        let count = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
        if count == 0 { return None; }
        let fraction = std::str::from_utf8(&rest[..count]).ok()?;
        rest = &rest[count..];
        Some(fraction)
    } else { None };
    let offset = match rest {
        [b'Z'] => 0,
        [sign @ (b'+' | b'-'), h1, h2, m1, m2] => {
            let mut zone = &[*h1, *h2, *m1, *m2][..];
            let hours = digits(&mut zone, 2)?;
            let minutes = digits(&mut zone, 2)?;
            if hours > 12 || minutes > 59 { return None; }
            let seconds = i64::from(hours * 3600 + minutes * 60);
            if *sign == b'+' { -seconds } else { seconds }
        }
        _ => return None,
    };
    let date = time::Date::from_calendar_date(year, time::Month::try_from(month).ok()?, day).ok()?;
    let clock = time::Time::from_hms(hour, minute, second).ok()?;
    let timestamp = date.with_time(clock).assume_utc().checked_add(time::Duration::seconds(offset))?;
    if !(0..=9999).contains(&timestamp.year()) { return None; }
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let month = MONTHS[usize::from(timestamp.month() as u8) - 1];
    let fraction = fraction.map_or(String::new(), |digits| format!(".{digits}"));
    Some((format!("{month} {:2} {:02}:{:02}:{:02}{fraction} {} GMT", timestamp.day(), timestamp.hour(), timestamp.minute(), timestamp.second(), timestamp.year()), timestamp.unix_timestamp()))
}

fn spki_der(encoded: &[u8]) -> Option<Vec<u8>> {
    let mut body = content(encoded, 0x30)?;
    let algorithm = algorithm_der(take(&mut body, 0x30)?)?;
    let tag = *body.first()?;
    if !matches!(tag, 0x03 | 0x23) { return None; }
    let key = bit_string_der(take(&mut body, tag)?)?;
    if !body.is_empty() { return None; }
    let mut result = algorithm;
    result.extend(key);
    Some(der_sequence(&result))
}

fn certificate_extension(encoded: &[u8]) -> Option<CertificateExtension> {
    let body = content(encoded, 0x30)?;
    let (mut body, oid) = Oid::from_ber(body).ok()?;
    let critical = if body.first() == Some(&0x01) {
        let value = content(take(&mut body, 0x01)?, 0x01)?;
        if value.len() != 1 { return None; }
        value[0] != 0
    } else { false };
    let tag = *body.first()?;
    if !matches!(tag, 0x04 | 0x24) { return None; }
    let encoded = take(&mut body, tag)?;
    if !body.is_empty() { return None; }
    let mut value = Vec::new();
    append_ber_string(encoded, 0x04, 0, &mut value)?;
    Some(CertificateExtension { oid: oid.to_id_string(), critical, value })
}

fn certificate_time(input: &mut &[u8]) -> Option<CertificateTime> {
    let encoded_tag = *input.first()?;
    let tag = encoded_tag & !0x20;
    if !matches!(tag, 0x17 | 0x18) || !matches!(encoded_tag, 0x17 | 0x18 | 0x37 | 0x38) { return None; }
    let encoded = take(input, encoded_tag)?;
    let mut value = Vec::new();
    append_ber_string(encoded, tag, 0, &mut value)?;
    Some(CertificateTime { tag, value })
}

fn certificate_envelope(data: &[u8]) -> Option<X509Handle> {
    let (tag, mut outer, _) = tlv(data)?;
    if tag != 0x30 { return None; }
    let tbs = take(&mut outer, 0x30)?;
    let algorithm = algorithm_der(take(&mut outer, 0x30)?)?;
    let signature_tag = *outer.first()?;
    if !matches!(signature_tag, 0x03 | 0x23) { return None; }
    let signature = take(&mut outer, signature_tag)?;
    let canonical_signature = bit_string_der(signature)?;
    let signature_bits = content(&canonical_signature, 0x03)?;
    let signature_value = (signature_bits[0] == 0).then(|| signature_bits[1..].to_vec());
    let (parameters, signature_oid) = Oid::from_der(content(&algorithm, 0x30)?).ok()?;
    let signature_name = object_names(signature_oid.as_bytes()).and_then(|(_, name)| name);
    let signature_parameters = (!parameters.is_empty()).then(|| parameters.to_vec());
    let signature_oid = signature_oid.to_id_string();
    if !outer.is_empty() { return None; }
    let signed_tbs = tbs.to_vec();
    let signature_algorithm = algorithm.clone();
    let mut raw = tbs.to_vec();
    raw.extend(algorithm);
    raw.extend(canonical_signature);
    let raw_der = der_sequence(&raw);
    let mut tbs = content(tbs, 0x30)?;
    let version = if tbs.first() == Some(&0xa0) {
        let mut encoded = content(take(&mut tbs, 0xa0)?, 0xa0)?;
        let value = content(take(&mut encoded, 0x02)?, 0x02)?;
        if value.is_empty() || !encoded.is_empty() { return None; }
        match value { [0] => Some(1), [1] => Some(2), [2] => Some(3), _ => None }
    } else { Some(1) };
    let serial_number = serial_number(content(take(&mut tbs, 0x02)?, 0x02)?)?;
    let tbs_signature_algorithm = algorithm_der(take(&mut tbs, 0x30)?)?;
    let issuer = take(&mut tbs, 0x30)?;
    name_der(issuer)?;
    let mut validity = content(take(&mut tbs, 0x30)?, 0x30)?;
    let valid_from = certificate_time(&mut validity)?;
    let valid_to = certificate_time(&mut validity)?;
    if !validity.is_empty() { return None; }
    let subject = take(&mut tbs, 0x30)?;
    name_der(subject)?;
    let spki_der = spki_der(take(&mut tbs, 0x30)?)?;
    for tag in [0x81, 0x82] {
        if tbs.first() == Some(&tag) { take(&mut tbs, tag)?; }
    }
    let mut extensions = Vec::new();
    if tbs.first() == Some(&0xa3) {
        let extension_wrapper = content(take(&mut tbs, 0xa3)?, 0xa3)?;
        let mut encoded_extensions = content(extension_wrapper, 0x30)?;
        while !encoded_extensions.is_empty() {
            let encoded = take(&mut encoded_extensions, 0x30)?;
            extensions.push(certificate_extension(encoded)?);
        }
    }
    if !tbs.is_empty() { return None; }
    Some(X509Handle { raw_der, signed_tbs, signature_algorithm, tbs_signature_algorithm, signature_oid, signature_name, signature_parameters, signature_value, version, subject_entries: std::sync::OnceLock::new(), issuer_entries: std::sync::OnceLock::new(), key_usages: std::sync::OnceLock::new(), rsa_public: std::sync::OnceLock::new(), valid_from, valid_to, serial_number, spki_der, subject: subject.to_vec(), issuer: issuer.to_vec(), extensions })
}

/// # Safety
/// The input is `len` readable bytes for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_new(data: *const u8, len: usize) -> *mut X509Handle {
    // SAFETY: input memory is readable by the caller's contract.
    let Some(data) = (unsafe { super::input(data, len) }) else { return std::ptr::null_mut() };
    let Some(cert) = certificate_envelope(data) else { return std::ptr::null_mut() };
    super::record_service("x509:new");
    Box::into_raw(Box::new(cert))
}

fn issuer_match(subject: &X509Handle, issuer: &X509Handle, require_signing_usage: bool) -> Option<bool> {
    use x509_parser::extensions::ParsedExtension;
    use x509_parser::prelude::X509Certificate;

    let (_, child) = X509Certificate::from_der(&subject.raw_der).ok()?;
    let (_, parent) = X509Certificate::from_der(&issuer.raw_der).ok()?;
    if canonical_directory_name(&subject.issuer)? != canonical_directory_name(&issuer.subject)? {
        return Some(false);
    }
    let signature = child.tbs_certificate.signature.algorithm.to_id_string();
    let key = parent.public_key().algorithm.algorithm.to_id_string();
    let compatible = match signature.as_str() {
        "1.2.840.113549.1.1.2" | "1.2.840.113549.1.1.3" | "1.2.840.113549.1.1.4" | "1.2.840.113549.1.1.5" | "1.2.840.113549.1.1.11" | "1.2.840.113549.1.1.12" |
        "1.2.840.113549.1.1.13" | "1.2.840.113549.1.1.14" |
        "1.2.840.113549.1.1.15" | "1.2.840.113549.1.1.16" |
        "2.16.840.1.101.3.4.3.13" | "2.16.840.1.101.3.4.3.14" |
        "2.16.840.1.101.3.4.3.15" | "2.16.840.1.101.3.4.3.16" => key == "1.2.840.113549.1.1.1",
        "1.2.840.113549.1.1.10" => key == "1.2.840.113549.1.1.1" || key == "1.2.840.113549.1.1.10",
        "1.2.840.10045.4.1" | "1.2.840.10045.4.3.1" | "1.2.840.10045.4.3.2" |
        "1.2.840.10045.4.3.3" | "1.2.840.10045.4.3.4" |
        "2.16.840.1.101.3.4.3.9" | "2.16.840.1.101.3.4.3.10" |
        "2.16.840.1.101.3.4.3.11" | "2.16.840.1.101.3.4.3.12" => key == "1.2.840.10045.2.1",
        "1.3.101.112" | "1.3.101.113" => key == signature,
        _ => return None,
    };
    if !compatible { return Some(false); }
    let cached = ["2.5.29.19", "2.5.29.15", "2.5.29.37", "2.5.29.14", "2.5.29.35",
                  "2.5.29.17", "2.5.29.30", "2.5.29.31"];
    for cert in [&child, &parent] {
        let mut seen = Vec::new();
        for extension in cert.extensions() {
            let oid = extension.oid.to_id_string();
            if oid == "1.3.6.1.5.5.7.1.14" || oid == "2.16.840.1.113730.1.1" ||
               oid == "1.3.6.1.5.5.7.1.7" || oid == "1.3.6.1.5.5.7.1.8" { return None; }
            if cached.contains(&oid.as_str()) {
                if seen.contains(&oid) || extension.parsed_extension().error().is_some() { return None; }
                seen.push(oid);
            }
            if matches!(extension.parsed_extension(), ParsedExtension::KeyUsage(value) if value.flags == 0) {
                return None;
            }
            if let ParsedExtension::CRLDistributionPoints(points) = extension.parsed_extension()
                && points.iter().any(|point| point.distribution_point.is_none() &&
                    point.crl_issuer.as_ref().is_none_or(Vec::is_empty)) { return None; }
        }
    }
    let mut authority = None;
    let mut identifier = None;
    let mut usage = None;
    for extension in child.extensions() {
        match extension.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(value) => {
                if authority.replace(value).is_some() { return None; }
            }
            _ => (),
        }
    }
    for extension in parent.extensions() {
        match extension.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(value) => {
                if identifier.replace(value).is_some() { return None; }
            }
            ParsedExtension::KeyUsage(value) => {
                if usage.replace(value).is_some() { return None; }
            }
            _ => (),
        }
    }
    if require_signing_usage && usage.is_some_and(|usage| !usage.key_cert_sign()) { return Some(false); }
    if let Some(authority) = authority {
        if let (Some(key), Some(subject_key)) = (&authority.key_identifier, identifier)
            && key.0 != subject_key.0 { return Some(false); }
        if let Some(serial) = authority.authority_cert_serial
            && serial != parent.raw_serial() { return Some(false); }
        if let Some(names) = &authority.authority_cert_issuer {
            for name in names {
                if let GeneralName::DirectoryName(name) = name {
                    if canonical_directory_name(name.as_raw())? != canonical_directory_name(&issuer.issuer)? {
                        return Some(false);
                    }
                    break;
                }
            }
        }
    }
    Some(true)
}

/// # Safety
/// The handles must be live certificates for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_issued_by(subject: *const X509Handle, issuer: *const X509Handle) -> i32 {
    // SAFETY: both pointers are live handles under the caller contract.
    let (Some(subject), Some(issuer)) = (unsafe { subject.as_ref() }, unsafe { issuer.as_ref() }) else { return -1 };
    match issuer_match(subject, issuer, true) {
        Some(result) => { super::record_service("x509:check-issued"); i32::from(result) }
        None => -1,
    }
}

/// # Safety
/// The handles must be live certificates for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_likely_issued_by(subject: *const X509Handle, issuer: *const X509Handle) -> i32 {
    // SAFETY: both pointers are live handles under the caller contract.
    let (Some(subject), Some(issuer)) = (unsafe { subject.as_ref() }, unsafe { issuer.as_ref() }) else { return -1 };
    issuer_match(subject, issuer, false).map_or(-1, i32::from)
}

fn parse_certificate_input(input: &[u8]) -> Option<X509Handle> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let cert = if input.starts_with(BEGIN) {
        if !matches!(input.get(BEGIN.len()), Some(b'\n' | b'\r')) { return None; }
        let end = input.windows(END.len()).position(|window| window == END)?;
        if end == 0 || input[end - 1] != b'\n' { return None; }
        let end = end + END.len();
        if !input[end..].iter().all(u8::is_ascii_whitespace) { return None; }
        let (pem, consumed) = x509_parser::pem::Pem::read(std::io::Cursor::new(&input[..end])).ok()?;
        if pem.label != "CERTIFICATE" || consumed != end { return None; }
        certificate_envelope(&pem.contents)?
    } else {
        if input.windows(b"-----BEGIN ".len()).any(|window| window == b"-----BEGIN ") { return None; }
        certificate_envelope(input)?
    };
    Some(cert)
}

/// # Safety
/// Both handles must be live for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_verify_rsa(cert: *const X509Handle, key: *const crate::rsa_key::RsaKey) -> i32 {
    // SAFETY: handles are retained by the caller for the duration of the call.
    let (Some(cert), Some(key)) = (unsafe { super::shared(cert) }, unsafe { super::shared(key) }) else { return -1 };
    if cert.signature_algorithm != cert.tbs_signature_algorithm { return 0; }
    let Some(signature) = cert.signature_value.as_deref() else { return 0 };
    let (digest, pss) = match cert.signature_oid.as_str() {
        "1.2.840.113549.1.1.5" | "1.2.840.113549.1.1.4" => return 0,
        "1.2.840.113549.1.1.11" => (super::DigestAlg::Sha256, None),
        "1.2.840.113549.1.1.12" => (super::DigestAlg::Sha384, None),
        "1.2.840.113549.1.1.13" => (super::DigestAlg::Sha512, None),
        "2.16.840.1.101.3.4.3.14" => (super::DigestAlg::Sha3_256, None),
        "2.16.840.1.101.3.4.3.15" => (super::DigestAlg::Sha3_384, None),
        "2.16.840.1.101.3.4.3.16" => (super::DigestAlg::Sha3_512, None),
        "1.2.840.113549.1.1.10" => {
            let Some(params) = cert.signature_parameters.as_deref().and_then(crate::rsa_pss::restrictions) else { return -1 };
            if params.hash == crate::rsa_pss::PssHash::Sha1 { return 0; }
            let Some(digest) = super::DigestAlg::from_id(params.hash.id()) else { return -1 };
            (digest, Some(params))
        }
        _ => return -1,
    };
    if pss.is_none() && cert.signature_parameters.as_deref().is_some_and(|p| p != [0x05, 0x00]) { return -1; }
    let digest_id = match digest {
        super::DigestAlg::Sha256 => 1, super::DigestAlg::Sha384 => 2, super::DigestAlg::Sha512 => 3,
        super::DigestAlg::Sha3_256 => 4, super::DigestAlg::Sha3_384 => 8, super::DigestAlg::Sha3_512 => 5,
        _ => return 0,
    };
    let mut state = super::DigestState::new(digest);
    state.update(&cert.signed_tbs);
    let mut hash = vec![0; digest.size()];
    state.finish_into(&mut hash);
    match crate::rsa_key::verify_certificate_signature(key, digest_id, pss, &hash, signature) {
        Some(valid) => { super::record_service("x509:verify-rsa"); i32::from(valid) }
        None => -1,
    }
}

/// # Safety
/// The certificate is live and `point` is readable for `point_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_verify_ecdsa(cert: *const X509Handle, curve: i32, point: *const u8, point_len: usize) -> i32 {
    use graviola::signing::ecdsa::{Curve, P256, P384, VerifyingKey};
    use graviola::hashing::{Sha256, Sha384, Sha512};
    // SAFETY: the caller retains the handle and readable point during this call.
    let (Some(cert), Some(point)) = (unsafe { super::shared(cert) }, unsafe { super::input(point, point_len) }) else { return -1 };
    if cert.signature_algorithm != cert.tbs_signature_algorithm { return 0; }
    let Some(signature) = cert.signature_value.as_deref() else { return 0 };
    let digest = match cert.signature_oid.as_str() {
        "1.2.840.10045.4.1" => return 0,
        "1.2.840.10045.4.3.2" => 256,
        "1.2.840.10045.4.3.3" => 384,
        "1.2.840.10045.4.3.4" => 512,
        _ => return -1,
    };
    if cert.signature_parameters.is_some() { return -1; }
    macro_rules! verify {
        ($curve:ty) => {{
            let Ok(public_key) = <$curve as Curve>::PublicKey::from_x962_uncompressed(point) else { return 0 };
            let verifier = VerifyingKey::<$curve> { public_key };
            match digest {
                256 => verifier.verify_asn1::<Sha256>(&[&cert.signed_tbs], signature),
                384 => verifier.verify_asn1::<Sha384>(&[&cert.signed_tbs], signature),
                512 => verifier.verify_asn1::<Sha512>(&[&cert.signed_tbs], signature),
                _ => unreachable!(),
            }.is_ok()
        }};
    }
    let valid = match curve { 1 => verify!(P256), 2 => verify!(P384), _ => return -1 };
    super::record_service("x509:verify-ecdsa");
    i32::from(valid)
}

fn input_certificate(input: &[u8]) -> Option<X509Handle> {
    let cert = parse_certificate_input(input)?;
    certificate_eligible(&cert, true).then_some(cert)
}

/// # Safety
/// The input is `len` readable bytes for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_new_trust(data: *const u8, len: usize) -> *mut X509Handle {
    // SAFETY: input memory is readable by the caller's contract.
    let Some(data) = (unsafe { super::input(data, len) }) else { return std::ptr::null_mut() };
    let Some(cert) = parse_certificate_input(data) else { return std::ptr::null_mut() };
    Box::into_raw(Box::new(cert))
}

/// # Safety
/// The input is `len` readable bytes for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_new_input(data: *const u8, len: usize) -> *mut X509Handle {
    // SAFETY: input memory is readable by the caller's contract.
    let Some(data) = (unsafe { super::input(data, len) }) else { return std::ptr::null_mut() };
    let Some(cert) = input_certificate(data) else { return std::ptr::null_mut() };
    super::record_service("x509:input");
    Box::into_raw(Box::new(cert))
}

/// # Safety
/// `cert` is null or an unreleased handle from `gshim_x509_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_free(cert: *mut X509Handle) {
    // SAFETY: caller supplies null or an unreleased handle.
    unsafe { super::release(cert) }
}

fn field_value(cert: &X509Handle, field: i32) -> Result<Option<Vec<u8>>, ()> {
    let result = match field {
        1 | 2 => {
            let encoded = if field == 1 { &cert.subject } else { &cert.issuer };
            name(encoded, false)
        }
        3 | 4 => {
            let oid = if field == 3 { "2.5.29.17" } else { "1.3.6.1.5.5.7.1.1" };
            let Some(extension) = cert.extensions.iter().find(|extension| extension.oid == oid) else { return Ok(None) };
            if field == 3 { subject_alt_name(&extension.value) } else { info_access(&extension.value) }
        }
        5 => return Ok(Some(cert.raw_der.clone())),
        6 | 7 => {
            let time = if field == 6 { &cert.valid_from } else { &cert.valid_to };
            return Ok(Some(time_value(time.tag, &time.value).map_or_else(|| b"Bad time value".to_vec(), |value| value.0.into_bytes())));
        }
        8 => return Ok(Some(cert.serial_number.as_bytes().to_vec())),
        12 => return Ok(Some(cert.subject.clone())),
        13 => return Ok(Some(cert.issuer.clone())),
        14 => return Ok(Some(cert.spki_der.clone())),
        15 => return Ok(Some(cert.signed_tbs.clone())),
        16 => return Ok(Some(cert.signature_oid.as_bytes().to_vec())),
        17 => return Ok(cert.signature_value.clone()),
        18 => return Ok(Some(cert.signature_algorithm.clone())),
        19 => return Ok(cert.signature_name.map(|name| name.as_bytes().to_vec())),
        20 => return Ok(cert.signature_parameters.clone()),
        21 => return Ok(Some(cert.tbs_signature_algorithm.clone())),
        22 => return Ok(p256_public(&cert.spki_der)),
        25 => return Ok(p384_public(&cert.spki_der)),
        26 => return Ok(Some(certificate_pem(&cert.raw_der))),
        27 => return Ok(pss_legacy_public(&cert.spki_der)),
        23 | 24 => {
            let Some(rsa) = cert.rsa_public.get_or_init(|| standalone_rsa_public(&cert.spki_der)) else { return Ok(None) };
            return Ok(Some(if field == 23 { rsa.modulus.as_bytes() } else { rsa.exponent.as_bytes() }.to_vec()));
        }
        9..=11 => {
            let algorithm = fingerprint_algorithm(field).ok_or(())?;
            return Ok(Some(fingerprint(&cert.raw_der, algorithm).into_bytes()));
        }
        _ => return Err(()),
    };
    result.map(Some).ok_or(())
}

/// # Safety
/// `cert` is live and `value` is writable and does not alias its owned memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_get(cert: *const X509Handle, field: i32, value: *mut *mut X509Value) -> i32 {
    // SAFETY: caller supplies null or a writable pointer slot.
    let Some(value) = (unsafe { value.as_mut() }) else { return -1 };
    *value = std::ptr::null_mut();
    // SAFETY: caller supplies null or a live handle.
    let Some(cert) = (unsafe { super::shared(cert) }) else { return -1 };
    let bytes = match field_value(cert, field) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return 0,
        Err(()) => return -1,
    };
    *value = Box::into_raw(Box::new(X509Value { bytes }));
    let service = match field {
        1 => "x509:1", 2 => "x509:2", 3 => "x509:3", 4 => "x509:4",
        6 => "x509:6", 7 => "x509:7", 8 => "x509:8", 12 => "x509:subject-der", 13 => "x509:issuer-der", 14 => "x509:spki", 15 => "x509:tbs", 16..=21 => "x509:signature", 22 => "x509:p256", 23 | 24 => "x509:rsa", 25 => "x509:p384", 26 => "x509:pem", _ => "x509:other",
    };
    super::record_service(service);
    1
}

fn selected_entries(cert: &X509Handle, field: i32) -> Option<&[NameEntry]> {
    let (encoded, cache) = match field {
        1 => (&cert.subject, &cert.subject_entries),
        2 => (&cert.issuer, &cert.issuer_entries),
        _ => return None,
    };
    cache.get_or_init(|| name_entries(encoded)).as_deref()
}

/// # Safety
/// `cert` is live and `count` is writable and does not alias its owned memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_name_count(cert: *const X509Handle, field: i32, count: *mut usize) -> i32 {
    // SAFETY: caller supplies null or a writable count slot.
    let Some(count) = (unsafe { count.as_mut() }) else { return -1 };
    *count = 0;
    // SAFETY: caller supplies null or a live handle.
    let Some(cert) = (unsafe { super::shared(cert) }) else { return -1 };
    let Some(entries) = selected_entries(cert, field) else { return -1 };
    *count = entries.len();
    super::record_service(if field == 1 { "x509:subject-name" } else { "x509:issuer-name" });
    1
}

/// # Safety
/// `cert` is live. All output slots are writable, mutually disjoint, and do
/// not alias the handle or any memory it owns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_name_entry(
    cert: *const X509Handle,
    field: i32,
    index: usize,
    rdn: *mut usize,
    oid: *mut *mut X509Value,
    label: *mut *mut X509Value,
    value: *mut *mut X509Value,
) -> i32 {
    // SAFETY: caller supplies null or a writable RDN slot.
    let Some(rdn) = (unsafe { rdn.as_mut() }) else { return -1 };
    // SAFETY: caller supplies null or a writable OID slot disjoint from the others.
    let Some(oid) = (unsafe { oid.as_mut() }) else { return -1 };
    // SAFETY: caller supplies null or a writable label slot disjoint from the others.
    let Some(label) = (unsafe { label.as_mut() }) else { return -1 };
    // SAFETY: caller supplies null or a writable value slot disjoint from the others.
    let Some(value) = (unsafe { value.as_mut() }) else { return -1 };
    *rdn = 0;
    *oid = std::ptr::null_mut();
    *label = std::ptr::null_mut();
    *value = std::ptr::null_mut();
    // SAFETY: caller supplies null or a live handle disjoint from output slots.
    let Some(cert) = (unsafe { super::shared(cert) }) else { return -1 };
    let Some(entries) = selected_entries(cert, field) else { return -1 };
    let Some(entry) = entries.get(index) else { return 0 };
    *rdn = entry.rdn;
    *oid = Box::into_raw(Box::new(X509Value { bytes: entry.oid.as_bytes().to_vec() }));
    *label = Box::into_raw(Box::new(X509Value { bytes: entry.label.as_bytes().to_vec() }));
    if let Some(bytes) = &entry.value { *value = Box::into_raw(Box::new(X509Value { bytes: bytes.clone() })); }
    1
}

/// # Safety
/// `cert` is live and `count` is writable and does not alias its owned memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_extension_count(cert: *const X509Handle, count: *mut usize) -> i32 {
    // SAFETY: caller supplies null or a writable count slot.
    let Some(count) = (unsafe { count.as_mut() }) else { return -1 };
    *count = 0;
    // SAFETY: caller supplies null or a live handle.
    let Some(cert) = (unsafe { super::shared(cert) }) else { return -1 };
    *count = cert.extensions.len();
    super::record_service("x509:extensions");
    1
}

/// # Safety
/// `cert` is live. All output slots are writable, mutually disjoint, and do
/// not alias the handle or any memory it owns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_extension(
    cert: *const X509Handle,
    index: usize,
    critical: *mut i32,
    oid: *mut *mut X509Value,
    value: *mut *mut X509Value,
) -> i32 {
    // SAFETY: caller supplies null or a writable critical slot.
    let Some(critical) = (unsafe { critical.as_mut() }) else { return -1 };
    // SAFETY: caller supplies null or a writable OID slot disjoint from the others.
    let Some(oid) = (unsafe { oid.as_mut() }) else { return -1 };
    // SAFETY: caller supplies null or a writable value slot disjoint from the others.
    let Some(value) = (unsafe { value.as_mut() }) else { return -1 };
    *critical = 0;
    *oid = std::ptr::null_mut();
    *value = std::ptr::null_mut();
    // SAFETY: caller supplies null or a live handle disjoint from output slots.
    let Some(cert) = (unsafe { super::shared(cert) }) else { return -1 };
    let Some(extension) = cert.extensions.get(index) else { return 0 };
    *critical = i32::from(extension.critical);
    *oid = Box::into_raw(Box::new(X509Value { bytes: extension.oid.as_bytes().to_vec() }));
    *value = Box::into_raw(Box::new(X509Value { bytes: extension.value.clone() }));
    1
}

/// # Safety
/// `cert` is live and `count` is writable and does not alias its owned memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_key_usage_count(cert: *const X509Handle, count: *mut usize) -> i32 {
    // SAFETY: caller supplies null or a writable count slot.
    let Some(count) = (unsafe { count.as_mut() }) else { return -1 };
    *count = 0;
    // SAFETY: caller supplies null or a live handle.
    let Some(cert) = (unsafe { super::shared(cert) }) else { return -1 };
    let Some(usages) = cert.key_usages.get_or_init(|| key_usages(&cert.extensions)) else { return 0 };
    super::record_service("x509:usages");
    *count = usages.len();
    1
}

/// # Safety
/// `cert` is live and `value` is writable and does not alias its owned memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_key_usage(cert: *const X509Handle, index: usize, value: *mut *mut X509Value) -> i32 {
    // SAFETY: caller supplies null or a writable value slot.
    let Some(value) = (unsafe { value.as_mut() }) else { return -1 };
    *value = std::ptr::null_mut();
    // SAFETY: caller supplies null or a live handle.
    let Some(cert) = (unsafe { super::shared(cert) }) else { return -1 };
    let Some(usages) = cert.key_usages.get_or_init(|| key_usages(&cert.extensions)) else { return 0 };
    let Some(oid) = usages.get(index) else { return 0 };
    *value = Box::into_raw(Box::new(X509Value { bytes: oid.as_bytes().to_vec() }));
    1
}

/// # Safety
/// `cert` is live and `ca` is writable and does not alias its owned memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_ca(cert: *const X509Handle, ca: *mut i32) -> i32 {
    // SAFETY: caller supplies null or a writable output slot.
    let Some(ca) = (unsafe { ca.as_mut() }) else { return -1 };
    *ca = 0;
    // SAFETY: caller supplies null or a live handle.
    let Some(cert) = (unsafe { super::shared(cert) }) else { return -1 };
    let Some(value) = ca_status(&cert.extensions) else { return -1 };
    super::record_service("x509:ca");
    *ca = i32::from(value);
    1
}

fn peer_eligible(cert: &X509Handle) -> bool {
    certificate_eligible(cert, false)
}

fn certificate_eligible(cert: &X509Handle, standalone: bool) -> bool {
    let Ok((rest, parsed)) = x509_parser::parse_x509_certificate(&cert.raw_der) else { return false };
    if !rest.is_empty() || parsed.extensions().iter().any(|extension| extension.parsed_extension().error().is_some()) { return false; }
    if cert.version.is_none() || cert.signature_value.is_none() || time_value(cert.valid_from.tag, &cert.valid_from.value).is_none() ||
        time_value(cert.valid_to.tag, &cert.valid_to.value).is_none() || ca_status(&cert.extensions).is_none() { return false; }
    for encoded in [&cert.subject, &cert.issuer] {
        let Some(name) = parse_name(encoded) else { return false };
        if name.iter().flatten().any(|(_, value)| value.class() != x509_parser::der_parser::asn1_rs::Class::Universal ||
            value.header.constructed() || !matches!(value.tag().0, 3 | 12 | 18 | 19 | 20 | 22 | 28 | 30)) { return false; }
    }
    for field in [1, 2, 3, 4] {
        if field_value(cert, field).is_err() { return false; }
    }
    const ED_PREFIX: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
    let ed25519 = cert.spki_der.len() == ED_PREFIX.len() + 32 && cert.spki_der.starts_with(ED_PREFIX);
    let x25519 = standalone && crate::x25519_key::X25519Key::import_spki(&cert.spki_der)
        .is_ok_and(|key| key.is_some_and(|key| key.public_spki() == cert.spki_der));
    ed25519 || x25519 || p256_public(&cert.spki_der).is_some() || p384_public(&cert.spki_der).is_some() ||
        rsa_public(&cert.spki_der).is_some() || (standalone && pss_rsa_public(&cert.spki_der).is_some())
}

/// # Safety
/// `cert` is a live certificate handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_peer_eligible(cert: *const X509Handle) -> i32 {
    // SAFETY: caller supplies null or a live handle.
    let Some(cert) = (unsafe { super::shared(cert) }) else { return -1 };
    if !peer_eligible(cert) { return 0; }
    super::record_service("x509:eligible");
    1
}

fn check_ip(cert: &X509Handle, ip: &[u8]) -> Result<bool, ()> {
    if !matches!(ip.len(), 4 | 16) { return Err(()); }
    let mut extensions = cert.extensions.iter().filter(|extension| extension.oid == "2.5.29.17");
    let Some(extension) = extensions.next() else { return Ok(false) };
    if extensions.next().is_some() || subject_alt_name(&extension.value).is_none() { return Err(()); }
    let (rest, names) = x509_parser::extensions::SubjectAlternativeName::from_der(&extension.value).map_err(|_| ())?;
    if !rest.is_empty() { return Err(()); }
    Ok(names.general_names.iter().any(|name| matches!(name, GeneralName::IPAddress(value) if *value == ip)))
}

const ALWAYS_SUBJECT: u32 = 0x01;
const NO_WILDCARDS: u32 = 0x02;
const NO_PARTIAL: u32 = 0x04;
const MULTI_LABEL: u32 = 0x08;
const SINGLE_SUBDOMAIN: u32 = 0x10;
const NEVER_SUBJECT: u32 = 0x20;

fn equal_email(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let split = a.iter().zip(b).rposition(|(a, b)| *a == b'@' || *b == b'@').unwrap_or(0);
    if split == 0 { return a == b; }
    a[..split] == b[..split] && a[split..].eq_ignore_ascii_case(&b[split..]) && !a[split..].contains(&0)
}

// Mirrors OpenSSL's hostname wildcard grammar: one wildcard in the first
// label, at its edge, followed by at least two further labels.
fn wildcard_position(pattern: &[u8], flags: u32) -> Option<usize> {
    let mut star = None;
    let mut dots = 0;
    let mut start = true;
    let mut hyphen = false;
    let mut idna = false;
    for (i, &c) in pattern.iter().enumerate() {
        if c == b'*' {
            let end = i + 1 == pattern.len() || pattern[i + 1] == b'.';
            if star.is_some() || idna || dots != 0 || (!start && !end) ||
                (flags & NO_PARTIAL != 0 && (!start || !end)) { return None; }
            star = Some(i);
            start = false;
        } else if c.is_ascii_alphanumeric() {
            if start && pattern[i..].get(..4).is_some_and(|p| p.eq_ignore_ascii_case(b"xn--")) { idna = true; }
            hyphen = false;
            start = false;
        } else if c == b'.' {
            if start || hyphen { return None; }
            start = true;
            idna = false;
            dots += 1;
        } else if c == b'-' {
            if start { return None; }
            hyphen = true;
        } else { return None; }
    }
    if start || hyphen || dots < 2 { return None; }
    star
}

fn equal_host(pattern: &[u8], host: &[u8], flags: u32) -> bool {
    let dot = host.len() > 1 && host[0] == b'.';
    if dot {
        if pattern.len() < host.len() || pattern.contains(&0) { return false; }
        let prefix = &pattern[..pattern.len() - host.len()];
        return (flags & SINGLE_SUBDOMAIN == 0 || !prefix.contains(&b'.')) &&
            pattern[pattern.len() - host.len()..].eq_ignore_ascii_case(host);
    }
    let star = if flags & NO_WILDCARDS == 0 { wildcard_position(pattern, flags) } else { None };
    let Some(star) = star else { return !pattern.contains(&0) && pattern.eq_ignore_ascii_case(host) };
    let prefix = &pattern[..star];
    let suffix = &pattern[star + 1..];
    if host.len() < prefix.len() + suffix.len() || !host[..prefix.len()].eq_ignore_ascii_case(prefix) ||
        !host[host.len() - suffix.len()..].eq_ignore_ascii_case(suffix) { return false; }
    let wildcard = &host[prefix.len()..host.len() - suffix.len()];
    let full = prefix.is_empty() && suffix.first() == Some(&b'.');
    if full && wildcard.is_empty() { return false; }
    if !full && host.get(..4).is_some_and(|p| p.eq_ignore_ascii_case(b"xn--")) { return false; }
    if wildcard == b"*" { return true; }
    wildcard.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-' ||
        (full && flags & MULTI_LABEL != 0 && *c == b'.'))
}

fn matching_name<'a>(cert: &'a X509Handle, input: &[u8], flags: u32, email: bool) -> Result<Option<&'a [u8]>, ()> {
    let mut extensions = cert.extensions.iter().filter(|extension| extension.oid == "2.5.29.17");
    let mut present = false;
    if let Some(extension) = extensions.next() {
        if extensions.next().is_some() || subject_alt_name(&extension.value).is_none() { return Err(()); }
        let (rest, names) = x509_parser::extensions::SubjectAlternativeName::from_der(&extension.value).map_err(|_| ())?;
        if !rest.is_empty() { return Err(()); }
        for name in names.general_names {
            let value = match name {
                GeneralName::DNSName(value) if !email => value.as_bytes(),
                GeneralName::RFC822Name(value) if email => value.as_bytes(),
                GeneralName::OtherName(_, _) if email => return Err(()),
                _ => continue,
            };
            present = true;
            if !value.is_empty() && if email { equal_email(value, input) } else { equal_host(value, input, flags) } {
                return Ok(Some(value));
            }
        }
    }
    if flags & NEVER_SUBJECT != 0 || (present && flags & ALWAYS_SUBJECT == 0) { return Ok(None); }
    let entries = cert.subject_entries.get_or_init(|| name_entries(&cert.subject)).as_ref().ok_or(())?;
    let oid = if email { "1.2.840.113549.1.9.1" } else { "2.5.4.3" };
    for entry in entries.iter().filter(|entry| entry.oid == oid) {
        let value = entry.value.as_deref().ok_or(())?;
        if !value.is_empty() && if email { equal_email(value, input) } else { equal_host(value, input, flags) } {
            return Ok(Some(value));
        }
    }
    Ok(None)
}

fn check_email(cert: &X509Handle, email: &[u8], flags: u32) -> Result<bool, ()> {
    Ok(matching_name(cert, email, flags, true)?.is_some())
}

/// # Safety
/// `cert` is live and `email` is `len` readable bytes for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_check_email(cert: *const X509Handle, email: *const u8, len: usize, flags: u32) -> i32 {
    // SAFETY: caller supplies null or a live handle.
    let Some(cert) = (unsafe { super::shared(cert) }) else { return -1 };
    // SAFETY: the input is readable under the caller's contract.
    let Some(email) = (unsafe { super::input(email, len) }) else { return -1 };
    let Some(email) = checked_name_input(email) else { return -2 };
    let Ok(matched) = check_email(cert, email, flags) else { return -1 };
    super::record_service("x509:check-email");
    i32::from(matched)
}

fn checked_name_input(input: &[u8]) -> Option<&[u8]> {
    let input = if input.len() > 1 && input.last() == Some(&0) { &input[..input.len() - 1] } else { input };
    (!input.contains(&0)).then_some(input)
}

fn check_host<'a>(cert: &'a X509Handle, host: &[u8], flags: u32) -> Result<Option<&'a [u8]>, ()> {
    matching_name(cert, host, flags, false)
}

/// # Safety
/// `cert` is live, `host` is `len` readable bytes, and both output slots are
/// writable and do not alias the certificate or each other.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_check_host(cert: *const X509Handle, host: *const u8, len: usize, flags: u32, matched: *mut *const u8, matched_len: *mut usize) -> i32 {
    // SAFETY: caller supplies null or a live handle.
    let Some(cert) = (unsafe { super::shared(cert) }) else { return -1 };
    // SAFETY: the input is readable under the caller's contract.
    let Some(host) = (unsafe { super::input(host, len) }) else { return -1 };
    if matched.is_null() || matched_len.is_null() { return -1; }
    let Some(host) = checked_name_input(host) else { return -2 };
    let Ok(result) = check_host(cert, host, flags) else { return -1 };
    super::record_service("x509:check-host");
    if let Some(value) = result {
        // SAFETY: both slots are writable and do not alias the certificate.
        unsafe { *matched = value.as_ptr(); *matched_len = value.len(); }
        1
    } else { 0 }
}

/// # Safety
/// `cert` is live and `ip` is `len` readable bytes for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_check_ip(cert: *const X509Handle, ip: *const u8, len: usize) -> i32 {
    // SAFETY: caller supplies null or a live handle.
    let Some(cert) = (unsafe { super::shared(cert) }) else { return -1 };
    // SAFETY: the input is readable under the caller's contract.
    let Some(ip) = (unsafe { super::input(ip, len) }) else { return -1 };
    let Ok(matched) = check_ip(cert, ip) else { return -1 };
    super::record_service("x509:check-ip");
    i32::from(matched)
}

/// # Safety
/// `cert` is live and `bits` is writable and does not alias its owned memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_rsa_bits(cert: *const X509Handle, bits: *mut u32) -> i32 {
    // SAFETY: caller supplies null or a writable output slot.
    let Some(bits) = (unsafe { bits.as_mut() }) else { return -1 };
    *bits = 0;
    // SAFETY: caller supplies null or a live handle.
    let Some(cert) = (unsafe { super::shared(cert) }) else { return -1 };
    let Some(rsa) = cert.rsa_public.get_or_init(|| standalone_rsa_public(&cert.spki_der)) else { return 0 };
    *bits = rsa.bits;
    1
}

/// # Safety
/// `cert` is live and `version` is writable and does not alias its owned memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_version(cert: *const X509Handle, version: *mut i32) -> i32 {
    // SAFETY: caller supplies null or a writable output slot.
    let Some(version) = (unsafe { version.as_mut() }) else { return -1 };
    *version = 0;
    // SAFETY: caller supplies null or a live handle.
    let Some(cert) = (unsafe { super::shared(cert) }) else { return -1 };
    let Some(value) = cert.version else { return 0 };
    *version = value;
    super::record_service("x509:version");
    1
}

/// # Safety
/// `cert` is live and `seconds` is writable and does not alias its owned memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_time(cert: *const X509Handle, field: i32, seconds: *mut i64) -> i32 {
    // SAFETY: caller supplies null or a writable seconds slot.
    let Some(seconds) = (unsafe { seconds.as_mut() }) else { return -1 };
    *seconds = 0;
    // SAFETY: caller supplies null or a live handle.
    let Some(cert) = (unsafe { super::shared(cert) }) else { return -1 };
    let time = match field { 6 => &cert.valid_from, 7 => &cert.valid_to, _ => return -1 };
    super::record_service("x509:time");
    let Some((_, value)) = time_value(time.tag, &time.value) else { return 0 };
    *seconds = value;
    1
}

/// # Safety
/// `value` is live and `len` is writable and does not alias its owned memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_value_data(value: *const X509Value, len: *mut usize) -> *const u8 {
    // SAFETY: caller supplies null or a live handle.
    let Some(value) = (unsafe { super::shared(value) }) else { return std::ptr::null() };
    // SAFETY: caller supplies null or a writable length slot.
    let Some(len) = (unsafe { len.as_mut() }) else { return std::ptr::null() };
    *len = value.bytes.len();
    value.bytes.as_ptr()
}

/// # Safety
/// `value` is null or an unreleased handle returned by `gshim_x509_get`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gshim_x509_value_free(value: *mut X509Value) {
    // SAFETY: caller supplies null or an unreleased handle.
    unsafe { super::release(value) }
}

#[cfg(test)]
mod issuer_tests {
    use super::{certificate_envelope, gshim_x509_issued_by, gshim_x509_likely_issued_by, gshim_x509_new_trust, issuer_match};

    #[test]
    fn ffi_rejects_missing_certificates() {
        // SAFETY: null pointers are accepted and rejected at the FFI boundary.
        assert!(unsafe { gshim_x509_new_trust(std::ptr::null(), 0) }.is_null());
        // SAFETY: null certificate handles are accepted and rejected.
        assert_eq!(unsafe { gshim_x509_issued_by(std::ptr::null(), std::ptr::null()) }, -1);
        // SAFETY: null certificate handles are accepted and rejected.
        assert_eq!(unsafe { gshim_x509_likely_issued_by(std::ptr::null(), std::ptr::null()) }, -1);
    }

    #[test]
    fn matches_issuer_and_rejects_unrelated_certificates() {
        let chain = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/tls/crl/chain.pem"))
            .map(|pem| certificate_envelope(&pem.unwrap().contents).unwrap()).collect::<Vec<_>>();
        let root = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/tls/crl/ca.pem"))
            .next().unwrap().unwrap();
        let root = certificate_envelope(&root.contents).unwrap();
        assert_eq!(issuer_match(&chain[0], &chain[1], true), Some(true));
        assert_eq!(issuer_match(&chain[1], &root, true), Some(true));
        assert_eq!(issuer_match(&chain[0], &root, true), Some(false));
        assert_eq!(issuer_match(&root, &root, true), Some(true));
    }
    #[test]
    fn rsa_sha3_and_uncached_malformed_extensions_are_classified() {
        let pem = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/tls/crl/sha3-self.pem"))
            .next().unwrap().unwrap();
        let oid = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0e];
        for value in 0x0d..=0x10 {
            let mut der = pem.contents.clone();
            let offsets = der.windows(oid.len()).enumerate().filter_map(|(index, bytes)|
                (bytes == oid).then_some(index)).collect::<Vec<_>>();
            assert_eq!(offsets.len(), 2);
            for offset in offsets { der[offset + oid.len() - 1] = value; }
            let cert = certificate_envelope(&der).unwrap();
            assert_eq!(issuer_match(&cert, &cert, true), Some(true));
        }
        let chain = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/tls/crl/chain.pem"))
            .map(|pem| pem.unwrap().contents).collect::<Vec<_>>();
        let mut malformed = chain[0].clone();
        let authority = [0x06, 0x03, 0x55, 0x1d, 0x23];
        let offset = malformed.windows(authority.len()).position(|bytes| bytes == authority).unwrap();
        malformed[offset + authority.len() - 1] = 0x24;
        let subject = certificate_envelope(&malformed).unwrap();
        let issuer = certificate_envelope(&chain[1]).unwrap();
        assert_eq!(issuer_match(&subject, &issuer, true), Some(true));
        malformed[offset + authority.len() - 1] = 0x23;
        malformed[offset + authority.len() + 2] = 0x31;
        let subject = certificate_envelope(&malformed).unwrap();
        assert_eq!(issuer_match(&subject, &issuer, true), None);
    }

}
