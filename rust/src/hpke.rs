//! RFC 9180 DHKEM labeled extract and expand shared by supported curves.
use zeroize::Zeroizing;

pub(crate) fn extract_and_expand(
    kem_id: u16,
    dh: &[u8],
    ciphertext: &[u8],
    recipient: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let length: usize = match kem_id {
        0x0010 | 0x0020 => 32,
        0x0011 => 48,
        _ => return None,
    };
    let mut ikm = Zeroizing::new(Vec::from(&b"HPKE-v1KEM"[..]));
    ikm.extend_from_slice(&kem_id.to_be_bytes());
    ikm.extend_from_slice(b"eae_prk");
    ikm.extend_from_slice(dh);
    let mut info = Vec::from((length as u16).to_be_bytes());
    info.extend_from_slice(b"HPKE-v1KEM");
    info.extend_from_slice(&kem_id.to_be_bytes());
    info.extend_from_slice(b"shared_secret");
    info.extend_from_slice(ciphertext);
    info.extend_from_slice(recipient);
    let mut output = Zeroizing::new(vec![0; length]);
    match kem_id {
        0x0010 | 0x0020 => hkdf::Hkdf::<sha2::Sha256>::new(None, &ikm)
            .expand(&info, &mut output)
            .ok()?,
        0x0011 => hkdf::Hkdf::<sha2::Sha384>::new(None, &ikm)
            .expand(&info, &mut output)
            .ok()?,
        _ => return None,
    }
    Some(output)
}
