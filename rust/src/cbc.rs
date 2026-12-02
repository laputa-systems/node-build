use aes::cipher::{Array, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use aes::{Aes128, Aes192, Aes256};
use subtle::{ConstantTimeEq, ConstantTimeLess};
use zeroize::Zeroize;

enum Cipher {
    Enc128(cbc::Encryptor<Aes128>),
    Enc192(cbc::Encryptor<Aes192>),
    Enc256(cbc::Encryptor<Aes256>),
    Dec128(cbc::Decryptor<Aes128>),
    Dec192(cbc::Decryptor<Aes192>),
    Dec256(cbc::Decryptor<Aes256>),
}

impl Cipher {
    fn block(&mut self, bytes: &mut [u8; 16]) {
        let mut block = Array::from(*bytes);
        match self {
            Self::Enc128(c) => c.encrypt_block(&mut block),
            Self::Enc192(c) => c.encrypt_block(&mut block),
            Self::Enc256(c) => c.encrypt_block(&mut block),
            Self::Dec128(c) => c.decrypt_block(&mut block),
            Self::Dec192(c) => c.decrypt_block(&mut block),
            Self::Dec256(c) => c.decrypt_block(&mut block),
        }
        bytes.copy_from_slice(&block);
        block.zeroize();
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FinalError { Length, Padding, Finished }

pub struct Cbc {
    cipher: Cipher,
    encrypt: bool,
    padding: bool,
    pending: Vec<u8>,
    finished: bool,
}

impl Drop for Cbc {
    fn drop(&mut self) { self.pending.zeroize(); }
}

impl Cbc {
    pub(crate) fn new(encrypt: bool, key: &[u8], iv: &[u8]) -> Option<Self> {
        let cipher = match (encrypt, key.len()) {
            (true, 16) => Cipher::Enc128(cbc::Encryptor::new_from_slices(key, iv).ok()?),
            (true, 24) => Cipher::Enc192(cbc::Encryptor::new_from_slices(key, iv).ok()?),
            (true, 32) => Cipher::Enc256(cbc::Encryptor::new_from_slices(key, iv).ok()?),
            (false, 16) => Cipher::Dec128(cbc::Decryptor::new_from_slices(key, iv).ok()?),
            (false, 24) => Cipher::Dec192(cbc::Decryptor::new_from_slices(key, iv).ok()?),
            (false, 32) => Cipher::Dec256(cbc::Decryptor::new_from_slices(key, iv).ok()?),
            _ => return None,
        };
        Some(Self { cipher, encrypt, padding: true, pending: Vec::new(), finished: false })
    }

    pub(crate) fn set_padding(&mut self, padding: bool) -> bool {
        if self.finished { return false; }
        self.padding = padding;
        true
    }

    pub(crate) fn update(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        if self.finished { return None; }
        let mut remaining = data;
        let mut output = Vec::with_capacity(data.len().saturating_add(16));
        loop {
            let take = remaining.len().min(32 - self.pending.len());
            self.pending.extend_from_slice(&remaining[..take]);
            remaining = &remaining[take..];
            let blocks = self.pending.len() / 16;
            let blocks = if !self.encrypt && self.padding && self.pending.len() % 16 == 0 {
                blocks.saturating_sub(1)
            } else { blocks };
            let processed = blocks * 16;
            for chunk in self.pending[..processed].as_chunks::<16>().0 {
                let mut block = *chunk;
                self.cipher.block(&mut block);
                output.extend_from_slice(&block);
                block.zeroize();
            }
            self.pending.drain(..processed);
            if remaining.is_empty() { break; }
        }
        Some(output)
    }

    pub(crate) fn finish(&mut self) -> Result<Vec<u8>, FinalError> {
        if self.finished { return Err(FinalError::Finished); }
        self.finished = true;
        if !self.padding {
            if self.pending.is_empty() { return Ok(Vec::new()); }
            if self.pending.len() != 16 { return Err(FinalError::Length); }
            let mut block: [u8; 16] = self.pending.as_slice().try_into().map_err(|_| FinalError::Length)?;
            self.cipher.block(&mut block);
            let output = block.to_vec();
            block.zeroize();
            return Ok(output);
        }
        if self.encrypt {
            if self.pending.len() >= 16 { return Err(FinalError::Length); }
            let count = 16 - self.pending.len();
            let mut block = [count as u8; 16];
            block[..self.pending.len()].copy_from_slice(&self.pending);
            self.cipher.block(&mut block);
            let output = block.to_vec();
            block.zeroize();
            Ok(output)
        } else {
            if self.pending.len() != 16 { return Err(FinalError::Length); }
            let mut block: [u8; 16] = self.pending.as_slice().try_into().map_err(|_| FinalError::Length)?;
            self.cipher.block(&mut block);
            let count = block[15];
            let mut valid = 0u8.ct_lt(&count) & count.ct_lt(&17);
            for (index, byte) in block.iter().rev().enumerate() {
                let selected = (index as u8).ct_lt(&count);
                valid &= !selected | byte.ct_eq(&count);
            }
            if !bool::from(valid) {
                block.zeroize();
                return Err(FinalError::Padding);
            }
            let output = block[..16 - count as usize].to_vec();
            block.zeroize();
            Ok(output)
        }
    }
}
