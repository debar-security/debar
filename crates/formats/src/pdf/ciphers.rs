use aes::{Aes128, Aes256};
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use debar_matching::{SetupWork, WorkMeter};
use debar_platform::input::InputError;
use md5::{Digest as _, Md5};
use rc4::{KeyInit as _, Rc4, StreamCipher as _};

use crate::pulled::Pull;

const AES_BLOCK_BYTES: usize = 16;
const SHORTEST_DECIPHERED_AES_BYTES: u64 = 32;
const AES_OBJECT_KEY_SALT: &[u8] = b"sAlT";
const OBJECT_KEY_BYTES_BEYOND_THE_FILE_KEY: usize = 5;
const MOST_OBJECT_KEY_BYTES: usize = 16;
const AES_128_KEY_BYTES: usize = 16;
const AES_256_KEY_BYTES: usize = 32;
const CIPHERED_BYTES_CHARGED_TOGETHER: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Identity,
    Rc4,
    AesWithAnObjectKey,
    AesWithTheFileKey,
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decryption {
    pub file_key: Vec<u8>,
    pub streams: Method,
    pub strings: Method,
    pub embedded_files: Method,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deciphering {
    Copied,
    Refused,
    Deciphered(Cipher),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cipher {
    kind: CipherKind,
    key: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CipherKind {
    Rc4,
    AesCbc,
}

impl Decryption {
    pub fn of_a_stream(&self, object_id: u32, an_embedded_file: bool) -> Deciphering {
        let method = if an_embedded_file {
            self.embedded_files
        } else {
            self.streams
        };
        self.deciphering(method, object_id)
    }

    pub fn of_a_string(&self, object_id: u32) -> Deciphering {
        self.deciphering(self.strings, object_id)
    }

    fn deciphering(&self, method: Method, object_id: u32) -> Deciphering {
        match method {
            Method::Identity => Deciphering::Copied,
            Method::Refused => Deciphering::Refused,
            Method::Rc4 => Deciphering::Deciphered(Cipher {
                kind: CipherKind::Rc4,
                key: object_key(&self.file_key, object_id, false),
            }),
            Method::AesWithAnObjectKey => Deciphering::Deciphered(Cipher {
                kind: CipherKind::AesCbc,
                key: object_key(&self.file_key, object_id, true),
            }),
            Method::AesWithTheFileKey => Deciphering::Deciphered(Cipher {
                kind: CipherKind::AesCbc,
                key: self.file_key.clone(),
            }),
        }
    }
}

fn object_key(file_key: &[u8], object_id: u32, salted_for_aes: bool) -> Vec<u8> {
    let [generation, number_low, number_middle, number_high] = object_id.to_le_bytes();
    let mut digest = Md5::new();
    digest.update(file_key);
    digest.update([number_low, number_middle, number_high, generation, 0]);
    if salted_for_aes {
        digest.update(AES_OBJECT_KEY_SALT);
    }
    let length = file_key
        .len()
        .saturating_add(OBJECT_KEY_BYTES_BEYOND_THE_FILE_KEY)
        .min(MOST_OBJECT_KEY_BYTES);
    digest.finalize().get(..length).unwrap_or_default().to_vec()
}

impl Cipher {
    pub fn started(&self) -> Deciphered {
        match self.kind {
            CipherKind::Rc4 => Deciphered::Rc4(Rc4::new_from_slice(&self.key).ok().map(Box::new)),
            CipherKind::AesCbc => Deciphered::Aes(Box::new(AesStream {
                key: self.key.clone(),
                received: 0,
                held: Vec::new(),
                chain: None,
            })),
        }
    }

    pub fn deciphered_whole(&self, input: &[u8]) -> Vec<u8> {
        let mut output = Vec::with_capacity(input.len());
        let mut deciphered = self.started();
        deciphered.update(input, &mut output);
        deciphered.finish(&mut output);
        output
    }
}

pub enum Deciphered {
    Rc4(Option<Box<Rc4>>),
    Aes(Box<AesStream>),
}

pub struct AesStream {
    key: Vec<u8>,
    received: u64,
    held: Vec<u8>,
    chain: Option<AesChain>,
}

enum AesChain {
    Aes128(cbc::Decryptor<Aes128>),
    Aes256(cbc::Decryptor<Aes256>),
    Unkeyed,
}

impl AesChain {
    fn keyed(key: &[u8], iv: &[u8]) -> Self {
        let chain = match key.len() {
            AES_128_KEY_BYTES => {
                cbc::Decryptor::<Aes128>::new_from_slices(key, iv).map(Self::Aes128)
            }
            AES_256_KEY_BYTES => {
                cbc::Decryptor::<Aes256>::new_from_slices(key, iv).map(Self::Aes256)
            }
            _ => return Self::Unkeyed,
        };
        chain.unwrap_or(Self::Unkeyed)
    }

    fn deciphered_block(&mut self, block: &[u8], into: &mut Vec<u8>) {
        let Ok(mut block) = aes::Block::try_from(block) else {
            return;
        };
        match self {
            Self::Aes128(chain) => chain.decrypt_block(&mut block),
            Self::Aes256(chain) => chain.decrypt_block(&mut block),
            Self::Unkeyed => block.fill(0),
        }
        into.extend_from_slice(&block);
    }
}

impl Deciphered {
    pub fn update(&mut self, input: &[u8], output: &mut Vec<u8>) {
        match self {
            Self::Rc4(cipher) => {
                let held = output.len();
                output.extend_from_slice(input);
                if let (Some(cipher), Some(fresh)) = (cipher.as_mut(), output.get_mut(held..)) {
                    cipher.apply_keystream(fresh);
                }
            }
            Self::Aes(stream) => stream.update(input, output),
        }
    }

    pub fn finish(self, output: &mut Vec<u8>) {
        match self {
            Self::Rc4(_) => {}
            Self::Aes(stream) => stream.finish(output),
        }
    }
}

impl AesStream {
    fn update(&mut self, input: &[u8], output: &mut Vec<u8>) {
        self.received = self
            .received
            .saturating_add(u64::try_from(input.len()).unwrap_or(u64::MAX));
        self.held.extend_from_slice(input);
        if self.chain.is_none() {
            if self.held.len() < AES_BLOCK_BYTES {
                return;
            }
            let iv: Vec<u8> = self.held.drain(..AES_BLOCK_BYTES).collect();
            self.chain = Some(AesChain::keyed(&self.key, &iv));
        }
        let Some(chain) = self.chain.as_mut() else {
            return;
        };
        let mut deciphered_up_to = 0usize;
        while self.held.len().saturating_sub(deciphered_up_to) >= 2 * AES_BLOCK_BYTES {
            let end = deciphered_up_to.saturating_add(AES_BLOCK_BYTES);
            chain.deciphered_block(
                self.held.get(deciphered_up_to..end).unwrap_or_default(),
                output,
            );
            deciphered_up_to = end;
        }
        self.held.drain(..deciphered_up_to);
    }

    fn finish(mut self, output: &mut Vec<u8>) {
        if self.received < SHORTEST_DECIPHERED_AES_BYTES {
            let zeros = usize::try_from(self.received).unwrap_or(0);
            output.resize(output.len().saturating_add(zeros), 0);
            return;
        }
        let Some(chain) = self.chain.as_mut() else {
            return;
        };
        let mut last = Vec::with_capacity(AES_BLOCK_BYTES);
        chain.deciphered_block(
            self.held.get(..AES_BLOCK_BYTES).unwrap_or_default(),
            &mut last,
        );
        let kept = last.len().saturating_sub(padding_removed(&last));
        output.extend_from_slice(last.get(..kept).unwrap_or_default());
    }
}

fn padding_removed(last_block: &[u8]) -> usize {
    let Some(&pad) = last_block.last() else {
        return 0;
    };
    let pad = usize::from(pad);
    if pad == 0 || pad > AES_BLOCK_BYTES {
        return 0;
    }
    let checked_from = AES_BLOCK_BYTES.saturating_sub(pad).saturating_add(1);
    let checked_to = AES_BLOCK_BYTES.saturating_sub(1);
    let all_equal_the_pad = last_block
        .get(checked_from..checked_to)
        .unwrap_or_default()
        .iter()
        .all(|byte| usize::from(*byte) == pad);
    if all_equal_the_pad { pad } else { 0 }
}

pub fn charged_for_deciphering(work: &WorkMeter, bytes: usize) -> Result<(), InputError> {
    let mut left = bytes;
    while left > 0 {
        let charged = left.min(CIPHERED_BYTES_CHARGED_TOGETHER);
        work.charge_setup_within_the_budget(SetupWork::Ciphered {
            bytes: u64::try_from(charged).unwrap_or(u64::MAX),
        })?;
        left = left.saturating_sub(charged);
    }
    Ok(())
}

impl Cipher {
    pub fn deciphered_whole_charged(
        &self,
        input: &[u8],
        work: &WorkMeter,
    ) -> Result<Vec<u8>, InputError> {
        work.charge_setup_within_the_budget(SetupWork::CipherKeyed)?;
        charged_for_deciphering(work, input.len())?;
        Ok(self.deciphered_whole(input))
    }
}

pub struct DecipheredSource<'a> {
    upstream: Box<dyn Pull + 'a>,
    cipher: Cipher,
    deciphered: Option<Deciphered>,
    finished: bool,
    work: WorkMeter,
    fresh: Vec<u8>,
}

impl<'a> DecipheredSource<'a> {
    pub fn new(upstream: Box<dyn Pull + 'a>, cipher: &Cipher, work: WorkMeter) -> Self {
        Self {
            upstream,
            cipher: cipher.clone(),
            deciphered: None,
            finished: false,
            work,
            fresh: Vec::new(),
        }
    }
}

impl Pull for DecipheredSource<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        if self.finished {
            return Ok(false);
        }
        if self.deciphered.is_none() {
            self.work
                .charge_setup_within_the_budget(SetupWork::CipherKeyed)?;
            self.deciphered = Some(self.cipher.started());
        }
        let Some(deciphered) = self.deciphered.as_mut() else {
            return Ok(false);
        };
        self.fresh.clear();
        if self.upstream.pull(&mut self.fresh)? {
            charged_for_deciphering(&self.work, self.fresh.len())?;
            deciphered.update(&self.fresh, into);
            return Ok(true);
        }
        if let Some(deciphered) = self.deciphered.take() {
            deciphered.finish(into);
        }
        self.finished = true;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use aes::Aes128;
    use cbc::cipher::{BlockModeEncrypt, KeyIvInit};

    use super::*;

    const KEY: [u8; 16] = *b"sixteen byte key";
    const IV: [u8; 16] = *b"an initial value";

    fn aes_cipher() -> Cipher {
        Cipher {
            kind: CipherKind::AesCbc,
            key: KEY.to_vec(),
        }
    }

    fn enciphered(plain_blocks: &[u8]) -> Vec<u8> {
        assert_eq!(plain_blocks.len() % 16, 0);
        let mut chain = cbc::Encryptor::<Aes128>::new_from_slices(&KEY, &IV).unwrap();
        let mut output = IV.to_vec();
        for block in plain_blocks.chunks(16) {
            let mut block = aes::Block::try_from(block).unwrap();
            chain.encrypt_block(&mut block);
            output.extend_from_slice(&block);
        }
        output
    }

    fn in_pieces(cipher: &Cipher, input: &[u8], piece: usize) -> Vec<u8> {
        let mut output = Vec::new();
        let mut deciphered = cipher.started();
        for part in input.chunks(piece) {
            deciphered.update(part, &mut output);
        }
        deciphered.finish(&mut output);
        output
    }

    #[test]
    fn a_whole_padding_block_is_removed() {
        let plain = [b"sixteen bytes!!!".as_slice(), &[16; 16]].concat();
        assert_eq!(
            aes_cipher().deciphered_whole(&enciphered(&plain)),
            b"sixteen bytes!!!"
        );
    }

    #[test]
    fn the_first_padding_byte_is_never_checked() {
        let plain = *b"0123456789abcZX\x03";
        let mut plain = plain.to_vec();
        plain[14] = 3;
        assert_eq!(
            aes_cipher().deciphered_whole(&enciphered(&plain)),
            b"0123456789abc"
        );
    }

    #[test]
    fn a_padding_with_a_mismatched_byte_keeps_every_block() {
        let plain = *b"0123456789abcd\x01\x03";
        assert_eq!(aes_cipher().deciphered_whole(&enciphered(&plain)), plain);
    }

    #[test]
    fn a_pad_of_zero_or_over_sixteen_removes_nothing() {
        for last in [0u8, 17] {
            let mut plain = *b"0123456789abcdef";
            plain[15] = last;
            assert_eq!(aes_cipher().deciphered_whole(&enciphered(&plain)), plain);
        }
    }

    #[test]
    fn input_shorter_than_an_iv_and_a_block_deciphers_to_as_many_zero_bytes() {
        let input = enciphered(b"0123456789abcdef");
        assert_eq!(aes_cipher().deciphered_whole(&input[..31]), [0u8; 31]);
    }

    #[test]
    fn bytes_past_the_last_whole_block_are_dropped() {
        let plain = [b"0123456789abcdef".as_slice(), &[16; 16]].concat();
        let mut input = enciphered(&plain);
        input.extend_from_slice(b"tail");
        assert_eq!(aes_cipher().deciphered_whole(&input), b"0123456789abcdef");
    }

    #[test]
    fn deciphering_in_pieces_gives_what_deciphering_whole_gives() {
        let plain: Vec<u8> = (0..=255u8).chain([1u8; 15]).chain([1u8]).collect();
        let input = enciphered(&plain);
        let whole = aes_cipher().deciphered_whole(&input);
        for piece in [1, 7, 16, 17, 100] {
            assert_eq!(in_pieces(&aes_cipher(), &input, piece), whole);
        }
        let rc4 = Cipher {
            kind: CipherKind::Rc4,
            key: KEY[..5].to_vec(),
        };
        let whole = rc4.deciphered_whole(&input);
        assert_eq!(rc4.deciphered_whole(&whole), input);
        for piece in [1, 3, 64] {
            assert_eq!(in_pieces(&rc4, &input, piece), whole);
        }
    }

    #[test]
    fn an_object_key_is_the_file_key_and_the_object_number_and_generation_hashed() {
        let file_key = [1u8, 2, 3, 4, 5];
        let object_id = (0x0a_0b0c_u32 << 8) | 7;
        let mut expected = Md5::new();
        expected.update([1, 2, 3, 4, 5, 0x0c, 0x0b, 0x0a, 7, 0]);
        assert_eq!(
            object_key(&file_key, object_id, false),
            expected.finalize()[..10].to_vec()
        );
        let mut salted = Md5::new();
        salted.update([1, 2, 3, 4, 5, 0x0c, 0x0b, 0x0a, 7, 0]);
        salted.update(b"sAlT");
        assert_eq!(
            object_key(&file_key, object_id, true),
            salted.finalize()[..10].to_vec()
        );
        assert_eq!(object_key(&[9u8; 32], object_id, true).len(), 16);
    }
}
