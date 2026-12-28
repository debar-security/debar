use aes::{Aes128, Aes256};
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use debar_matching::{CipherWork, SetupWork, WorkMeter};
use debar_platform::input::InputError;
use md5::{Digest as _, Md5};
use rc4::{KeyInit as _, Rc4, StreamCipher as _};

use crate::pdf::encryption_settings::Methods;
use crate::pdf::filters::{Decoder, EndOfTheData, MOST_OUTPUT_PER_STEP, StageOutcome};
use crate::pulled::{Pull, SOURCE_READ_BYTES};

const AES_BLOCK_BYTES: usize = 16;
const SHORTEST_DECIPHERED_AES_BYTES: u64 = 32;
const AES_OBJECT_KEY_SALT: &[u8] = b"sAlT";
const OBJECT_KEY_BYTES_BEYOND_THE_FILE_KEY: usize = 5;
const MOST_OBJECT_KEY_BYTES: usize = 16;
const AES_128_KEY_BYTES: usize = 16;
const AES_256_KEY_BYTES: usize = 32;
const CIPHERED_BYTES_CHARGED_TOGETHER: usize = 64 * 1024;
const HELD_BACK_BYTES: usize = 2 * AES_BLOCK_BYTES;
pub const DECIPHERING_HELD_BYTES: usize = 2 * 1024;

const _: () = assert!(
    size_of::<DecipheredSource<'_>>() + size_of::<Rc4>() + size_of::<AesStream>() + HELD_BACK_BYTES
        <= DECIPHERING_HELD_BYTES
);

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
    pub methods: Methods,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deciphering {
    Copied,
    Refused,
    Deciphered(Cipher),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cipher {
    kind: CipherKind,
    applied: Applied,
    key: CipherKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Applied {
    BeforeEveryFilter,
    WhereEachCryptFilterStands,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CipherKey {
    bytes: [u8; AES_256_KEY_BYTES],
    length: usize,
}

impl CipherKey {
    fn of(key: &[u8]) -> Self {
        let mut bytes = [0; AES_256_KEY_BYTES];
        for (held, given) in bytes.iter_mut().zip(key) {
            *held = *given;
        }
        Self {
            bytes,
            length: key.len().min(AES_256_KEY_BYTES),
        }
    }

    fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CipherKind {
    Rc4,
    AesCbc,
}

impl Decryption {
    pub fn of_a_stream(&self, object_id: u32, an_embedded_file: bool) -> Deciphering {
        let method = if an_embedded_file {
            self.methods.embedded_files
        } else {
            self.methods.streams
        };
        self.deciphering(method, object_id)
    }

    pub fn of_a_string(&self, object_id: u32) -> Deciphering {
        self.deciphering(self.methods.strings, object_id)
    }

    pub fn deciphering(&self, method: Method, object_id: u32) -> Deciphering {
        match method {
            Method::Identity => Deciphering::Copied,
            Method::Refused => Deciphering::Refused,
            Method::Rc4 => Deciphering::Deciphered(Cipher {
                kind: CipherKind::Rc4,
                applied: Applied::BeforeEveryFilter,
                key: CipherKey::of(&object_key(&self.file_key, object_id, false)),
            }),
            Method::AesWithAnObjectKey => Deciphering::Deciphered(Cipher {
                kind: CipherKind::AesCbc,
                applied: Applied::BeforeEveryFilter,
                key: CipherKey::of(&object_key(&self.file_key, object_id, true)),
            }),
            Method::AesWithTheFileKey => Deciphering::Deciphered(Cipher {
                kind: CipherKind::AesCbc,
                applied: Applied::BeforeEveryFilter,
                key: CipherKey::of(&self.file_key),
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
    pub const fn applied_where_each_crypt_filter_stands(self) -> Self {
        Self {
            applied: Applied::WhereEachCryptFilterStands,
            ..self
        }
    }

    pub fn is_applied_where_each_crypt_filter_stands(&self) -> bool {
        self.applied == Applied::WhereEachCryptFilterStands
    }

    pub fn started(&self) -> Deciphered {
        match self.kind {
            CipherKind::Rc4 => {
                Deciphered::Rc4(Rc4::new_from_slice(self.key.as_slice()).ok().map(Box::new))
            }
            CipherKind::AesCbc => Deciphered::Aes(Box::new(AesStream {
                key: self.key,
                received: 0,
                held_back: [0; HELD_BACK_BYTES],
                held_back_length: 0,
                chain: None,
            })),
        }
    }
}

pub enum Deciphered {
    Rc4(Option<Box<Rc4>>),
    Aes(Box<AesStream>),
}

pub struct AesStream {
    key: CipherKey,
    received: u64,
    held_back: [u8; HELD_BACK_BYTES],
    held_back_length: usize,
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

    fn decipher(&mut self, bytes: &mut [u8]) {
        for block in bytes.as_chunks_mut::<AES_BLOCK_BYTES>().0 {
            let block: &mut aes::Block = block.into();
            match self {
                Self::Aes128(chain) => chain.decrypt_block(block),
                Self::Aes256(chain) => chain.decrypt_block(block),
                Self::Unkeyed => block.fill(0),
            }
        }
    }
}

impl Deciphered {
    fn give_back_what_was_held(&self, into: &mut Vec<u8>) {
        if let Self::Aes(stream) = self {
            into.extend_from_slice(stream.held_back());
        }
    }

    fn decipher_from(&mut self, from: usize, into: &mut Vec<u8>) {
        match self {
            Self::Rc4(cipher) => {
                if let (Some(cipher), Some(fresh)) = (cipher.as_mut(), into.get_mut(from..)) {
                    cipher.apply_keystream(fresh);
                }
            }
            Self::Aes(stream) => stream.decipher_from(from, into),
        }
    }

    fn finish(self, into: &mut Vec<u8>) {
        match self {
            Self::Rc4(_) => {}
            Self::Aes(stream) => stream.finish(into),
        }
    }
}

impl AesStream {
    fn held_back(&self) -> &[u8] {
        self.held_back
            .get(..self.held_back_length)
            .unwrap_or_default()
    }

    fn decipher_from(&mut self, from: usize, into: &mut Vec<u8>) {
        let given = into.len().saturating_sub(from);
        let fresh = given.saturating_sub(self.held_back_length);
        self.received = self
            .received
            .saturating_add(u64::try_from(fresh).unwrap_or(u64::MAX));
        if self.chain.is_none() && given >= AES_BLOCK_BYTES {
            let after_the_initial_vector = from.saturating_add(AES_BLOCK_BYTES);
            self.chain = into
                .get(from..after_the_initial_vector)
                .map(|initial_vector| AesChain::keyed(self.key.as_slice(), initial_vector));
            into.drain(from..after_the_initial_vector);
        }
        let left = into.len().saturating_sub(from);
        let deciphered = match self.chain.as_mut() {
            None => 0,
            Some(chain) => {
                let deciphered = left
                    .checked_div(AES_BLOCK_BYTES)
                    .unwrap_or(0)
                    .saturating_sub(1)
                    .saturating_mul(AES_BLOCK_BYTES);
                if let Some(blocks) = into.get_mut(from..from.saturating_add(deciphered)) {
                    chain.decipher(blocks);
                }
                deciphered
            }
        };
        let held_back_from = from.saturating_add(deciphered);
        let held_back = into.get(held_back_from..).unwrap_or_default();
        for (held, byte) in self.held_back.iter_mut().zip(held_back) {
            *held = *byte;
        }
        self.held_back_length = held_back.len();
        into.truncate(held_back_from);
    }

    fn finish(mut self, into: &mut Vec<u8>) {
        if self.received < SHORTEST_DECIPHERED_AES_BYTES {
            let zeros = usize::try_from(self.received).unwrap_or(0);
            into.resize(into.len().saturating_add(zeros), 0);
            return;
        }
        let (Some(chain), Some(last)) = (
            self.chain.as_mut(),
            self.held_back.get_mut(..AES_BLOCK_BYTES),
        ) else {
            return;
        };
        chain.decipher(last);
        let kept = last.len().saturating_sub(padding_removed(last));
        into.extend_from_slice(last.get(..kept).unwrap_or_default());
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

fn charged_for_deciphering(work: &WorkMeter, bytes: usize) -> Result<(), InputError> {
    let mut left = bytes;
    while left > 0 {
        let charged = left.min(CIPHERED_BYTES_CHARGED_TOGETHER);
        work.charge_setup_within_the_budget(SetupWork::Cipher(CipherWork::Ciphered {
            bytes: u64::try_from(charged).unwrap_or(u64::MAX),
        }))?;
        left = left.saturating_sub(charged);
    }
    Ok(())
}

pub struct DecipheredSource<'a> {
    upstream: Box<dyn Pull + 'a>,
    cipher: Cipher,
    deciphered: Option<Deciphered>,
    finished: bool,
    work: WorkMeter,
}

impl<'a> DecipheredSource<'a> {
    pub fn new(upstream: Box<dyn Pull + 'a>, cipher: &Cipher, work: WorkMeter) -> Self {
        Self {
            upstream,
            cipher: *cipher,
            deciphered: None,
            finished: false,
            work,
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
                .charge_setup_within_the_budget(SetupWork::Cipher(CipherWork::Keyed))?;
            self.deciphered = Some(self.cipher.started());
        }
        let Some(deciphered) = self.deciphered.as_mut() else {
            return Ok(false);
        };
        let from = into.len();
        into.reserve_exact(
            usize::try_from(SOURCE_READ_BYTES)
                .unwrap_or(0)
                .saturating_add(HELD_BACK_BYTES),
        );
        deciphered.give_back_what_was_held(into);
        let fresh_from = into.len();
        if self.upstream.pull(into)? {
            charged_for_deciphering(&self.work, into.len().saturating_sub(fresh_from))?;
            deciphered.decipher_from(from, into);
            return Ok(true);
        }
        into.truncate(from);
        if let Some(deciphered) = self.deciphered.take() {
            deciphered.finish(into);
        }
        self.finished = true;
        Ok(true)
    }
}

pub struct CryptFilter {
    cipher: Cipher,
    deciphered: Option<Deciphered>,
    finished: bool,
    work: WorkMeter,
}

impl CryptFilter {
    pub fn undoing(cipher: Cipher, work: &WorkMeter) -> Self {
        Self {
            cipher,
            deciphered: None,
            finished: false,
            work: work.clone(),
        }
    }
}

impl Decoder for CryptFilter {
    fn decode(
        &mut self,
        input: &[u8],
        last: bool,
        output: &mut Vec<u8>,
    ) -> Result<usize, InputError> {
        let mut deciphered = if let Some(deciphered) = self.deciphered.take() {
            deciphered
        } else {
            self.work
                .charge_setup_within_the_budget(SetupWork::Cipher(CipherWork::Keyed))?;
            self.cipher.started()
        };
        let fresh = input.get(..MOST_OUTPUT_PER_STEP).unwrap_or(input);
        let from = output.len();
        if !fresh.is_empty() {
            charged_for_deciphering(&self.work, fresh.len())?;
            deciphered.give_back_what_was_held(output);
            output.extend_from_slice(fresh);
            deciphered.decipher_from(from, output);
        }
        self.finished = last && fresh.len() == input.len();
        if self.finished {
            deciphered.finish(output);
        } else {
            self.deciphered = Some(deciphered);
        }
        Ok(fresh.len())
    }

    fn finished(&self) -> Option<StageOutcome> {
        self.finished.then_some(StageOutcome::Decoded)
    }

    fn ends(&self) -> EndOfTheData {
        EndOfTheData::WhereTheInputEnds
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
            applied: Applied::BeforeEveryFilter,
            key: CipherKey::of(&KEY),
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

    struct Pieces(Vec<Vec<u8>>);

    impl Pull for Pieces {
        fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
            let piece = self.0.pop();
            into.extend_from_slice(piece.as_deref().unwrap_or_default());
            Ok(piece.is_some())
        }
    }

    fn in_pieces(cipher: &Cipher, input: &[u8], piece: usize) -> Vec<u8> {
        let mut pieces: Vec<Vec<u8>> = input.chunks(piece).map(<[u8]>::to_vec).collect();
        pieces.reverse();
        let mut source =
            DecipheredSource::new(Box::new(Pieces(pieces)), cipher, WorkMeter::unlimited());
        let mut output = b"given before".to_vec();
        while source.pull(&mut output).unwrap() {}
        assert!(output.starts_with(b"given before"));
        output.split_off(12)
    }

    fn whole(cipher: &Cipher, input: &[u8]) -> Vec<u8> {
        in_pieces(cipher, input, input.len())
    }

    #[test]
    fn a_whole_padding_block_is_removed() {
        let plain = [b"sixteen bytes!!!".as_slice(), &[16; 16]].concat();
        assert_eq!(
            whole(&aes_cipher(), &enciphered(&plain)),
            b"sixteen bytes!!!"
        );
    }

    #[test]
    fn the_first_padding_byte_is_never_checked() {
        let plain = *b"0123456789abcZX\x03";
        let mut plain = plain.to_vec();
        plain[14] = 3;
        assert_eq!(whole(&aes_cipher(), &enciphered(&plain)), b"0123456789abc");
    }

    #[test]
    fn a_padding_with_a_mismatched_byte_keeps_every_block() {
        let plain = *b"0123456789abcd\x01\x03";
        assert_eq!(whole(&aes_cipher(), &enciphered(&plain)), plain);
    }

    #[test]
    fn a_pad_of_zero_or_over_sixteen_removes_nothing() {
        for last in [0u8, 17] {
            let mut plain = *b"0123456789abcdef";
            plain[15] = last;
            assert_eq!(whole(&aes_cipher(), &enciphered(&plain)), plain);
        }
    }

    #[test]
    fn input_shorter_than_an_iv_and_a_block_deciphers_to_as_many_zero_bytes() {
        let input = enciphered(b"0123456789abcdef");
        assert_eq!(whole(&aes_cipher(), &input[..31]), [0u8; 31]);
    }

    #[test]
    fn bytes_past_the_last_whole_block_are_dropped() {
        let plain = [b"0123456789abcdef".as_slice(), &[16; 16]].concat();
        let mut input = enciphered(&plain);
        input.extend_from_slice(b"tail");
        assert_eq!(whole(&aes_cipher(), &input), b"0123456789abcdef");
    }

    #[test]
    fn deciphering_in_pieces_gives_what_deciphering_whole_gives() {
        let plain: Vec<u8> = (0..=255u8).chain([1u8; 15]).chain([1u8]).collect();
        let input = enciphered(&plain);
        let expected = whole(&aes_cipher(), &input);
        for piece in [1, 7, 16, 17, 100] {
            assert_eq!(in_pieces(&aes_cipher(), &input, piece), expected);
        }
        let rc4 = Cipher {
            kind: CipherKind::Rc4,
            applied: Applied::BeforeEveryFilter,
            key: CipherKey::of(&KEY[..5]),
        };
        let expected = whole(&rc4, &input);
        assert_eq!(whole(&rc4, &expected), input);
        for piece in [1, 3, 64] {
            assert_eq!(in_pieces(&rc4, &input, piece), expected);
        }
    }

    #[test]
    fn a_crypt_filter_gives_the_same_however_its_input_is_cut() {
        let plain: Vec<u8> = (0..=255u8).cycle().take(9_008).chain([1u8]).collect();
        for (cipher, input) in [
            (
                aes_cipher(),
                enciphered(&[plain.as_slice(), &[15; 15]].concat()),
            ),
            (
                Cipher {
                    kind: CipherKind::Rc4,
                    applied: Applied::BeforeEveryFilter,
                    key: CipherKey::of(&KEY),
                },
                plain,
            ),
        ] {
            let expected = whole(&cipher, &input);
            for piece in [1, 7, 16, 33, 4_096, 20_000] {
                let mut filter = CryptFilter::undoing(cipher, &WorkMeter::unlimited());
                let mut output = Vec::new();
                let mut waiting: &[u8] = &input;
                while filter.finished().is_none() {
                    let given = waiting.get(..piece).unwrap_or(waiting);
                    let last = given.len() == waiting.len();
                    let used = filter.decode(given, last, &mut output).unwrap();
                    waiting = waiting.get(used..).unwrap_or_default();
                }
                assert_eq!(output, expected, "{piece} bytes at a time");
            }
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
