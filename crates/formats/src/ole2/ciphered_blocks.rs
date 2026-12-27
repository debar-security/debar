use aes::Aes128;
use aes::cipher::{Array, BlockCipherDecrypt as _, Key, KeyInit as _};
use debar_matching::{CipherWork, SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

pub const BLOCK_BYTES: u64 = 16;
pub const KEY_BYTES: usize = 16;
const BLOCK_LENGTH: usize = 16;
const BYTES_DECIPHERED_AT_ONCE: usize = 4096;

#[derive(Clone)]
pub struct BlockCipher(Aes128);

impl BlockCipher {
    pub fn keyed(key: [u8; KEY_BYTES], work: &WorkMeter) -> Result<Self, InputError> {
        work.charge_setup_within_the_budget(SetupWork::Cipher(CipherWork::Keyed))?;
        Ok(Self(Aes128::new(&Key::<Aes128>::from(key))))
    }

    pub fn decipher(&self, ciphered: &mut [u8]) {
        let (whole, _) = ciphered.as_chunks_mut::<BLOCK_LENGTH>();
        for block in whole {
            let mut deciphered = Array::from(*block);
            self.0.decrypt_block(&mut deciphered);
            *block = deciphered.into();
        }
    }

    pub fn read(
        &self,
        offset: u64,
        into: &mut [u8],
        work: &WorkMeter,
        read_ciphered: impl Fn(u64, &mut [u8]) -> Result<(), InputError>,
    ) -> Result<(), InputError> {
        let mut blocks = [0u8; BYTES_DECIPHERED_AT_ONCE];
        let mut at = offset;
        let mut left = into;
        while !left.is_empty() {
            let into_a_block = at % BLOCK_BYTES;
            let start = at.saturating_sub(into_a_block);
            let wanted = into_a_block
                .saturating_add(left.length())
                .next_multiple_of(BLOCK_BYTES)
                .min(blocks.length());
            let skipped = usize::try_from(into_a_block).unwrap_or(0);
            let Some(ciphered) = blocks.get_mut(..usize::try_from(wanted).unwrap_or(0)) else {
                return Ok(());
            };
            read_ciphered(start, ciphered)?;
            work.charge_setup_within_the_budget(SetupWork::Cipher(CipherWork::Ciphered {
                bytes: wanted,
            }))?;
            self.decipher(ciphered);
            let deciphered = ciphered.get(skipped..).unwrap_or_default();
            let taken = deciphered.len().min(left.len());
            let (filled, rest) = left.split_at_mut(taken);
            filled.copy_from_slice(deciphered.get(..taken).unwrap_or_default());
            left = rest;
            at = at.saturating_add(u64::try_from(taken).unwrap_or(u64::MAX));
        }
        Ok(())
    }
}
