use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, WhereItLies};
use crate::little_endian::Fields;
use crate::object::Regenerable;
use crate::ole2::ciphered_blocks::{BLOCK_BYTES, BlockCipher, KEY_BYTES};
use crate::ole2::hangul_documents::StreamsBeginning;
use crate::ole2::stream_bytes::ChainedStream;
use crate::ole2::stream_tail::StreamTail;

const RECORD_HEADER: [u8; 4] = [0x1c, 0, 0, 0x10];
const KEY_RECORD_BYTES: usize = 256;
pub const BYTES_BEFORE_THE_CIPHERED: u64 = 260;
const SEED_BYTES: usize = 4;
const KEY_PLACE_MASK: u32 = 0xf;
const RANDOM_MULTIPLIER: u32 = 214_013;
const RANDOM_INCREMENT: u32 = 2_531_011;
const RANDOM_BITS: u32 = 0x7fff;

pub struct DistributedStream<'o> {
    stream: ChainedStream<'o>,
    cipher: BlockCipher,
    accounts: Option<Accounts>,
    work: WorkMeter,
    length: u64,
}

pub fn starts_as_a_distributed_stream(stream: &StreamsBeginning) -> bool {
    stream.length > BYTES_BEFORE_THE_CIPHERED && stream.bytes.starts_with(&RECORD_HEADER)
}

impl<'o> DistributedStream<'o> {
    pub fn of(
        stream: ChainedStream<'o>,
        accounts: Option<&Accounts>,
        work: WorkMeter,
    ) -> Result<Self, InputError> {
        let mut record = [0u8; KEY_RECORD_BYTES];
        stream.read_at(RECORD_HEADER.length(), &mut record)?;
        let key = key_in(record).ok_or(InputError::BeyondTheEnd {
            offset: RECORD_HEADER.length(),
            wanted: record.length(),
            length: stream.length(),
        })?;
        let ciphered = stream.length().saturating_sub(BYTES_BEFORE_THE_CIPHERED);
        Ok(Self {
            stream,
            cipher: BlockCipher::keyed(key, &work)?,
            accounts: accounts.cloned(),
            work,
            length: ciphered.saturating_sub(ciphered % BLOCK_BYTES),
        })
    }

    pub fn tail_from(self, from: u64) -> StreamTail<Self> {
        let lies_where_the_ciphered_does = self.held_by_the_ciphered();
        StreamTail::of(self, from, lies_where_the_ciphered_does)
    }

    fn held_by_the_ciphered(&self) -> Option<Box<WhereItLies>> {
        let accounts = self.accounts.as_ref()?;
        Some(Box::new(WhereItLies::noted_in(Some(accounts))))
    }

    pub fn read_apart(&self) -> Option<Self> {
        Some(Self {
            stream: self.stream.read_apart()?,
            cipher: self.cipher.clone(),
            accounts: self.accounts.clone(),
            work: self.work.clone(),
            length: self.length,
        })
    }

    fn read(
        &self,
        offset: u64,
        into: &mut [u8],
        read: impl Fn(&ChainedStream<'o>, u64, &mut [u8]) -> Result<(), InputError>,
    ) -> Result<(), InputError> {
        self.cipher.read(offset, into, &self.work, |at, ciphered| {
            read(
                &self.stream,
                BYTES_BEFORE_THE_CIPHERED.saturating_add(at),
                ciphered,
            )
        })
    }
}

impl ObjectBytes for DistributedStream<'_> {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read(offset, into, ChainedStream::read_at)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read(offset, into, ChainedStream::read_again_at)
    }
}

impl Regenerable for DistributedStream<'_> {
    fn release_reading_state(&self) {
        self.stream.release_reading_state();
    }

    fn most_reading_state_bytes(&self) -> u64 {
        u64::try_from(size_of::<Self>()).unwrap_or(u64::MAX)
    }

    fn where_it_lies(&self) -> Option<Box<WhereItLies>> {
        self.stream
            .where_it_lies()
            .or_else(|| self.held_by_the_ciphered())
    }
}

fn key_in(record: [u8; KEY_RECORD_BYTES]) -> Option<[u8; KEY_BYTES]> {
    let seed = Fields::of(&record).u32_at(0);
    let mut random = seed;
    let mut next = || {
        random = random
            .wrapping_mul(RANDOM_MULTIPLIER)
            .wrapping_add(RANDOM_INCREMENT);
        random.wrapping_shr(16) & RANDOM_BITS
    };
    let mut plain = record;
    let mut masked = plain.iter_mut();
    while masked.len() > 0 {
        let mask = u8::try_from(next() & 0xff).unwrap_or(0);
        let run = usize::try_from(next() & 0xf).unwrap_or(0).saturating_add(1);
        for byte in masked.by_ref().take(run) {
            *byte ^= mask;
        }
    }
    let at = SEED_BYTES.saturating_add(usize::try_from(seed & KEY_PLACE_MASK).unwrap_or(0));
    plain.get(at..)?.first_chunk().copied()
}
