use std::collections::BTreeMap;
use std::ops::Bound;
use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, WhereItLies};
use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::little_endian::{Fields, read_within};
use crate::object::Regenerable;
use crate::ole2::ciphered_blocks::{BLOCK_BYTES, BlockCipher};
use crate::ole2::directory::EntryIndex;
use crate::ole2::header::Geometry;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};

const STATED_LENGTH_BYTES: u64 = 8;
const LONGEST_PADDING: u64 = BLOCK_BYTES - 1;
const LONGEST_TAIL_THE_REFERENCE_READS_PAST: u64 = 8;

const STREAM_NOTED_BYTES: u64 = 64;

pub const fn is_large(chain: StreamChain, geometry: &Geometry) -> bool {
    chain.declared_size >= geometry.mini_stream_cutoff
}

pub fn ends_the_references_walk(stream: &ChainedStream<'_>, chain: StreamChain) -> bool {
    let declared = u64::from(chain.declared_size);
    declared > 0
        && stream.length() == declared
        && declared
            .checked_sub(STATED_LENGTH_BYTES)
            .is_none_or(|ciphered| ciphered % BLOCK_BYTES > LONGEST_TAIL_THE_REFERENCE_READS_PAST)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GivenDeciphered {
    AsItIs { length: u64 },
    Inflated,
}

pub struct StreamsDeciphered {
    cipher: Rc<BlockCipher>,
    given: BTreeMap<StreamChain, GivenDeciphered>,
    held: GrowingRoom,
    walk_ended_at: Option<EntryIndex>,
}

impl StreamsDeciphered {
    pub fn with(cipher: Rc<BlockCipher>, memory: &BoundedMemory) -> Self {
        Self {
            cipher,
            given: BTreeMap::new(),
            held: memory.growing_room(),
            walk_ended_at: None,
        }
    }

    pub const fn cipher(&self) -> &Rc<BlockCipher> {
        &self.cipher
    }

    #[must_use]
    pub fn noted(&mut self, chain: StreamChain, given: GivenDeciphered) -> bool {
        let has_room = self.held.grown_by(STREAM_NOTED_BYTES);
        if has_room {
            self.given.insert(chain, given);
        }
        has_room
    }

    pub fn hold(&self, chain: StreamChain) -> bool {
        self.given.contains_key(&chain)
    }

    pub fn next_behind(&self, chain: Option<StreamChain>) -> Option<StreamChain> {
        let from = chain.map_or(Bound::Unbounded, Bound::Excluded);
        let (next, _) = self.given.range((from, Bound::Unbounded)).next()?;
        Some(*next)
    }

    pub fn gave_as_it_is(&self, chain: StreamChain, package: &DecipheredStream<'_>) -> bool {
        let as_it_is = GivenDeciphered::AsItIs {
            length: package.length(),
        };
        Rc::ptr_eq(&self.cipher, &package.cipher) && self.given.get(&chain) == Some(&as_it_is)
    }

    pub const fn the_walk_ended_at(&mut self, entry: EntryIndex) {
        self.walk_ended_at = Some(entry);
    }

    pub const fn where_the_walk_ended(&self) -> Option<EntryIndex> {
        self.walk_ended_at
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatedLength {
    Fits,
    LeavesBytesOut,
    PastTheEnd,
}

pub struct DecipheredStream<'o> {
    stream: ChainedStream<'o>,
    cipher: Rc<BlockCipher>,
    work: WorkMeter,
    length: u64,
    stated_length: StatedLength,
    accounts: Option<Accounts>,
}

impl<'o> DecipheredStream<'o> {
    pub fn of(
        stream: ChainedStream<'o>,
        cipher: &Rc<BlockCipher>,
        accounts: Option<&Accounts>,
        work: WorkMeter,
    ) -> Result<Self, InputError> {
        let stream = stream.knowing_where_its_units_lie()?.unwrap_or(stream);
        let stated = read_within(&stream, 0, STATED_LENGTH_BYTES)?
            .map(|beginning| Fields::of(&beginning).u64_at(0));
        let mut deciphered = Self {
            stream,
            cipher: Rc::clone(cipher),
            work,
            accounts: accounts.cloned(),
            length: 0,
            stated_length: StatedLength::Fits,
        };
        let whole_blocks = deciphered.deciphered_bytes();
        deciphered.length = stated.unwrap_or(0).min(whole_blocks);
        deciphered.stated_length = match stated.and_then(|stated| whole_blocks.checked_sub(stated))
        {
            None => StatedLength::PastTheEnd,
            Some(left_out) if left_out > LONGEST_PADDING => StatedLength::LeavesBytesOut,
            Some(_) => StatedLength::Fits,
        };
        Ok(deciphered)
    }

    pub fn with_what_its_length_leaves_out(&self) -> Option<Self> {
        match self.stated_length {
            StatedLength::Fits | StatedLength::PastTheEnd => None,
            StatedLength::LeavesBytesOut => Some(Self {
                stream: self.stream.read_apart()?,
                cipher: Rc::clone(&self.cipher),
                work: self.work.clone(),
                length: self.deciphered_bytes(),
                stated_length: StatedLength::LeavesBytesOut,
                accounts: self.accounts.clone(),
            }),
        }
    }

    fn deciphered_bytes(&self) -> u64 {
        let ciphered = self.stream.length().saturating_sub(STATED_LENGTH_BYTES);
        ciphered.saturating_sub(ciphered % BLOCK_BYTES)
    }

    pub const fn stated_length(&self) -> StatedLength {
        self.stated_length
    }

    fn read(
        &self,
        offset: u64,
        into: &mut [u8],
        read: impl Fn(&ChainedStream<'o>, u64, &mut [u8]) -> Result<(), InputError>,
    ) -> Result<(), InputError> {
        if offset
            .checked_add(into.length())
            .is_none_or(|end| end > self.length)
        {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted: into.length(),
                length: self.length,
            });
        }
        self.cipher.read(offset, into, &self.work, |at, ciphered| {
            read(
                &self.stream,
                STATED_LENGTH_BYTES.saturating_add(at),
                ciphered,
            )
        })
    }
}

impl ObjectBytes for DecipheredStream<'_> {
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

impl Regenerable for DecipheredStream<'_> {
    fn release_reading_state(&self) {
        self.stream.release_reading_state();
    }

    fn most_reading_state_bytes(&self) -> u64 {
        u64::try_from(size_of::<Self>()).unwrap_or(u64::MAX)
    }

    fn where_it_lies(&self) -> Option<Box<WhereItLies>> {
        let held_by_the_stream_as_stored = WhereItLies::noted_in(Some(self.accounts.as_ref()?));
        Some(Box::new(held_by_the_stream_as_stored))
    }

    fn waits_holding_only_its_place(&self) -> bool {
        self.stream.waits_holding_only_its_place()
    }
}
