use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, WhereItLies};
use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::little_endian::{Fields, read_within};
use crate::object::Regenerable;
use crate::ole2::ciphered_blocks::{BLOCK_BYTES, BlockCipher};
use crate::ole2::directory::EntryIndex;
use crate::ole2::findings::ENCRYPTED_PACKAGE_STREAM;
use crate::ole2::header::Geometry;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};

const STATED_LENGTH_BYTES: u64 = 8;
const LONGEST_PADDING: u64 = 2 * BLOCK_BYTES - 1;
const LONGEST_TAIL_THE_REFERENCE_READS_PAST: u64 = 8;

const PACKAGE_NOTED_BYTES: u64 = 64;

pub fn is_the_encrypted_package(name: Option<&str>) -> bool {
    name == Some(ENCRYPTED_PACKAGE_STREAM)
}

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

pub struct StreamsDeciphered {
    cipher: Rc<BlockCipher>,
    packages_given_whole: BTreeSet<StreamChain>,
    held: GrowingRoom,
    walk_ended_at: Option<EntryIndex>,
}

impl StreamsDeciphered {
    pub fn with(cipher: Rc<BlockCipher>, memory: &BoundedMemory) -> Self {
        Self {
            cipher,
            packages_given_whole: BTreeSet::new(),
            held: memory.growing_room(),
            walk_ended_at: None,
        }
    }

    pub const fn cipher(&self) -> &Rc<BlockCipher> {
        &self.cipher
    }

    pub fn note_a_package_given_whole(&mut self, chain: StreamChain) {
        if self.held.grown_by(PACKAGE_NOTED_BYTES) {
            self.packages_given_whole.insert(chain);
        }
    }

    pub fn gave_the_whole_of(&self, chain: StreamChain) -> bool {
        self.packages_given_whole.contains(&chain)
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
    lies: RefCell<Option<Box<WhereItLies>>>,
}

impl<'o> DecipheredStream<'o> {
    pub fn of_the_package(
        stream: ChainedStream<'o>,
        cipher: &Rc<BlockCipher>,
        work: WorkMeter,
    ) -> Result<Self, InputError> {
        let lies = stream.where_it_lies();
        let deciphered = Self::lying(read_from_anywhere(stream)?, cipher, work, None)?;
        let read = STATED_LENGTH_BYTES
            .saturating_add(deciphered.length)
            .saturating_add(LONGEST_PADDING);
        let lies = match deciphered.stated_length {
            StatedLength::Fits | StatedLength::PastTheEnd => lies,
            StatedLength::LeavesBytesOut => lies.map(|lies| Box::new(lies.up_to(read))),
        };
        Ok(Self {
            lies: RefCell::new(lies),
            ..deciphered
        })
    }

    pub fn whole_package(
        stream: ChainedStream<'o>,
        cipher: &Rc<BlockCipher>,
        work: WorkMeter,
    ) -> Result<Self, InputError> {
        let lies = stream.where_it_lies();
        let deciphered = Self::lying(read_from_anywhere(stream)?, cipher, work, lies)?;
        let length = match deciphered.stated_length {
            StatedLength::Fits | StatedLength::PastTheEnd => deciphered.length,
            StatedLength::LeavesBytesOut => deciphered.deciphered_bytes(),
        };
        Ok(Self {
            length,
            ..deciphered
        })
    }

    pub fn of_a_stream_beside_the_package(
        stream: ChainedStream<'o>,
        cipher: &Rc<BlockCipher>,
        accounts: Option<&Accounts>,
        work: WorkMeter,
    ) -> Result<Self, InputError> {
        let held_by_the_stream_as_stored =
            accounts.map(|accounts| Box::new(WhereItLies::noted_in(Some(accounts))));
        Self::lying(stream, cipher, work, held_by_the_stream_as_stored)
    }

    fn lying(
        stream: ChainedStream<'o>,
        cipher: &Rc<BlockCipher>,
        work: WorkMeter,
        lies: Option<Box<WhereItLies>>,
    ) -> Result<Self, InputError> {
        let stated = read_within(&stream, 0, STATED_LENGTH_BYTES)?
            .map_or(0, |beginning| Fields::of(&beginning).u64_at(0));
        let ciphered = stream.length().saturating_sub(STATED_LENGTH_BYTES);
        let mut deciphered = Self {
            stream,
            cipher: Rc::clone(cipher),
            work,
            length: 0,
            stated_length: StatedLength::Fits,
            lies: RefCell::new(lies),
        };
        let whole_blocks = deciphered.deciphered_bytes();
        deciphered.length = stated.min(whole_blocks);
        deciphered.stated_length = if stated > whole_blocks {
            StatedLength::PastTheEnd
        } else if ciphered.saturating_sub(stated) > LONGEST_PADDING {
            StatedLength::LeavesBytesOut
        } else {
            StatedLength::Fits
        };
        Ok(deciphered)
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
        self.lies.borrow_mut().take()
    }

    fn waits_holding_only_its_place(&self) -> bool {
        self.stream.waits_holding_only_its_place()
    }
}

fn read_from_anywhere(stream: ChainedStream<'_>) -> Result<ChainedStream<'_>, InputError> {
    Ok(stream.knowing_where_its_units_lie()?.unwrap_or(stream))
}
