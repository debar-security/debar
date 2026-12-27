use super::key_places::{EMPTY, FIRST_PLACES, KeyPlaces, mixed};
use super::lent_regions::{LentRegion, Loan};
use super::memory::Pointer;
use super::stored_blocks::{Block, BlockSize, StoredBlocks};
use super::{ByteWork, Run, RunStop, malformed};
use crate::program_buffers::ProgramBuffer;

const FIRST_MARK: u32 = 51;
const REMOVED: u64 = 1;
const FIRST_NUMBERED: u64 = 2;
const MIX_AT_THE_START: u32 = 1;
const PIECE: usize = 256;
const LONG_PIECE: usize = 4_096;
const FIRST_SEGMENT_BYTES: u64 = 128;
const SEGMENT_STATE_BYTES: u64 = 48;
const KEY_WORK: u64 = 3;
const ENTRY_WORK: u64 = 2;
const PIECE_WORK: u64 = 2;
const LENDING_WORK: u64 = 4;
const LOAN_STATE_BYTES: u64 = 3;
const RECORD_BYTES: u64 = 20;
const NO_BLOCK: u32 = 0;
pub const MOST_BYTES_OF_SIZED_VALUES: u64 = 1 << 30;

pub enum Added {
    New,
    AlreadyThere,
    PastWhatAMapHolds,
}

pub struct KeyMap {
    key_bytes: u32,
    value_bytes: u32,
    places: KeyPlaces,
    most_used: u32,
    used: u32,
    entries: Entries,
    last_added: Option<u32>,
    last_found: Option<u32>,
    loan: Option<Loan>,
}

struct GivenKey {
    pointer: Pointer,
    length: u32,
    compared: u32,
    start: u32,
    kept_mix: u32,
    first: [u8; PIECE],
}

struct Found {
    at: u32,
    number: u32,
}

enum Sought {
    Found(Found),
    Absent { first_free: u32 },
}

impl KeyMap {
    pub fn new(
        run: &mut Run<'_>,
        blocks: &mut StoredBlocks,
        key_bytes: u32,
        value_bytes: u32,
    ) -> Result<Self, RunStop> {
        let value = if value_bytes == 0 {
            RECORD_BYTES
        } else {
            u64::from(value_bytes)
        };
        Ok(Self {
            key_bytes,
            value_bytes,
            places: KeyPlaces::of(run, blocks, FIRST_PLACES)?,
            most_used: FIRST_MARK,
            used: 0,
            entries: Entries {
                entry_bytes: u64::from(key_bytes).saturating_add(value),
                segments: Vec::new(),
                room: 0,
                count: 0,
            },
            last_added: None,
            last_found: None,
            loan: None,
        })
    }

    pub fn key_bytes(&self) -> u32 {
        self.key_bytes
    }

    pub fn add(
        &mut self,
        run: &mut Run<'_>,
        blocks: &mut StoredBlocks,
        pointer: Pointer,
    ) -> Result<Added, RunStop> {
        let key = GivenKey::read(run, pointer, self.key_bytes)?;
        let first_free = match self.sought(run, &key)? {
            Sought::Found(found) => {
                self.last_added = Some(found.number);
                return Ok(Added::AlreadyThere);
            }
            Sought::Absent { first_free } => first_free,
        };
        let number = self.entries.count;
        let bytes_of_values = u64::from(number)
            .saturating_add(1)
            .saturating_mul(u64::from(self.value_bytes));
        if bytes_of_values > MOST_BYTES_OF_SIZED_VALUES {
            return Ok(Added::PastWhatAMapHolds);
        }
        let entry = self.entries.add(run, blocks)?;
        key.write_to(run, entry)?;
        let value = entry.moved(u64::from(self.key_bytes))?;
        if self.value_bytes == 0 {
            ValueRecord::default().write(run, value)?;
        } else {
            value.zero(run, u64::from(self.value_bytes))?;
        }
        if self.used > self.most_used {
            self.grow(run, blocks)?;
            self.insert_after_growth(run, &key, number)?;
        } else {
            self.places
                .write(run, first_free, numbered(key.kept_mix, number))?;
            self.used = self.used.saturating_add(1);
        }
        self.last_added = Some(number);
        Ok(Added::New)
    }

    pub fn find(&mut self, run: &mut Run<'_>, pointer: Pointer) -> Result<bool, RunStop> {
        let key = GivenKey::read(run, pointer, self.key_bytes)?;
        let Sought::Found(found) = self.sought(run, &key)? else {
            return Ok(false);
        };
        self.last_found = Some(found.number);
        Ok(true)
    }

    pub fn remove(
        &mut self,
        run: &mut Run<'_>,
        blocks: &mut StoredBlocks,
        pointer: Pointer,
    ) -> Result<bool, RunStop> {
        let key = GivenKey::read(run, pointer, self.key_bytes)?;
        let Sought::Found(found) = self.sought(run, &key)? else {
            return Ok(false);
        };
        let value = self.value(run, found.number)?;
        if self.value_bytes == 0 {
            ValueRecord::read(run, value)?.let_go(run, blocks)?;
            ValueRecord::default().write(run, value)?;
        } else {
            value.zero(run, u64::from(self.value_bytes))?;
        }
        self.places.write(run, found.at, REMOVED)?;
        Ok(true)
    }

    pub fn set_value(
        &mut self,
        run: &mut Run<'_>,
        blocks: &mut StoredBlocks,
        pointer: Pointer,
        length: u32,
    ) -> Result<bool, RunStop> {
        let Some(number) = self.last_added else {
            return Ok(false);
        };
        if self.value_bytes != 0 && self.value_bytes != length {
            return Ok(false);
        }
        let value = self.value(run, number)?;
        if self.value_bytes != 0 {
            copy_from_the_program(run, pointer, length, value)?;
            return Ok(true);
        }
        let record = ValueRecord::read(run, value)?;
        if length == 0 || u64::from(length) > MOST_BYTES_OF_SIZED_VALUES {
            record.let_go(run, blocks)?;
            ValueRecord {
                length: record.length,
                ..ValueRecord::default()
            }
            .write(run, value)?;
            return Ok(false);
        }
        let written = if record.has_room_for(length) {
            ValueRecord { length, ..record }
        } else {
            let size = BlockSize::holding(u64::from(length))?;
            let block = blocks.take(run, size)?;
            record.let_go(run, blocks)?;
            ValueRecord {
                buffer: block.buffer.0,
                at: block.at,
                length,
                size_shift: size.shift(),
                loan: Loan::word(None),
            }
        };
        copy_from_the_program(run, pointer, length, written.block())?;
        written.write(run, value)?;
        Ok(true)
    }

    pub fn length_of_the_value_found(&self, run: &mut Run<'_>) -> Result<Option<u32>, RunStop> {
        if self.value_bytes != 0 {
            return Ok(Some(self.value_bytes));
        }
        let Some(number) = self.last_found else {
            return Ok(None);
        };
        let value = self.value(run, number)?;
        Ok(Some(ValueRecord::read(run, value)?.length))
    }

    pub fn lend_the_value_found(
        &mut self,
        run: &mut Run<'_>,
        length: u32,
    ) -> Result<Option<Pointer>, RunStop> {
        let Some(number) = self.last_found else {
            return Ok(None);
        };
        let value = self.value(run, number)?;
        let (block, loan) = if self.value_bytes != 0 {
            if self.value_bytes != length {
                return Ok(None);
            }
            let loan = match self.loan {
                Some(loan) => loan,
                None => new_loan(run)?,
            };
            self.loan = Some(loan);
            (value, loan)
        } else {
            let record = ValueRecord::read(run, value)?;
            if record.size_shift == NO_BLOCK || record.length != length {
                return Ok(None);
            }
            let loan = if let Some(loan) = Loan::from_word(record.loan) {
                loan
            } else {
                let loan = new_loan(run)?;
                ValueRecord {
                    loan: Loan::word(Some(loan)),
                    ..record
                }
                .write(run, value)?;
                loan
            };
            (record.block(), loan)
        };
        run.charge_work(LENDING_WORK)?;
        run.memory
            .lend(LentRegion {
                block,
                length,
                loan: Some(loan),
            })
            .map(Some)
    }

    pub fn give_back(self, run: &mut Run<'_>, blocks: &mut StoredBlocks) -> Result<(), RunStop> {
        if let Some(loan) = self.loan {
            run.memory.withdraw(loan);
        }
        if self.value_bytes == 0 {
            for number in 0..self.entries.count {
                let value = self.value(run, number)?;
                ValueRecord::read(run, value)?.let_go(run, blocks)?;
            }
        }
        self.places.give_back(run, blocks)?;
        self.entries.give_back(run, blocks)
    }

    fn value(&self, run: &mut Run<'_>, number: u32) -> Result<Block, RunStop> {
        self.entries
            .entry(run, number)?
            .moved(u64::from(self.key_bytes))
    }

    fn sought(&self, run: &mut Run<'_>, key: &GivenKey) -> Result<Sought, RunStop> {
        let mut walk = self.places.walk_from(key.start);
        let mut first_free = None;
        loop {
            let held = self.places.read(run, walk.at)?;
            if held == EMPTY {
                return Ok(Sought::Absent {
                    first_free: first_free.unwrap_or(walk.at),
                });
            }
            if held == REMOVED {
                first_free = first_free.or(Some(walk.at));
            } else if let Some(number) = self.is_the_key(run, held, key)? {
                return Ok(Sought::Found(Found {
                    at: walk.at,
                    number,
                }));
            }
            walk.step_on();
        }
    }

    fn is_the_key(
        &self,
        run: &mut Run<'_>,
        held: u64,
        key: &GivenKey,
    ) -> Result<Option<u32>, RunStop> {
        if mix_of(held) != key.kept_mix {
            return Ok(None);
        }
        let number = number_of(held)?;
        let entry = self.entries.entry(run, number)?;
        Ok(key.is_kept_at(run, entry)?.then_some(number))
    }

    fn grow(&mut self, run: &mut Run<'_>, blocks: &mut StoredBlocks) -> Result<(), RunStop> {
        let larger = self.places.doubled(run, blocks)?;
        let mut used = 0u32;
        self.places.for_each_held(run, |run, held| {
            if held == REMOVED {
                return Ok(());
            }
            let mut walk = larger.walk_from(mix_of(held));
            while larger.read(run, walk.at)? != EMPTY {
                walk.step_on();
            }
            used = used.saturating_add(1);
            larger.write(run, walk.at, held)
        })?;
        self.used = used;
        self.most_used = eight_tenths(larger.count());
        std::mem::replace(&mut self.places, larger).give_back(run, blocks)
    }

    fn insert_after_growth(
        &mut self,
        run: &mut Run<'_>,
        key: &GivenKey,
        number: u32,
    ) -> Result<(), RunStop> {
        let at = match self.sought(run, key)? {
            Sought::Found(found) => found.at,
            Sought::Absent { first_free } => {
                self.used = self.used.saturating_add(1);
                first_free
            }
        };
        self.places.write(run, at, numbered(key.kept_mix, number))
    }
}

fn eight_tenths(places: u32) -> u32 {
    u32::try_from(u64::from(places).saturating_mul(8) / 10).unwrap_or(u32::MAX)
}

fn numbered(kept_mix: u32, number: u32) -> u64 {
    (u64::from(kept_mix) << 32) | u64::from(number).saturating_add(FIRST_NUMBERED)
}

fn mix_of(held: u64) -> u32 {
    u32::try_from(held >> 32).unwrap_or(0)
}

fn number_of(held: u64) -> Result<u32, RunStop> {
    (held & u64::from(u32::MAX))
        .checked_sub(FIRST_NUMBERED)
        .and_then(|number| u32::try_from(number).ok())
        .ok_or_else(malformed)
}

fn new_loan(run: &mut Run<'_>) -> Result<Loan, RunStop> {
    run.memory.hold(LOAN_STATE_BYTES)?;
    run.memory.new_loan()
}

fn mixed_in(mix: u32, bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(mix, |mix, byte| mixed(mix.wrapping_add(u32::from(*byte))))
}

struct Pieces {
    at: u32,
    end: u32,
}

impl Iterator for Pieces {
    type Item = (u32, usize);

    fn next(&mut self) -> Option<(u32, usize)> {
        let at = self.at;
        let left = usize::try_from(self.end.checked_sub(at)?).ok()?;
        let piece = left.min(PIECE);
        self.at = at.checked_add(u32::try_from(piece).ok()?)?;
        (piece > 0).then_some((at, piece))
    }
}

impl GivenKey {
    fn read(run: &mut Run<'_>, pointer: Pointer, length: u32) -> Result<Self, RunStop> {
        run.charge_work(KEY_WORK)?;
        run.charge_bytes(ByteWork::KeyMix, u64::from(length))?;
        let mut first = [0u8; PIECE];
        let mut later = [0u8; PIECE];
        let mut mix = MIX_AT_THE_START;
        let mut text = None;
        for (at, piece) in (Pieces { at: 0, end: length }) {
            let into = if at == 0 { &mut first } else { &mut later };
            let bytes = into.get_mut(..piece).ok_or_else(malformed)?;
            run.memory.read(moved(pointer, at), bytes)?;
            if text.is_none()
                && let Some(end) = memchr::memchr(0, bytes)
            {
                let (before, _) = bytes.split_at_checked(end).ok_or_else(malformed)?;
                let end = at.saturating_add(u32::try_from(end).map_err(|_| malformed())?);
                text = Some((end, mixed_in(mix, before)));
            }
            mix = mixed_in(mix, bytes);
        }
        let (compared, kept_mix) = match text {
            None => (length, mix),
            Some((end, mix_before)) => {
                let behind = length.saturating_sub(end);
                run.charge_bytes(ByteWork::KeyMix, u64::from(behind))?;
                let kept = (0..behind).fold(mix_before, |mix, _| mixed(mix));
                (end.saturating_add(1), kept)
            }
        };
        Ok(Self {
            pointer,
            length,
            compared,
            start: mix,
            kept_mix,
            first,
        })
    }

    fn compared_pieces(&self) -> Pieces {
        Pieces {
            at: 0,
            end: self.compared.min(self.length),
        }
    }

    fn piece<'p>(
        &'p self,
        run: &Run<'_>,
        at: u32,
        piece: usize,
        later: &'p mut [u8; PIECE],
    ) -> Result<&'p [u8], RunStop> {
        if at == 0 {
            return self.first.get(..piece).ok_or_else(malformed);
        }
        let into = later.get_mut(..piece).ok_or_else(malformed)?;
        run.memory.read(moved(self.pointer, at), into)?;
        Ok(into)
    }

    fn is_kept_at(&self, run: &mut Run<'_>, entry: Block) -> Result<bool, RunStop> {
        let (mut later, mut held) = ([0u8; PIECE], [0u8; PIECE]);
        for (at, piece) in self.compared_pieces() {
            run.charge_work(PIECE_WORK)?;
            let held = held.get_mut(..piece).ok_or_else(malformed)?;
            entry.moved(u64::from(at))?.read(run, held)?;
            if *held != *self.piece(run, at, piece, &mut later)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn write_to(&self, run: &mut Run<'_>, entry: Block) -> Result<(), RunStop> {
        let mut later = [0u8; PIECE];
        for (at, piece) in self.compared_pieces() {
            run.charge_work(PIECE_WORK)?;
            let bytes = self.piece(run, at, piece, &mut later)?;
            entry.moved(u64::from(at))?.write(run, bytes)?;
        }
        Ok(())
    }
}

fn moved(pointer: Pointer, by: u32) -> Pointer {
    pointer.moved_within_region(by.cast_signed())
}

fn copy_from_the_program(
    run: &mut Run<'_>,
    from: Pointer,
    length: u32,
    to: Block,
) -> Result<(), RunStop> {
    run.charge_work(PIECE_WORK)?;
    run.charge_bytes(ByteWork::TableWrite, u64::from(length))?;
    if usize::try_from(length).is_ok_and(|length| length < LONG_PIECE) {
        copied_through::<PIECE>(run, from, length, to)
    } else {
        copied_through::<LONG_PIECE>(run, from, length, to)
    }
}

fn copied_through<const HELD: usize>(
    run: &Run<'_>,
    from: Pointer,
    length: u32,
    to: Block,
) -> Result<(), RunStop> {
    let mut bounce = [0u8; HELD];
    let mut done = 0u32;
    while done < length {
        let left = usize::try_from(length.saturating_sub(done)).map_err(|_| malformed())?;
        let piece = bounce.get_mut(..left.min(HELD)).ok_or_else(malformed)?;
        run.memory.read(moved(from, done), piece)?;
        to.moved(u64::from(done))?.write(run, piece)?;
        done = done.saturating_add(u32::try_from(piece.len()).map_err(|_| malformed())?);
    }
    Ok(())
}

#[derive(Clone, Copy, Default)]
struct ValueRecord {
    buffer: u32,
    at: u32,
    length: u32,
    size_shift: u32,
    loan: u32,
}

impl ValueRecord {
    fn read(run: &mut Run<'_>, place: Block) -> Result<Self, RunStop> {
        run.charge_work(ENTRY_WORK)?;
        let mut held = [0u8; 20];
        place.read(run, &mut held)?;
        let mut words = [0u32; 5];
        for (word, bytes) in words.iter_mut().zip(held.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        let [buffer, at, length, size_shift, loan] = words;
        Ok(Self {
            buffer,
            at,
            length,
            size_shift,
            loan,
        })
    }

    fn write(self, run: &mut Run<'_>, place: Block) -> Result<(), RunStop> {
        run.charge_work(ENTRY_WORK)?;
        let words = [
            self.buffer,
            self.at,
            self.length,
            self.size_shift,
            self.loan,
        ];
        let mut held = [0u8; 20];
        for (bytes, word) in held.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *bytes = word.to_le_bytes();
        }
        place.write(run, &held)
    }

    fn block(self) -> Block {
        Block {
            buffer: ProgramBuffer(self.buffer),
            at: self.at,
        }
    }

    fn has_room_for(self, length: u32) -> bool {
        self.size_shift != NO_BLOCK
            && u64::from(length) <= BlockSize::from_shift(self.size_shift).bytes()
    }

    fn let_go(self, run: &mut Run<'_>, blocks: &mut StoredBlocks) -> Result<(), RunStop> {
        if let Some(loan) = Loan::from_word(self.loan) {
            run.memory.withdraw(loan);
        }
        if self.size_shift == NO_BLOCK {
            return Ok(());
        }
        blocks.give_back(run, self.block(), BlockSize::from_shift(self.size_shift))
    }
}

struct Segment {
    block: Block,
    size: BlockSize,
    first: u32,
}

struct Entries {
    entry_bytes: u64,
    segments: Vec<Segment>,
    room: u32,
    count: u32,
}

impl Entries {
    fn add(&mut self, run: &mut Run<'_>, blocks: &mut StoredBlocks) -> Result<Block, RunStop> {
        if self.count == self.room {
            self.add_a_segment(run, blocks)?;
        }
        let number = self.count;
        self.count = number.checked_add(1).ok_or_else(malformed)?;
        self.entry(run, number)
    }

    fn add_a_segment(
        &mut self,
        run: &mut Run<'_>,
        blocks: &mut StoredBlocks,
    ) -> Result<(), RunStop> {
        let held = u64::from(self.room).saturating_mul(self.entry_bytes);
        let size = BlockSize::holding(held.max(self.entry_bytes).max(FIRST_SEGMENT_BYTES))?;
        run.memory.hold(SEGMENT_STATE_BYTES)?;
        let block = blocks.take(run, size)?;
        let entries = size
            .bytes()
            .checked_div(self.entry_bytes)
            .and_then(|entries| u32::try_from(entries).ok())
            .ok_or_else(malformed)?;
        self.segments.push(Segment {
            block,
            size,
            first: self.room,
        });
        self.room = self.room.checked_add(entries).ok_or_else(malformed)?;
        Ok(())
    }

    fn entry(&self, run: &mut Run<'_>, number: u32) -> Result<Block, RunStop> {
        run.charge_work(1)?;
        let segment = self
            .segments
            .partition_point(|segment| segment.first <= number)
            .checked_sub(1)
            .and_then(|index| self.segments.get(index))
            .ok_or_else(malformed)?;
        segment
            .block
            .moved(u64::from(number.saturating_sub(segment.first)).saturating_mul(self.entry_bytes))
    }

    fn give_back(self, run: &mut Run<'_>, blocks: &mut StoredBlocks) -> Result<(), RunStop> {
        for segment in self.segments {
            blocks.give_back(run, segment.block, segment.size)?;
            run.memory.let_go(SEGMENT_STATE_BYTES);
        }
        Ok(())
    }
}
