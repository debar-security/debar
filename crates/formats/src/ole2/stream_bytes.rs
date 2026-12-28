use std::cell::RefCell;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, Holds, ReadBy, WhereItLies};
use crate::charged_list::ChargedList;
use crate::held_bytes::ChargedRoom;
use crate::module::ObjectWindow;
use crate::object::{Object, ReadApart, ReadingCharged, Regenerable};
use crate::ole2::sectors::{MiniSector, Sector, Sectors, Span};
use crate::ole2::stream_tail::StreamTail;
use crate::ole2::visited::{Visited, VisitedCharge};
use crate::pulled::Reading;

const COLLECTION_ENTRY_BYTES: u64 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct StreamChain {
    pub start: i32,
    pub declared_size: u32,
}

impl StreamChain {
    pub const FIRST_IN_ORDER: Self = Self {
        start: i32::MIN,
        declared_size: 0,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnitOfAStream {
    pub number: i32,
    pub in_the_mini_stream: bool,
}

impl StreamChain {
    pub fn first_unit(self, sectors: &Sectors<'_>) -> UnitOfAStream {
        UnitOfAStream {
            number: self.start,
            in_the_mini_stream: self.declared_size < sectors.geometry().mini_stream_cutoff,
        }
    }
}

pub struct ChainedStream<'o> {
    sectors: Rc<Sectors<'o>>,
    chain: StreamChain,
    length: u64,
    cursor: RefCell<Cursor>,
    units: Option<ChargedList<i32>>,
    lies: RefCell<Option<Box<WhereItLies>>>,
    _held: ChargedRoom,
}

impl<'o> ChainedStream<'o> {
    pub fn measured(
        sectors: Rc<Sectors<'o>>,
        chain: StreamChain,
    ) -> Result<Option<Self>, InputError> {
        Self::measured_for(sectors, chain, None, &mut |_, _| true)
    }

    pub fn measured_while(
        sectors: &Rc<Sectors<'o>>,
        chain: StreamChain,
        goes_on: &mut dyn FnMut(UnitOfAStream, u64) -> bool,
    ) -> Result<Option<Self>, InputError> {
        Self::measured_for(Rc::clone(sectors), chain, None, goes_on)
    }

    pub fn to_hand_on(
        sectors: Rc<Sectors<'o>>,
        chain: StreamChain,
        accounts: Option<&Accounts>,
    ) -> Result<Option<Self>, InputError> {
        Self::measured_for(sectors, chain, accounts, &mut |_, _| true)
    }

    fn measured_for(
        sectors: Rc<Sectors<'o>>,
        chain: StreamChain,
        accounts: Option<&Accounts>,
        goes_on: &mut dyn FnMut(UnitOfAStream, u64) -> bool,
    ) -> Result<Option<Self>, InputError> {
        let mut lies = PlaceNoted::in_the(accounts);
        let Some(held) = sectors.room_for(held_beside_a_stream()) else {
            return Ok(None);
        };
        let Some(charge) = sectors.visited_charge(0) else {
            return Ok(None);
        };
        let mut measuring = Cursor::measuring(&sectors, chain, &charge);
        let mut length = 0u64;
        let mut whole = true;
        loop {
            let at = UnitOfAStream {
                number: measuring.current,
                in_the_mini_stream: measuring.in_the_mini_stream,
            };
            let Some(unit) = measuring.next_unit(&sectors)? else {
                break;
            };
            if !goes_on(at, unit.taken) {
                break;
            }
            length = length.saturating_add(unit.taken);
            whole &= unit.lies_whole_in_the_document();
            lies.reads(&unit);
        }
        if !whole || length < u64::from(chain.declared_size) {
            sectors.note_a_stream_not_read_whole();
        }
        drop(measuring);
        drop(charge);
        let cursor = RefCell::new(Cursor::reading(&sectors, chain, length));
        let reading = HowTheSectorsAreRead::of(&sectors);
        Ok(Some(Self {
            sectors,
            chain,
            length,
            cursor,
            units: None,
            lies: lies.of_a_stream(chain, length, reading),
            _held: held,
        }))
    }

    pub fn beginning(
        sectors: &Rc<Sectors<'o>>,
        chain: StreamChain,
        most: u64,
    ) -> Result<Option<Self>, InputError> {
        Self::whatever_it_declares(sectors, chain, u64::from(chain.declared_size).min(most))
    }

    pub fn whatever_it_declares(
        sectors: &Rc<Sectors<'o>>,
        chain: StreamChain,
        most: u64,
    ) -> Result<Option<Self>, InputError> {
        let Some(held) = sectors.room_for(held_beside_a_stream()) else {
            return Ok(None);
        };
        let mut walked = Cursor::reading(sectors, chain, most);
        while walked.next_unit(sectors)?.is_some() {}
        let length = walked.next_stream_offset;
        Ok(Some(Self {
            sectors: Rc::clone(sectors),
            chain,
            length,
            cursor: RefCell::new(Cursor::reading(sectors, chain, length)),
            units: None,
            lies: RefCell::new(None),
            _held: held,
        }))
    }

    pub fn tail_from(
        self,
        from: u64,
        accounts: Option<&Accounts>,
    ) -> Result<Option<StreamTail<Self>>, InputError> {
        if from >= self.length {
            return Ok(None);
        }
        let mut lies = PlaceNoted::in_the(accounts);
        let mut cursor = Cursor::reading(&self.sectors, self.chain, self.length);
        while let Some(unit) = cursor.next_unit(&self.sectors)? {
            if let Some(unit) = unit.beyond(from) {
                lies.reads(&unit);
            }
        }
        Ok(Some(StreamTail::of(self, from, lies.0)))
    }

    pub fn begins_at(&self) -> Result<Option<u64>, InputError> {
        let first =
            Cursor::reading(&self.sectors, self.chain, self.length).next_unit(&self.sectors)?;
        Ok(first.map(|unit| unit.span.offset))
    }

    pub fn into_an_object(self) -> Option<Object<'o>> {
        let work = self.sectors.document().work();
        let reading_charged = ReadingCharged::within(self.sectors.memory(), 0)?;
        Some(Object::regenerable(Box::new(self), work, reading_charged))
    }

    pub fn read_apart(&self) -> Option<Self> {
        let sectors = &self.sectors;
        Some(Self {
            sectors: Rc::clone(sectors),
            chain: self.chain,
            length: self.length,
            cursor: RefCell::new(Cursor::reading(sectors, self.chain, self.length)),
            units: None,
            lies: RefCell::new(None),
            _held: sectors.room_for(held_beside_a_stream())?,
        })
    }
}

fn held_beside_a_stream() -> u64 {
    u64::try_from(size_of::<ChainedStream<'_>>())
        .unwrap_or(u64::MAX)
        .saturating_add(COLLECTION_ENTRY_BYTES)
}

pub struct StreamAlone<'o> {
    pub stream: ChainedStream<'o>,
    pub is_read_whole: bool,
    pub shares_what_another_holds: bool,
    pub lies_where_the_other_reading_puts_it: bool,
}

pub enum ReadAlone<'o> {
    Read(Box<StreamAlone<'o>>),
    SharesMoreThanMayBeReadAgain,
    WithoutMemory,
}

pub struct UnitsRead {
    followed: Visited,
    sectors: Visited,
    mini_sectors: Visited,
    bytes_that_may_be_read_again: u64,
}

pub const BITMAPS_OF_THE_UNITS_READ: u64 = 3;

impl UnitsRead {
    pub fn none_yet(charge: &VisitedCharge, bytes_that_may_be_read_again: u64) -> Self {
        Self {
            followed: Visited::new(charge),
            sectors: Visited::new(charge),
            mini_sectors: Visited::new(charge),
            bytes_that_may_be_read_again,
        }
    }

    fn may_read(&mut self, unit: i32, in_the_mini_stream: bool, bytes: u64) -> bool {
        let read = if in_the_mini_stream {
            &mut self.mini_sectors
        } else {
            &mut self.sectors
        };
        if read.first_visit(unit) {
            return true;
        }
        let left = self.bytes_that_may_be_read_again.checked_sub(bytes);
        self.bytes_that_may_be_read_again = left.unwrap_or(0);
        left.is_some()
    }
}

impl<'o> ChainedStream<'o> {
    pub fn read_alone(
        sectors: &Rc<Sectors<'o>>,
        chain: StreamChain,
        units_read: &mut UnitsRead,
        other_reading: Option<&Sectors<'_>>,
        accounts: Option<&Accounts>,
    ) -> Result<ReadAlone<'o>, InputError> {
        let mut lies = PlaceNoted::in_the(accounts);
        let before = units_read.bytes_that_may_be_read_again;
        let cleared = units_read.followed.cleared();
        sectors.charge_a_bitmap_cleared(cleared)?;
        let declared = u64::from(chain.declared_size);
        let mut cursor = Cursor::reading(sectors, chain, declared);
        let mut other = other_reading.map(|other| (other, Cursor::reading(other, chain, declared)));
        let mut length = 0u64;
        let mut whole = true;
        while cursor.left > 0 && units_read.followed.first_visit(cursor.current) {
            let number = cursor.current;
            let Some(unit) = cursor.next_unit(sectors)? else {
                break;
            };
            if !units_read.may_read(number, cursor.in_the_mini_stream, unit.taken) {
                return Ok(ReadAlone::SharesMoreThanMayBeReadAgain);
            }
            length = length.saturating_add(unit.taken);
            whole &= unit.lies_whole_in_the_document();
            lies.reads(&unit);
            other = match other {
                Some((reading, mut along)) => along
                    .next_unit(reading)?
                    .is_some_and(|its| (its.span, its.taken) == (unit.span, unit.taken))
                    .then_some((reading, along)),
                None => None,
            };
        }
        let Some(held) = sectors.room_for(held_beside_a_stream()) else {
            return Ok(ReadAlone::WithoutMemory);
        };
        Ok(ReadAlone::Read(Box::new(StreamAlone {
            stream: Self {
                sectors: Rc::clone(sectors),
                chain,
                length,
                cursor: RefCell::new(Cursor::reading(sectors, chain, length)),
                units: None,
                lies: lies.of_a_stream(chain, length, HowTheSectorsAreRead::of(sectors)),
                _held: held,
            },
            is_read_whole: whole && length >= declared,
            shares_what_another_holds: units_read.bytes_that_may_be_read_again < before,
            lies_where_the_other_reading_puts_it: cursor.left == 0
                && other.is_some_and(|(_, along)| along.left == 0),
        })))
    }

    pub fn knowing_where_its_units_lie(&self) -> Result<Option<Self>, InputError> {
        let Some(mut knowing) = self.read_apart() else {
            return Ok(None);
        };
        let mut units = ChargedList::within(self.sectors.memory());
        let mut cursor = Cursor::reading(&self.sectors, self.chain, self.length);
        loop {
            let unit = cursor.current;
            if cursor.next_unit(&self.sectors)?.is_none() {
                break;
            }
            if !self.sectors.kept(&mut units, unit) {
                return Ok(None);
            }
        }
        knowing.units = Some(units);
        Ok(Some(knowing))
    }

    fn cursor_before(&self, offset: u64) -> Cursor {
        let start = Cursor::reading(&self.sectors, self.chain, self.length);
        let unit_bytes = start.unit_bytes(&self.sectors);
        let Some((number, unit)) = self.units.as_ref().and_then(|units| {
            let number = offset.checked_div(unit_bytes)?;
            let unit = *units.as_slice().get(usize::try_from(number).ok()?)?;
            Some((number, unit))
        }) else {
            return start;
        };
        let before = number.saturating_mul(unit_bytes);
        Cursor {
            current: unit,
            left: self.length.saturating_sub(before),
            next_stream_offset: before,
            ..start
        }
    }
}

impl ObjectBytes for ChainedStream<'_> {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read(offset, into, Reading::First)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read(offset, into, Reading::Again)
    }
}

impl Regenerable for ChainedStream<'_> {
    fn release_reading_state(&self) {
        *self.cursor.borrow_mut() = Cursor::reading(&self.sectors, self.chain, self.length);
        self.sectors.a_stream_is_no_longer_read();
    }

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }

    fn may_tell_its_container_of_fragments(&self) -> bool {
        true
    }

    fn fragments_in_its_container(
        &self,
        sorted_starts: &[u64],
        apart: &ReadApart,
    ) -> Result<Vec<u64>, InputError> {
        let Some(sectors) = self
            .sectors
            .read_beyond_the_reference(apart.work.clone(), &apart.memory)
        else {
            return Ok(Vec::new());
        };
        let mut starts = sorted_starts.iter().copied().peekable();
        let mut units = Cursor::reading(&sectors, self.chain, self.length);
        let mut fragments = Vec::new();
        let mut broken_off = 0usize;
        let mut goes_on_at = None;
        while let Some(unit) = units.next_unit(&sectors)? {
            if goes_on_at != Some(unit.span.offset) {
                broken_off = fragments.len();
            }
            goes_on_at = unit.span.offset.checked_add(unit.taken);
            let unit_end = unit.stream_offset.saturating_add(unit.taken);
            while let Some(start) = starts.next_if(|start| *start < unit_end) {
                let within = start.saturating_sub(unit.stream_offset);
                fragments.push(unit.span.offset.saturating_add(within));
            }
        }
        fragments.truncate(broken_off);
        Ok(fragments)
    }

    fn where_it_lies(&self) -> Option<Box<WhereItLies>> {
        self.lies.borrow_mut().take()
    }

    fn waits_holding_only_its_place(&self) -> bool {
        self.sectors.a_waiting_stream_holds_only_its_place()
    }
}

impl ChainedStream<'_> {
    fn read(&self, offset: u64, into: &mut [u8], reading: Reading) -> Result<(), InputError> {
        let wanted = into.length();
        let beyond_the_end = InputError::BeyondTheEnd {
            offset,
            wanted,
            length: self.length,
        };
        if offset
            .checked_add(wanted)
            .is_none_or(|end| end > self.length)
        {
            return Err(beyond_the_end);
        }
        let mut cursor = self.cursor.borrow_mut();
        let is_ahead = |unit: Unit| {
            offset < unit.stream_offset
                || (self.units.is_some() && offset >= unit.stream_offset.saturating_add(unit.taken))
        };
        if cursor.current_unit.is_none_or(is_ahead) {
            *cursor = self.cursor_before(offset);
        }
        let mut filled = 0usize;
        while filled < into.len() {
            let at = offset.saturating_add(u64::try_from(filled).unwrap_or(u64::MAX));
            let unit = match cursor.current_unit {
                Some(unit) if at < unit.stream_offset.saturating_add(unit.taken) => unit,
                _ => match cursor.next_unit(&self.sectors)? {
                    Some(unit) => unit,
                    None => return Err(beyond_the_end),
                },
            };
            if at < unit.stream_offset {
                return Err(beyond_the_end);
            }
            let Some(rest) = into.get_mut(filled..) else {
                break;
            };
            filled = filled.saturating_add(self.copy_from_unit(unit, at, rest, reading)?);
        }
        Ok(())
    }

    fn copy_from_unit(
        &self,
        unit: Unit,
        at: u64,
        into: &mut [u8],
        reading: Reading,
    ) -> Result<usize, InputError> {
        let within = at.saturating_sub(unit.stream_offset);
        let available = unit.taken.saturating_sub(within);
        let copied = usize::try_from(available)
            .unwrap_or(usize::MAX)
            .min(into.len());
        let Some(into) = into.get_mut(..copied) else {
            return Ok(0);
        };
        let present = unit.span.present.min(unit.taken);
        let from_the_document = usize::try_from(present.saturating_sub(within))
            .unwrap_or(usize::MAX)
            .min(copied);
        let (stored, zeros) = into.split_at_mut(from_the_document);
        if !stored.is_empty() {
            let document = self.sectors.document();
            let from = unit.span.offset.saturating_add(within);
            match reading {
                Reading::First => document.read_at(from, stored)?,
                Reading::Again => document.read_again_at(from, stored)?,
            }
        }
        zeros.fill(0);
        Ok(copied)
    }
}

#[derive(Debug, Clone, Copy)]
struct Unit {
    span: Span,
    taken: u64,
    stream_offset: u64,
}

impl Unit {
    const fn lies_whole_in_the_document(&self) -> bool {
        self.span.present >= self.taken
    }

    fn beyond(self, from: u64) -> Option<Self> {
        let passed_over = from.saturating_sub(self.stream_offset);
        (passed_over < self.taken).then(|| Self {
            span: Span {
                offset: self.span.offset.saturating_add(passed_over),
                present: self.span.present.saturating_sub(passed_over),
                length: self.span.length.saturating_sub(passed_over),
            },
            taken: self.taken.saturating_sub(passed_over),
            stream_offset: self.stream_offset.saturating_add(passed_over),
        })
    }

    fn in_the_document(&self) -> (ObjectWindow, ObjectWindow) {
        let taken = self.taken.min(self.span.present);
        (
            ObjectWindow {
                offset: self.span.offset,
                length: taken,
            },
            ObjectWindow {
                offset: self.span.offset.saturating_add(taken),
                length: self.span.present.saturating_sub(taken),
            },
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HowTheSectorsAreRead {
    AsTheFormatStates,
    AsOnlyTheReferenceDoes,
}

impl HowTheSectorsAreRead {
    fn of(sectors: &Sectors<'_>) -> Self {
        let geometry = sectors.geometry();
        if geometry.read_by_the_format().reads_as(geometry) {
            Self::AsTheFormatStates
        } else {
            Self::AsOnlyTheReferenceDoes
        }
    }
}

struct PlaceNoted(Option<Box<WhereItLies>>);

impl PlaceNoted {
    fn in_the(accounts: Option<&Accounts>) -> Self {
        Self(accounts.map(|accounts| Box::new(WhereItLies::noted_in(Some(accounts)))))
    }

    fn reads(&mut self, unit: &Unit) {
        if let Some(lies) = &mut self.0 {
            let (taken, beside) = unit.in_the_document();
            lies.read_on_from(taken);
            lies.ends_beside(beside);
        }
    }

    fn of_a_stream(
        mut self,
        chain: StreamChain,
        length: u64,
        reading: HowTheSectorsAreRead,
    ) -> RefCell<Option<Box<WhereItLies>>> {
        if let Some(lies) = &mut self.0 {
            match reading {
                HowTheSectorsAreRead::AsTheFormatStates => {
                    if length < u64::from(chain.declared_size) {
                        lies.now_holds(Holds::LessThanItDeclares);
                    }
                }
                HowTheSectorsAreRead::AsOnlyTheReferenceDoes => {
                    lies.is_read_by(ReadBy::TheReferenceAlone);
                }
            }
        }
        RefCell::new(self.0)
    }
}

pub struct InsideAStream<'o> {
    bytes: Object<'o>,
    accounts: Option<Accounts>,
}

impl<'o> InsideAStream<'o> {
    pub fn of_a_stream_handed_on(bytes: Object<'o>, accounts: Option<&Accounts>) -> Self {
        Self {
            bytes,
            accounts: accounts.cloned(),
        }
    }
}

impl ObjectBytes for InsideAStream<'_> {
    fn length(&self) -> u64 {
        self.bytes.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.read_at(offset, into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.read_again_at(offset, into)
    }
}

impl Regenerable for InsideAStream<'_> {
    fn release_reading_state(&self) {
        self.bytes.release_reading_state();
    }

    fn most_reading_state_bytes(&self) -> u64 {
        self.bytes.most_reading_state_bytes()
    }

    fn may_tell_its_container_of_fragments(&self) -> bool {
        self.bytes.may_tell_its_container_of_fragments()
    }

    fn fragments_in_its_container(
        &self,
        sorted_starts: &[u64],
        apart: &ReadApart,
    ) -> Result<Vec<u64>, InputError> {
        self.bytes.fragments_in_its_container(sorted_starts, apart)
    }

    fn where_it_lies(&self) -> Option<Box<WhereItLies>> {
        let accounts = self.accounts.as_ref()?;
        Some(Box::new(WhereItLies::noted_in(Some(accounts))))
    }
}

struct Cursor {
    in_the_mini_stream: bool,
    current: i32,
    left: u64,
    next_stream_offset: u64,
    visited: Option<Visited>,
    current_unit: Option<Unit>,
}

impl Cursor {
    fn measuring(sectors: &Sectors<'_>, chain: StreamChain, charge: &VisitedCharge) -> Self {
        Self {
            visited: Some(Visited::new(charge)),
            ..Self::reading(sectors, chain, u64::from(chain.declared_size))
        }
    }

    fn reading(sectors: &Sectors<'_>, chain: StreamChain, length: u64) -> Self {
        Self {
            in_the_mini_stream: chain.declared_size < sectors.geometry().mini_stream_cutoff,
            current: chain.start,
            left: length,
            next_stream_offset: 0,
            visited: None,
            current_unit: None,
        }
    }

    const fn unit_bytes(&self, sectors: &Sectors<'_>) -> u64 {
        if self.in_the_mini_stream {
            sectors.geometry().mini_sector_bytes()
        } else {
            sectors.geometry().sector_bytes()
        }
    }

    fn next_unit(&mut self, sectors: &Sectors<'_>) -> Result<Option<Unit>, InputError> {
        if self.current < 0 || self.left == 0 || sectors.is_beyond_the_highest_unit(self.current) {
            return Ok(self.ended());
        }
        if self
            .visited
            .as_mut()
            .is_some_and(|visited| !visited.first_visit(self.current))
        {
            return Ok(self.ended());
        }
        sectors.charge_a_unit_walked()?;
        let (span, unit_bytes, next) = if self.in_the_mini_stream {
            let Some(span) = sectors.mini_span(MiniSector(self.current))? else {
                return Ok(self.ended());
            };
            let next = sectors.next_mini_sector(MiniSector(self.current))?.0;
            (span, sectors.geometry().mini_sector_bytes(), next)
        } else {
            let sector_bytes = sectors.geometry().sector_bytes();
            let Some(span) = sectors.span(Sector(self.current), sector_bytes) else {
                return Ok(self.ended());
            };
            let next = sectors.next_sector(Sector(self.current))?.0;
            (span, sector_bytes, next)
        };
        let taken = self.left.min(unit_bytes);
        let unit = Unit {
            span,
            taken,
            stream_offset: self.next_stream_offset,
        };
        self.left = self.left.saturating_sub(taken);
        self.next_stream_offset = self.next_stream_offset.saturating_add(taken);
        self.current = next;
        self.current_unit = Some(unit);
        Ok(Some(unit))
    }

    const fn ended(&mut self) -> Option<Unit> {
        self.current = -1;
        None
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use debar_matching::WorkMeter;

    use super::*;
    use crate::held_bytes::BoundedMemory;
    use crate::object::Object;
    use crate::ole2::header::{AS_THE_REFERENCE_READS, Geometry, HEADER_FAT_SECTORS};
    use crate::ole2::sectors::ChainOf;

    const SECTOR_BYTES: usize = 512;
    const STREAM_SECTORS: usize = 8;
    const DOCUMENT_BYTES: usize = 4 * 1024 * 1024;
    const FAT_SECTOR: u32 = 0xffff_fffd;
    const END_OF_CHAIN: u32 = 0xffff_fffe;
    const FREE: u32 = 0xffff_ffff;

    fn document() -> Vec<u8> {
        let mut document = vec![0u8; DOCUMENT_BYTES];
        let fat_at = SECTOR_BYTES;
        let mut entries = vec![FREE; SECTOR_BYTES / 4];
        for (sector, entry) in entries.iter_mut().enumerate().take(STREAM_SECTORS) {
            *entry = u32::try_from(sector + 1).unwrap();
        }
        entries[0] = FAT_SECTOR;
        entries[STREAM_SECTORS] = END_OF_CHAIN;
        for (slot, entry) in entries.iter().enumerate() {
            let at = fat_at + slot * 4;
            document[at..at + 4].copy_from_slice(&entry.to_le_bytes());
        }
        for sector in 1..=STREAM_SECTORS {
            let at = SECTOR_BYTES * (sector + 1);
            document[at..at + SECTOR_BYTES].fill(u8::try_from(sector).unwrap());
        }
        document
    }

    fn document_whose_chain_cycles_between_two_sectors() -> Vec<u8> {
        let mut document = document();
        let at = SECTOR_BYTES + 2 * 4;
        document[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
        document
    }

    fn geometry() -> Box<Geometry> {
        let mut header_fat_sectors = [Sector(-1); HEADER_FAT_SECTORS];
        header_fat_sectors[0] = Sector(0);
        Box::new(Geometry {
            sectors_hold: AS_THE_REFERENCE_READS,
            sector_shift: 9,
            mini_sector_shift: 6,
            mini_stream_cutoff: 4096,
            fat_sector_count: 1,
            first_directory_sector: Sector(-2),
            first_mini_fat_sector: Sector(-2),
            first_difat_sector: Sector(-2),
            header_fat_sectors,
            document_length: u64::try_from(DOCUMENT_BYTES).unwrap(),
            highest_unit_number: i64::try_from((DOCUMENT_BYTES - SECTOR_BYTES) >> 6).unwrap(),
        })
    }

    fn whole(stream: &ChainedStream<'_>) -> Vec<u8> {
        let mut bytes = vec![0u8; usize::try_from(stream.length()).unwrap()];
        stream.read_at(0, &mut bytes).unwrap();
        bytes
    }

    fn whole_chain() -> StreamChain {
        StreamChain {
            start: 1,
            declared_size: u32::try_from(STREAM_SECTORS * SECTOR_BYTES).unwrap(),
        }
    }

    #[test]
    fn every_sector_followed_to_measure_a_stream_counts_as_work_however_often_it_was_read() {
        let memory = BoundedMemory::bounded_by(None);
        let work = WorkMeter::unlimited();
        let sectors = Rc::new(Sectors::new(
            Object::held(document(), work.clone()),
            geometry(),
            &memory,
        ));
        ChainedStream::measured(Rc::clone(&sectors), whole_chain()).unwrap();

        let before = work.spent();
        ChainedStream::measured(sectors, whole_chain()).unwrap();

        assert!(work.spent() - before >= u64::try_from(STREAM_SECTORS).unwrap());
    }

    #[test]
    fn measuring_streams_that_share_a_chain_stops_once_the_work_is_spent() {
        let memory = BoundedMemory::bounded_by(None);
        let sectors = Rc::new(Sectors::new(
            Object::held(document(), WorkMeter::allowing(200)),
            geometry(),
            &memory,
        ));

        let measured = (0..100)
            .map(|_| ChainedStream::measured(Rc::clone(&sectors), whole_chain()))
            .take_while(Result::is_ok)
            .count();

        assert!(measured < 100);
    }

    #[test]
    fn a_stream_read_beyond_the_reference_waits_without_the_tables_it_was_measured_by() {
        let required = BoundedMemory::bounded_by(None);
        let extra = BoundedMemory::bounded_by(None);
        let work = WorkMeter::unlimited();
        let bytes = document();
        let bytes = bytes.as_slice();
        let sectors = Sectors::new(
            Object::borrowed(&bytes, work.clone()),
            geometry(),
            &required,
        );
        let apart = Rc::new(
            sectors
                .read_beyond_the_reference(WorkMeter::unlimited(), &extra)
                .unwrap(),
        );

        let stream = ChainedStream::measured(apart, whole_chain())
            .unwrap()
            .unwrap();
        let read = whole(&stream);
        let held_while_read = extra.held();
        stream.release_reading_state();

        assert!(extra.held() < held_while_read);
        assert!(stream.waits_holding_only_its_place());
        assert_eq!(whole(&stream), read);
        assert_eq!((required.held(), work.spent()), (0, 0));
    }

    #[test]
    fn a_measured_stream_holds_no_traversal_bitmap_and_reads_the_same_bytes_again() {
        let memory = BoundedMemory::bounded_by(None);
        let document = Object::held(document(), WorkMeter::unlimited());
        let sectors = Rc::new(Sectors::new(document, geometry(), &memory));
        let chain = StreamChain {
            start: 1,
            declared_size: u32::try_from(STREAM_SECTORS * SECTOR_BYTES).unwrap(),
        };
        let stream = ChainedStream::measured(sectors, chain).unwrap().unwrap();

        let first = whole(&stream);
        let charged_while_read = memory.held();
        stream.release_reading_state();
        let again = whole(&stream);

        assert!(stream.cursor.borrow().visited.is_none());
        assert!(charged_while_read < u64::try_from(DOCUMENT_BYTES / 64 / 8).unwrap());
        assert_eq!(first.len(), STREAM_SECTORS * SECTOR_BYTES);
        assert_eq!(first[..SECTOR_BYTES], [1u8; SECTOR_BYTES]);
        assert_eq!(again, first);
    }

    fn fragments_in(document: Vec<u8>, starts: &[u64]) -> Vec<u64> {
        let memory = BoundedMemory::bounded_by(None);
        let document = Object::held(document, WorkMeter::unlimited());
        let chain = StreamChain {
            start: 1,
            declared_size: u32::try_from(STREAM_SECTORS * SECTOR_BYTES).unwrap(),
        };
        let sectors = Rc::new(Sectors::new(document, geometry(), &memory));
        ChainedStream::measured(sectors, chain)
            .unwrap()
            .unwrap()
            .fragments_in_its_container(
                starts,
                &ReadApart {
                    work: WorkMeter::unlimited(),
                    memory: BoundedMemory::bounded_by(None),
                },
            )
            .unwrap()
    }

    fn document_whose_chain_goes_on_backwards_after_four_sectors() -> Vec<u8> {
        let mut document = document();
        for (sector, next) in [(4usize, 8u32), (8, 7), (7, 6), (6, 5), (5, END_OF_CHAIN)] {
            let at = SECTOR_BYTES + sector * 4;
            document[at..at + 4].copy_from_slice(&next.to_le_bytes());
        }
        document
    }

    #[test]
    fn only_what_starts_before_a_streams_last_break_is_a_fragment_in_its_document() {
        let starts = [0, 700, 2048, 3583, 3584, 4000];

        assert_eq!(fragments_in(document(), &starts), []);
        assert_eq!(
            fragments_in(
                document_whose_chain_goes_on_backwards_after_four_sectors(),
                &starts
            ),
            [1024, 1724, 4608, 4095]
        );
    }

    #[test]
    fn finding_a_streams_fragments_takes_nothing_from_its_document_or_its_work() {
        let work = WorkMeter::unlimited();
        let memory = BoundedMemory::bounded_by(Some(one_streams_charge()));
        let document = Object::held(
            document_whose_chain_goes_on_backwards_after_four_sectors(),
            work.clone(),
        );
        let sectors = Rc::new(Sectors::new(document, geometry(), &memory));
        let stream = ChainedStream::measured(sectors, whole_chain())
            .unwrap()
            .unwrap();
        let (spent, held) = (work.spent(), memory.held());
        let apart = ReadApart {
            work: WorkMeter::unlimited(),
            memory: BoundedMemory::bounded_by(None),
        };

        let fragments = stream.fragments_in_its_container(&[0], &apart).unwrap();

        assert_eq!(fragments, [1024]);
        assert_eq!((work.spent(), memory.held()), (spent, held));
        assert!(apart.work.spent() > 0);
    }

    fn read_remembering_within(memory: &BoundedMemory) -> Vec<u8> {
        let document = Object::held(document(), WorkMeter::unlimited());
        let sectors = Rc::new(Sectors::new(document, geometry(), memory));
        let chain = StreamChain {
            start: 1,
            declared_size: u32::try_from(STREAM_SECTORS * SECTOR_BYTES).unwrap(),
        };
        whole(&ChainedStream::measured(sectors, chain).unwrap().unwrap())
    }

    fn one_streams_charge() -> u64 {
        let memory = BoundedMemory::bounded_by(None);
        let document = Object::held(document(), WorkMeter::unlimited());
        let sectors = Sectors::new(document, geometry(), &memory);
        let held = sectors.room_for(
            u64::try_from(size_of::<ChainedStream<'_>>()).unwrap() + COLLECTION_ENTRY_BYTES,
        );
        let charge = sectors.visited_charge(0);
        assert!(held.is_some() && charge.is_some());
        memory.held()
    }

    #[test]
    fn a_document_whose_sector_tables_do_not_fit_its_memory_reads_the_same_bytes_unremembered() {
        let remembered = read_remembering_within(&BoundedMemory::bounded_by(None));
        let unremembered =
            read_remembering_within(&BoundedMemory::bounded_by(Some(one_streams_charge())));

        assert_eq!(unremembered, remembered);
    }

    fn chain_remembering_within(memory: &BoundedMemory) -> Vec<Sector> {
        let document = Object::held(document(), WorkMeter::unlimited());
        let mut geometry = geometry();
        geometry.first_directory_sector = Sector(1);
        let sectors = Sectors::new(document, geometry, memory);
        (0..u64::try_from(STREAM_SECTORS + 3).unwrap())
            .rev()
            .chain(0..u64::try_from(STREAM_SECTORS + 3).unwrap())
            .map(|steps| sectors.chain_from(ChainOf::Directory, steps).unwrap())
            .collect()
    }

    #[test]
    fn a_stream_whose_reading_does_not_fit_is_not_measured_and_its_refusal_is_kept_once() {
        let document = Object::held(document(), WorkMeter::unlimited());
        let sectors = Rc::new(Sectors::new(
            document,
            geometry(),
            &BoundedMemory::bounded_by(Some(0)),
        ));
        let chain = StreamChain {
            start: 1,
            declared_size: u32::try_from(STREAM_SECTORS * SECTOR_BYTES).unwrap(),
        };

        let measured = ChainedStream::measured(Rc::clone(&sectors), chain).unwrap();

        assert!(measured.is_none());
        assert!(sectors.take_reading_refused());
        assert!(!sectors.take_reading_refused());
    }

    #[test]
    fn a_chain_that_does_not_fit_its_memory_is_walked_to_the_same_sectors_unremembered() {
        let remembered = chain_remembering_within(&BoundedMemory::bounded_by(None));

        for most in [0, 64, 80, 200] {
            assert_eq!(
                chain_remembering_within(&BoundedMemory::bounded_by(Some(most))),
                remembered,
                "remembering within {most} bytes"
            );
        }
    }

    #[test]
    fn every_step_along_a_chain_costs_work_even_when_its_cache_is_built_again_after_a_yield() {
        const STEPS: u64 = 10_000;
        const LOOKUPS: u64 = 20;
        let work = WorkMeter::unlimited();
        let document = Object::held(
            document_whose_chain_cycles_between_two_sectors(),
            work.clone(),
        );
        let mut geometry = geometry();
        geometry.first_directory_sector = Sector(1);
        let sectors = Sectors::new(
            document,
            geometry,
            &BoundedMemory::bounded_by(Some(64 * 1024)),
        );

        for _ in 0..LOOKUPS {
            assert!(sectors.required(|| None::<()>).is_none());
            assert_eq!(
                sectors.chain_from(ChainOf::Directory, STEPS).unwrap(),
                Sector(1)
            );
        }

        assert!(
            work.spent() >= STEPS * LOOKUPS,
            "{} units for {} steps",
            work.spent(),
            STEPS * LOOKUPS
        );
    }
}
