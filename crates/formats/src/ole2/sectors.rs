use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::ChargedList;
use crate::held_bytes::{BoundedMemory, ChargedRoom, GrowingRoom};
use crate::little_endian::Fields;
use crate::object::Object;
use crate::ole2::header::{Geometry, HEADER_FAT_SECTORS};
use crate::ole2::visited::VisitedCharge;

pub const PIECE_BYTES: u64 = 512;
const TABLE_BYTES: usize = 512;
const ENTRIES_PER_PIECE: i32 = 128;
const FEW_ENTRIES: i32 = 8;
const FEW_ENTRIES_BYTES: usize = 32;
const FEW_OF_THE_FAT: i32 = 4;
const FEW_OF_THE_FAT_BYTES: usize = 16;
const PAST_THE_FAT: Sector = Sector(-10);
const UNREADABLE: Sector = Sector(-1);
const LARGEST_OFFSET: u64 = 0x7fff_ffff;
const MAP_ENTRY_BYTES: u64 = 64;
const SHARED_TABLE_BYTES: u64 = PIECE_BYTES + 16;
const BYTES_OF_A_TABLE: u64 = MAP_ENTRY_BYTES + SHARED_TABLE_BYTES;
const SECTOR_BYTES_KEPT: u64 = 4;
const FIRST_CHAIN_CAPACITY: usize = 4;
const UNITS_FOR_A_CHAIN_STEP: u64 = 4;
const UNITS_FOR_A_SECTOR_WALKED: u64 = 4;
const UNITS_FOR_A_MINI_SECTOR_WALKED: u64 = 6;
const UNITS_FOR_A_TABLE_NOT_AT_HAND: u64 = 5;
const UNITS_FOR_A_MINI_STREAM_SECTOR_NOT_AT_HAND: u64 = 1;
const UNITS_FOR_A_TABLE_READ: u64 = 24;
const UNITS_FOR_A_FEW_ENTRIES_READ: u64 = 12;
const BITMAP_BYTES_CLEARED_IN_A_UNIT: u64 = 256;
const UNITS_FOR_AN_ENTRY_KEPT: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sector(pub i32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MiniSector(pub i32);

impl Sector {
    pub fn from_field(field: u32) -> Self {
        Self(i32::from_ne_bytes(field.to_ne_bytes()))
    }

    pub const fn is_end(self) -> bool {
        self.0 < 0
    }
}

impl MiniSector {
    pub fn from_field(field: u32) -> Self {
        Self(i32::from_ne_bytes(field.to_ne_bytes()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub offset: u64,
    pub present: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainOf {
    Directory,
    MiniFat,
    MiniStream,
}

#[derive(Default)]
struct Chains {
    directory: Chain,
    mini_fat: Chain,
    mini_stream: Chain,
}

#[derive(Default)]
struct Chain {
    kept: Vec<Sector>,
    walked_to: WalkedTo,
}

#[derive(Debug, Clone, Copy)]
struct WalkedTo {
    step: u32,
    sector: Sector,
}

impl Default for WalkedTo {
    fn default() -> Self {
        Self {
            step: 0,
            sector: UNREADABLE,
        }
    }
}

impl Chains {
    const fn of(&mut self, of: ChainOf) -> &mut Chain {
        match of {
            ChainOf::Directory => &mut self.directory,
            ChainOf::MiniFat => &mut self.mini_fat,
            ChainOf::MiniStream => &mut self.mini_stream,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TablesKept {
    WhileTheDocumentIsRead,
    WhileAStreamIsRead,
}

type Piece = Option<Rc<[u8]>>;
type Pieces = BTreeMap<PlaceOfAPiece, Piece>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PlaceOfAPiece(u64);

impl PlaceOfAPiece {
    fn in_the_table(number: i32, piece: i32) -> Self {
        let half = |number: i32| u64::from(u32::from_ne_bytes(number.to_ne_bytes()));
        Self(half(number).wrapping_shl(32) | half(piece))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AllocationTable {
    Fat,
    MiniFat,
}

struct TableAtHand {
    first: i32,
    of: AllocationTable,
    entries: Entries,
}

#[derive(Clone, Copy)]
struct FewOfTheFat {
    index: i32,
    first: i32,
    entries: [u8; FEW_OF_THE_FAT_BYTES],
}

impl FewOfTheFat {
    fn of(table: &Table, index: i32, slot: i32) -> Option<Self> {
        let first = slot.saturating_sub(slot.checked_rem(FEW_OF_THE_FAT)?);
        let mut entries = [0; FEW_OF_THE_FAT_BYTES];
        for (slot, into) in (first..).zip(entries.as_chunks_mut().0) {
            *into = table.entry(slot)?.to_le_bytes();
        }
        Some(Self {
            index,
            first,
            entries,
        })
    }

    fn entry(&self, index: i32, slot: i32) -> Option<u32> {
        let within = slot.checked_sub(self.first)?;
        (index == self.index && (0..FEW_OF_THE_FAT).contains(&within))
            .then(|| entry_at(&self.entries, within))
    }
}

enum Entries {
    OfAPiece(Rc<[u8]>),
    AFew {
        first: u8,
        entries: [u8; FEW_ENTRIES_BYTES],
    },
}

impl Entries {
    fn at(&self, slot: i32) -> Option<u32> {
        let slot = slot_in_its_piece(slot);
        match self {
            Self::OfAPiece(entries) => Some(entry_at(entries, slot)),
            Self::AFew { first, entries } => {
                let within = slot.checked_sub(i32::from(*first))?;
                (0..FEW_ENTRIES)
                    .contains(&within)
                    .then(|| entry_at(entries, within))
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct MiniStreamSectorAtHand {
    steps: u32,
    is_in_the_document: bool,
    offset: u64,
}

impl MiniStreamSectorAtHand {
    const NONE_YET: Self = Self {
        steps: u32::MAX,
        is_in_the_document: false,
        offset: 0,
    };

    fn offset(&self) -> Option<u64> {
        self.is_in_the_document.then_some(self.offset)
    }
}

#[derive(Default)]
struct TablesRead {
    of_the_fat: Pieces,
    in_sectors: Pieces,
    at_hand: Option<TableAtHand>,
}

pub struct Sectors<'o> {
    document: Object<'o>,
    geometry: Box<Geometry>,
    tables: RefCell<TablesRead>,
    few_of_the_fat: Cell<Option<FewOfTheFat>>,
    last_mini_fat_table: Cell<Option<PlaceOfAPiece>>,
    chains: RefCell<Chains>,
    difat: RefCell<Chain>,
    mini_stream_start: Cell<Sector>,
    mini_stream_sector_at_hand: Cell<MiniStreamSectorAtHand>,
    remembered: RefCell<GrowingRoom>,
    bytes_of_chains: Cell<u64>,
    memory: BoundedMemory,
    reading_refused: Cell<bool>,
    tables_kept: TablesKept,
    _held_while_streams_wait: Option<ChargedRoom>,
    a_stream_not_read_whole: Cell<bool>,
}

impl<'o> Sectors<'o> {
    pub fn new(document: Object<'o>, geometry: Box<Geometry>, memory: &BoundedMemory) -> Self {
        Self {
            document,
            geometry,
            tables: RefCell::new(TablesRead::default()),
            few_of_the_fat: Cell::new(None),
            last_mini_fat_table: Cell::new(None),
            chains: RefCell::new(Chains::default()),
            difat: RefCell::new(Chain::default()),
            mini_stream_start: Cell::new(UNREADABLE),
            mini_stream_sector_at_hand: Cell::new(MiniStreamSectorAtHand::NONE_YET),
            remembered: RefCell::new(memory.growing_room()),
            bytes_of_chains: Cell::new(0),
            memory: memory.clone(),
            reading_refused: Cell::new(false),
            tables_kept: TablesKept::WhileTheDocumentIsRead,
            _held_while_streams_wait: None,
            a_stream_not_read_whole: Cell::new(false),
        }
    }

    pub fn read_again_by(&self, work: WorkMeter, memory: &BoundedMemory) -> Self {
        Self {
            mini_stream_start: self.mini_stream_start.clone(),
            ..Self::new(
                self.document.clone().read_again_and_metered_by(work),
                self.geometry.clone(),
                memory,
            )
        }
    }

    pub fn read_beyond_the_reference(
        &self,
        work: WorkMeter,
        memory: &BoundedMemory,
    ) -> Option<Self> {
        self.read_beyond_the_reference_as(self.geometry.clone(), work, memory)
    }

    pub fn read_beyond_the_reference_as(
        &self,
        geometry: Box<Geometry>,
        work: WorkMeter,
        memory: &BoundedMemory,
    ) -> Option<Self> {
        let its_own_bytes =
            u64::try_from(size_of::<Self>().saturating_add(size_of::<Geometry>())).ok()?;
        let held = memory.room_for(its_own_bytes)?;
        Some(Self {
            mini_stream_start: self.mini_stream_start.clone(),
            tables_kept: TablesKept::WhileAStreamIsRead,
            _held_while_streams_wait: Some(held),
            ..Self::new(
                self.document.clone().read_again_and_metered_by(work),
                geometry,
                memory,
            )
        })
    }

    pub fn a_stream_is_no_longer_read(&self) {
        match self.tables_kept {
            TablesKept::WhileTheDocumentIsRead => {}
            TablesKept::WhileAStreamIsRead => self.forget_the_tables(),
        }
    }

    pub fn a_waiting_stream_holds_only_its_place(&self) -> bool {
        self.tables_kept == TablesKept::WhileAStreamIsRead
            && self.document.is_read_from_the_scanned_input()
    }

    pub fn charge_a_sector_walked(&self) -> Result<(), InputError> {
        self.document
            .work()
            .charge_within_the_budget(UNITS_FOR_A_SECTOR_WALKED)
    }

    pub fn charge_a_mini_sector_walked(&self) -> Result<(), InputError> {
        self.document
            .work()
            .charge_within_the_budget(UNITS_FOR_A_MINI_SECTOR_WALKED)
    }

    pub fn charge_a_bitmap_cleared(&self, bytes: u64) -> Result<(), InputError> {
        self.document
            .work()
            .charge_within_the_budget(bytes.div_ceil(BITMAP_BYTES_CLEARED_IN_A_UNIT))
    }

    pub fn charge_an_entry_kept(&self) -> Result<(), InputError> {
        self.document
            .work()
            .charge_within_the_budget(UNITS_FOR_AN_ENTRY_KEPT)
    }

    pub const fn geometry(&self) -> &Geometry {
        &self.geometry
    }

    pub const fn document(&self) -> &Object<'o> {
        &self.document
    }

    pub fn visited_charge_for_each_of(&self, bitmaps: u64) -> Option<VisitedCharge> {
        let highest = self.geometry.highest_unit_number;
        self.required(|| VisitedCharge::for_each_of(bitmaps, &self.memory, highest))
    }

    pub fn visited_charge(&self, held_beside: u64) -> Option<VisitedCharge> {
        let highest = self.geometry.highest_unit_number;
        self.required(|| VisitedCharge::within(&self.memory, highest, held_beside))
    }

    pub fn room_for(&self, bytes: u64) -> Option<ChargedRoom> {
        self.required(|| self.memory.room_for(bytes))
    }

    #[must_use]
    pub fn kept<T>(&self, list: &mut ChargedList<T>, item: T) -> bool {
        self.required(|| list.room_for_one_more().then_some(()))
            .is_some()
            && list.pushed(item)
    }

    pub fn required<T>(&self, mut attempt: impl FnMut() -> Option<T>) -> Option<T> {
        let held = attempt().or_else(|| {
            self.forget_what_is_remembered();
            attempt()
        });
        if held.is_none() {
            self.reading_refused.set(true);
        }
        held
    }

    fn forget_what_is_remembered(&self) {
        self.forget_the_tables();
        match self.tables_kept {
            TablesKept::WhileTheDocumentIsRead => self.forget_the_chains(),
            TablesKept::WhileAStreamIsRead => {}
        }
    }

    pub fn follow_the_mini_stream_to_its_end(&self) -> Result<(), InputError> {
        let sectors_at_most = self
            .geometry
            .document_length
            .checked_div(self.geometry.sector_bytes())
            .unwrap_or(0);
        self.chain_from(ChainOf::MiniStream, sectors_at_most)?;
        self.chain_from(ChainOf::MiniFat, sectors_at_most)?;
        Ok(())
    }

    fn forget_the_tables(&self) {
        let (Ok(mut tables), Ok(mut remembered)) = (
            self.tables.try_borrow_mut(),
            self.remembered.try_borrow_mut(),
        ) else {
            return;
        };
        *tables = TablesRead::default();
        self.few_of_the_fat.set(None);
        self.last_mini_fat_table.set(None);
        remembered.shrunk_to(self.bytes_of_chains.get());
    }

    fn forget_the_chains(&self) {
        let (Ok(mut chains), Ok(mut difat), Ok(mut remembered)) = (
            self.chains.try_borrow_mut(),
            self.difat.try_borrow_mut(),
            self.remembered.try_borrow_mut(),
        ) else {
            return;
        };
        self.mini_stream_sector_at_hand
            .set(MiniStreamSectorAtHand::NONE_YET);
        *chains = Chains::default();
        *difat = Chain::default();
        let of_tables = remembered
            .charged()
            .saturating_sub(self.bytes_of_chains.take());
        remembered.shrunk_to(of_tables);
    }

    pub fn take_reading_refused(&self) -> bool {
        self.reading_refused.replace(false)
    }

    pub fn note_reading_refused(&self) {
        self.reading_refused.set(true);
    }

    pub fn note_a_stream_not_read_whole(&self) {
        self.a_stream_not_read_whole.set(true);
    }

    pub const fn a_stream_was_not_read_whole(&self) -> bool {
        self.a_stream_not_read_whole.get()
    }

    pub const fn memory(&self) -> &BoundedMemory {
        &self.memory
    }

    pub fn set_mini_stream_start(&self, start: Sector) {
        self.mini_stream_start.set(start);
        self.mini_stream_sector_at_hand
            .set(MiniStreamSectorAtHand::NONE_YET);
    }

    pub fn is_beyond_the_highest_unit(&self, number: i32) -> bool {
        i64::from(number) > self.geometry.highest_unit_number
    }

    pub fn span(&self, sector: Sector, length: u64) -> Option<Span> {
        let number = u64::try_from(sector.0).ok()?;
        let shifted = number.checked_shl(self.geometry.sector_shift)?;
        let data_start = self.geometry.data_start();
        let offset = if shifted >= LARGEST_OFFSET.saturating_sub(data_start) {
            LARGEST_OFFSET.saturating_sub(length)
        } else {
            shifted.saturating_add(data_start)
        };
        let document_length = self.geometry.document_length;
        if offset >= document_length {
            return None;
        }
        Some(Span {
            offset,
            present: length.min(document_length.saturating_sub(offset)),
            length,
        })
    }

    pub fn piece(&self, sector: Sector, piece: i32) -> Option<Span> {
        let within = u64::try_from(piece).ok()?.checked_mul(PIECE_BYTES)?;
        let first = self.span(sector, PIECE_BYTES)?;
        let offset = first.offset.checked_add(within)?;
        let document_length = self.geometry.document_length;
        (offset < document_length).then(|| Span {
            offset,
            present: PIECE_BYTES.min(document_length.saturating_sub(offset)),
            length: PIECE_BYTES,
        })
    }

    pub fn mini_span(&self, mini: MiniSector) -> Result<Option<Span>, InputError> {
        let Ok(number) = u64::try_from(mini.0) else {
            return Ok(None);
        };
        let Geometry {
            sector_shift,
            mini_sector_shift,
            ..
        } = *self.geometry;
        let in_a_sector = sector_shift.saturating_sub(mini_sector_shift);
        let steps = number.checked_shr(in_a_sector).unwrap_or(0);
        let first_in_the_sector = steps.checked_shl(in_a_sector).unwrap_or(0);
        let within = number
            .saturating_sub(first_in_the_sector)
            .saturating_mul(self.geometry.mini_sector_bytes());
        let Some(sector_offset) = self.offset_of_a_mini_stream_sector(steps)? else {
            return Ok(None);
        };
        let offset = sector_offset.saturating_add(within);
        let length = self.geometry.mini_sector_bytes();
        let present = length.min(self.geometry.document_length.saturating_sub(offset));
        Ok(Some(Span {
            offset,
            present,
            length,
        }))
    }

    fn offset_of_a_mini_stream_sector(&self, steps: u64) -> Result<Option<u64>, InputError> {
        let at_hand = self.mini_stream_sector_at_hand.get();
        if u64::from(at_hand.steps) == steps
            && self.chain_is_kept_as_far_as_it_can_be(ChainOf::MiniStream, at_hand.steps)
        {
            return Ok(at_hand.offset());
        }
        self.document
            .work()
            .charge_within_the_budget(UNITS_FOR_A_MINI_STREAM_SECTOR_NOT_AT_HAND)?;
        let sector = self.chain_from(ChainOf::MiniStream, steps)?;
        let span = self.span(sector, self.geometry.sector_bytes());
        self.mini_stream_sector_at_hand
            .set(
                u32::try_from(steps).map_or(MiniStreamSectorAtHand::NONE_YET, |steps| {
                    MiniStreamSectorAtHand {
                        steps,
                        is_in_the_document: span.is_some(),
                        offset: span.map_or(0, |span| span.offset),
                    }
                }),
            );
        Ok(span.map(|span| span.offset))
    }

    pub fn read(&self, span: Span) -> Result<Vec<u8>, InputError> {
        let mut bytes = vec![0u8; usize::try_from(span.length).unwrap_or(0)];
        let present = usize::try_from(span.present).unwrap_or(0);
        if present > 0
            && let Some(into) = bytes.get_mut(..present)
        {
            self.document.read_at(span.offset, into)?;
        }
        Ok(bytes)
    }

    #[inline]
    pub fn next_sector(&self, sector: Sector) -> Result<Sector, InputError> {
        if let Some(next) = self.entry_at_hand(AllocationTable::Fat, sector.0) {
            return Ok(Sector::from_field(next));
        }
        if sector.is_end() {
            return Ok(sector);
        }
        let entries = self.geometry.sectors_hold.table_entries;
        let table_index = sector.0.checked_div(entries).unwrap_or(0);
        let slot = sector.0.checked_rem(entries).unwrap_or(0);
        if i64::from(table_index) > i64::from(self.geometry.fat_sector_count) {
            return Ok(PAST_THE_FAT);
        }
        Ok(self
            .entry_of(AllocationTable::Fat, table_index, slot)?
            .map_or(UNREADABLE, Sector::from_field))
    }

    #[inline]
    pub fn next_mini_sector(&self, mini: MiniSector) -> Result<MiniSector, InputError> {
        if let Some(next) = self.entry_at_hand(AllocationTable::MiniFat, mini.0) {
            return Ok(MiniSector::from_field(next));
        }
        if mini.0 < 0 {
            return Ok(mini);
        }
        let entries = self.geometry.sectors_hold.table_entries;
        let table_index = mini.0.checked_div(entries).unwrap_or(0);
        let slot = mini.0.checked_rem(entries).unwrap_or(0);
        Ok(self
            .entry_of(AllocationTable::MiniFat, table_index, slot)?
            .map_or(MiniSector(UNREADABLE.0), MiniSector::from_field))
    }

    pub fn chain_from(&self, of: ChainOf, steps: u64) -> Result<Sector, InputError> {
        let start = match of {
            ChainOf::Directory => self.geometry.first_directory_sector,
            ChainOf::MiniFat => self.geometry.first_mini_fat_sector,
            ChainOf::MiniStream => self.mini_stream_start.get(),
        };
        let mut chains = self.chains.borrow_mut();
        self.step_along(chains.of(of), start, steps, Self::next_sector)
    }

    fn step_along(
        &self,
        chain: &mut Chain,
        start: Sector,
        steps: u64,
        next: impl Fn(&Self, Sector) -> Result<Sector, InputError>,
    ) -> Result<Sector, InputError> {
        let wanted = usize::try_from(steps).unwrap_or(usize::MAX);
        if chain.kept.is_empty() && self.room_for_one_more(&mut chain.kept, SECTOR_BYTES_KEPT) {
            chain.kept.push(start);
        }
        while chain.kept.len() <= wanted {
            let Some(last) = chain.kept.last().copied() else {
                break;
            };
            if last.is_end() {
                return Ok(last);
            }
            if !self.room_for_one_more(&mut chain.kept, SECTOR_BYTES_KEPT) {
                break;
            }
            chain.kept.push(self.stepped_on(&next, last)?);
        }
        if let Some(kept) = chain.kept.get(wanted) {
            return Ok(*kept);
        }
        let wanted = u32::try_from(wanted).unwrap_or(u32::MAX);
        self.walked_past_the_kept(chain, start, wanted, next)
    }

    fn walked_past_the_kept(
        &self,
        chain: &mut Chain,
        start: Sector,
        wanted: u32,
        next: impl Fn(&Self, Sector) -> Result<Sector, InputError>,
    ) -> Result<Sector, InputError> {
        let last_kept = chain
            .kept
            .len()
            .checked_sub(1)
            .and_then(|last| {
                Some(WalkedTo {
                    step: u32::try_from(last).ok()?,
                    sector: *chain.kept.get(last)?,
                })
            })
            .unwrap_or(WalkedTo {
                step: 0,
                sector: start,
            });
        let mut at = match chain.walked_to {
            walked if walked.step <= wanted && walked.step > last_kept.step => walked,
            _ => last_kept,
        };
        while at.step < wanted && !at.sector.is_end() {
            at = WalkedTo {
                step: at.step.saturating_add(1),
                sector: self.stepped_on(&next, at.sector)?,
            };
        }
        chain.walked_to = at;
        Ok(at.sector)
    }

    fn stepped_on(
        &self,
        next: &impl Fn(&Self, Sector) -> Result<Sector, InputError>,
        sector: Sector,
    ) -> Result<Sector, InputError> {
        self.document
            .work()
            .charge_within_the_budget(UNITS_FOR_A_CHAIN_STEP)?;
        next(self, sector)
    }

    fn room_for_one_more<T>(&self, remembered: &mut Vec<T>, bytes_each: u64) -> bool {
        if remembered.len() < remembered.capacity() {
            return true;
        }
        let bytes = bytes_to_keep_more(remembered, bytes_each);
        if !self.remember(bytes) {
            return false;
        }
        self.bytes_of_chains
            .set(self.bytes_of_chains.get().saturating_add(bytes));
        remembered.reserve_exact(capacity_to_add(remembered));
        true
    }

    fn remember(&self, bytes: u64) -> bool {
        self.remembered.borrow_mut().grown_by(bytes)
    }

    #[inline]
    fn entry_at_hand(&self, of: AllocationTable, number: i32) -> Option<u32> {
        let tables = self.tables.borrow();
        let table = tables.at_hand.as_ref()?;
        let within = number.checked_sub(table.first)?;
        let entries = ENTRIES_PER_PIECE.min(self.geometry.sectors_hold.table_entries);
        if table.of != of || !(0..entries).contains(&within) {
            return None;
        }
        self.would_find_no_better(table)
            .then(|| table.entries.at(within))?
    }

    fn first_in_a_piece(&self, index: i32, piece: i32) -> i32 {
        index
            .saturating_mul(self.geometry.sectors_hold.table_entries)
            .saturating_add(piece.saturating_mul(ENTRIES_PER_PIECE))
    }

    fn entry_of(
        &self,
        of: AllocationTable,
        index: i32,
        slot: i32,
    ) -> Result<Option<u32>, InputError> {
        if let Some(entry) = self.entry_of_a_table_kept(of, index, slot)? {
            return Ok(Some(entry));
        }
        self.entry_not_at_hand(of, index, slot)
    }

    fn entry_of_a_table_kept(
        &self,
        of: AllocationTable,
        index: i32,
        slot: i32,
    ) -> Result<Option<u32>, InputError> {
        let piece = piece_holding(slot);
        let mut tables = self.tables.borrow_mut();
        let TablesRead {
            of_the_fat,
            in_sectors,
            at_hand,
        } = &mut *tables;
        let (number, tables) = match of {
            AllocationTable::Fat => (index, of_the_fat),
            AllocationTable::MiniFat => {
                let chains = self.chains.borrow();
                let kept = usize::try_from(index)
                    .ok()
                    .and_then(|index| chains.mini_fat.kept.get(index));
                let Some(sector) = kept else {
                    return Ok(None);
                };
                (sector.0, in_sectors)
            }
        };
        let Some(Some(entries)) = tables.get(&PlaceOfAPiece::in_the_table(number, piece)) else {
            return Ok(None);
        };
        self.document
            .work()
            .charge_within_the_budget(UNITS_FOR_A_TABLE_NOT_AT_HAND)?;
        *at_hand = Some(TableAtHand {
            first: self.first_in_a_piece(index, piece),
            of,
            entries: Entries::OfAPiece(Rc::clone(entries)),
        });
        Ok(Some(entry_at(entries, slot_in_its_piece(slot))))
    }

    #[cold]
    fn entry_not_at_hand(
        &self,
        of: AllocationTable,
        index: i32,
        slot: i32,
    ) -> Result<Option<u32>, InputError> {
        if of == AllocationTable::Fat {
            let few = self.few_of_the_fat.get();
            if let Some(entry) = few.and_then(|few| few.entry(index, slot))
                && !self.memory.has_room_for(BYTES_OF_A_TABLE)
            {
                return Ok(Some(entry));
            }
        }
        let displaced = {
            let at_hand = self.tables.borrow_mut().at_hand.take();
            at_hand.filter(|_| of == AllocationTable::Fat)
        };
        self.document
            .work()
            .charge_within_the_budget(UNITS_FOR_A_TABLE_NOT_AT_HAND)?;
        let table = match of {
            AllocationTable::Fat => self.fat_table(index, slot)?,
            AllocationTable::MiniFat => {
                let steps = u64::try_from(index).unwrap_or(0);
                self.mini_fat_table(self.chain_from(ChainOf::MiniFat, steps)?, slot)?
            }
        };
        let entry = table.entry(slot);
        if of == AllocationTable::Fat && table.is_a_few_entries() {
            self.few_of_the_fat
                .set(FewOfTheFat::of(&table, index, slot));
            self.tables.borrow_mut().at_hand = displaced;
            return Ok(entry);
        }
        let piece = piece_holding(slot);
        let stays_true = table.is_remembered || table.is_a_few_entries();
        if let Some(entries) = table.entries
            && stays_true
        {
            self.tables.borrow_mut().at_hand = Some(TableAtHand {
                first: self.first_in_a_piece(index, piece),
                of,
                entries,
            });
        }
        Ok(entry)
    }

    fn would_find_no_better(&self, table: &TableAtHand) -> bool {
        let is_a_whole_piece = matches!(table.entries, Entries::OfAPiece(_));
        let its_place_is_kept = match table.of {
            AllocationTable::Fat => true,
            AllocationTable::MiniFat => {
                let entries = self.geometry.sectors_hold.table_entries;
                let index = table.first.checked_div(entries).unwrap_or(0);
                u32::try_from(index).is_ok_and(|index| {
                    self.chain_is_kept_as_far_as_it_can_be(ChainOf::MiniFat, index)
                })
            }
        };
        its_place_is_kept && (is_a_whole_piece || !self.memory.has_room_for(BYTES_OF_A_TABLE))
    }

    fn chain_is_kept_as_far_as_it_can_be(&self, of: ChainOf, step: u32) -> bool {
        self.chains.try_borrow_mut().is_ok_and(|mut chains| {
            let kept = &chains.of(of).kept;
            usize::try_from(step).is_ok_and(|step| step < kept.len())
                || (kept.len() == kept.capacity()
                    && !self
                        .memory
                        .has_room_for(bytes_to_keep_more(kept, SECTOR_BYTES_KEPT)))
        })
    }

    fn mini_fat_table(&self, sector: Sector, slot: i32) -> Result<Table, InputError> {
        let place = PlaceOfAPiece::in_the_table(sector.0, piece_holding(slot));
        let is_new = !self.tables.borrow().in_sectors.contains_key(&place);
        if is_new
            && !self.memory.has_room_for(BYTES_OF_A_TABLE)
            && let Some(span) = self.piece(sector, piece_holding(slot))
            && let Some(mut room) = self.room_of_the_last_mini_fat_table()
            && let Some(into) = Rc::get_mut(&mut room)
        {
            self.read_a_table(span, into)?;
            let read: Piece = Some(room);
            self.tables
                .borrow_mut()
                .in_sectors
                .insert(place, read.clone());
            self.last_mini_fat_table.set(Some(place));
            return Ok(Table::remembered(read));
        }
        let table = self.table(sector, slot)?;
        if is_new && table.is_remembered && table.entries.is_some() {
            self.last_mini_fat_table.set(Some(place));
        }
        Ok(table)
    }

    fn room_of_the_last_mini_fat_table(&self) -> Option<Rc<[u8]>> {
        let place = self.last_mini_fat_table.take()?;
        let tables = &mut self.tables.borrow_mut().in_sectors;
        let entries = tables.get_mut(&place)?.as_mut()?;
        Rc::get_mut(entries)?;
        tables.remove(&place)?
    }

    fn read_a_table(&self, span: Span, into: &mut [u8]) -> Result<(), InputError> {
        self.document
            .work()
            .charge_within_the_budget(UNITS_FOR_A_TABLE_READ)?;
        let present = usize::try_from(span.present).unwrap_or(0).min(into.len());
        let (stored, zeros) = into.split_at_mut(present);
        if !stored.is_empty() {
            self.document.read_at(span.offset, stored)?;
        }
        zeros.fill(0);
        Ok(())
    }

    fn table(&self, sector: Sector, slot: i32) -> Result<Table, InputError> {
        let piece = piece_holding(slot);
        let place = PlaceOfAPiece::in_the_table(sector.0, piece);
        if let Some(remembered) = self.tables.borrow().in_sectors.get(&place) {
            return Ok(Table::remembered(remembered.clone()));
        }
        let Some(span) = self.piece(sector, piece) else {
            let is_remembered = self.remember(MAP_ENTRY_BYTES);
            if is_remembered {
                self.tables.borrow_mut().in_sectors.insert(place, None);
            }
            return Ok(Table {
                entries: None,
                is_remembered,
            });
        };
        if !self.memory.has_room_for(BYTES_OF_A_TABLE) {
            return self.a_few_entries(span, slot);
        }
        let mut table = [0u8; TABLE_BYTES];
        self.read_a_table(span, &mut table)?;
        let read: Rc<[u8]> = Rc::from(table.as_slice());
        if !self.remember(BYTES_OF_A_TABLE) {
            drop(read);
            return self.a_few_entries(span, slot);
        }
        self.tables
            .borrow_mut()
            .in_sectors
            .insert(place, Some(Rc::clone(&read)));
        Ok(Table::remembered(Some(read)))
    }

    fn a_few_entries(&self, piece: Span, slot: i32) -> Result<Table, InputError> {
        self.document
            .work()
            .charge_within_the_budget(UNITS_FOR_A_FEW_ENTRIES_READ)?;
        let slot = slot_in_its_piece(slot);
        let first = slot.saturating_sub(slot.checked_rem(FEW_ENTRIES).unwrap_or(0));
        let before = u64::try_from(first).unwrap_or(0).saturating_mul(4);
        let mut entries = [0u8; FEW_ENTRIES_BYTES];
        let present = usize::try_from(piece.present.saturating_sub(before))
            .unwrap_or(usize::MAX)
            .min(FEW_ENTRIES_BYTES);
        if present > 0
            && let Some(into) = entries.get_mut(..present)
        {
            self.document
                .read_at(piece.offset.saturating_add(before), into)?;
        }
        Ok(Table {
            entries: Some(Entries::AFew {
                first: u8::try_from(first).unwrap_or(u8::MAX),
                entries,
            }),
            is_remembered: false,
        })
    }

    fn fat_table(&self, table_index: i32, slot: i32) -> Result<Table, InputError> {
        let place = PlaceOfAPiece::in_the_table(table_index, piece_holding(slot));
        if let Some(remembered) = self.tables.borrow().of_the_fat.get(&place) {
            return Ok(Table::remembered(remembered.clone()));
        }
        let table = match self.fat_sector_holding(table_index)? {
            Some(sector) => self.table(sector, slot)?,
            None => Table::remembered(None),
        };
        let is_kept_as_the_fat_table = table.is_remembered && self.remember(MAP_ENTRY_BYTES);
        if is_kept_as_the_fat_table {
            self.tables
                .borrow_mut()
                .of_the_fat
                .insert(place, table.piece());
        }
        Ok(Table {
            is_remembered: is_kept_as_the_fat_table,
            ..table
        })
    }

    fn fat_sector_holding(&self, table_index: i32) -> Result<Option<Sector>, InputError> {
        let in_header = usize::try_from(table_index).ok();
        if let Some(sector) = in_header.and_then(|slot| self.geometry.header_fat_sectors.get(slot))
        {
            return Ok(Some(*sector));
        }
        let header_count = i32::try_from(HEADER_FAT_SECTORS).unwrap_or(i32::MAX);
        let beyond = table_index.saturating_sub(header_count);
        let entries = self.fat_sectors_in_a_difat_sector();
        let difat_steps = beyond.checked_div(entries).unwrap_or(0);
        let slot = beyond.checked_rem(entries).unwrap_or(0);
        let difat = self.difat_sector(usize::try_from(difat_steps).unwrap_or(0))?;
        Ok(self.table(difat, slot)?.entry(slot).map(Sector::from_field))
    }
}

impl Sectors<'_> {
    fn difat_sector(&self, position: usize) -> Result<Sector, InputError> {
        let steps = u64::try_from(position).unwrap_or(u64::MAX);
        let start = self.geometry.first_difat_sector;
        let mut difat = self.difat.borrow_mut();
        self.step_along(&mut difat, start, steps, Self::next_difat_sector)
    }

    fn next_difat_sector(&self, sector: Sector) -> Result<Sector, InputError> {
        let slot = self.fat_sectors_in_a_difat_sector();
        Ok(self
            .table(sector, slot)?
            .entry(slot)
            .map_or(UNREADABLE, Sector::from_field))
    }

    fn fat_sectors_in_a_difat_sector(&self) -> i32 {
        self.geometry.sectors_hold.table_entries.saturating_sub(1)
    }
}

struct Table {
    entries: Option<Entries>,
    is_remembered: bool,
}

impl Table {
    const fn is_a_few_entries(&self) -> bool {
        matches!(self.entries, Some(Entries::AFew { .. }))
    }

    fn remembered(piece: Piece) -> Self {
        Self {
            entries: piece.map(Entries::OfAPiece),
            is_remembered: true,
        }
    }

    fn piece(&self) -> Piece {
        match &self.entries {
            Some(Entries::OfAPiece(entries)) => Some(Rc::clone(entries)),
            Some(Entries::AFew { .. }) | None => None,
        }
    }

    fn entry(&self, slot: i32) -> Option<u32> {
        self.entries.as_ref()?.at(slot)
    }
}

fn capacity_to_add<T>(kept: &Vec<T>) -> usize {
    kept.capacity().max(FIRST_CHAIN_CAPACITY)
}

fn bytes_to_keep_more<T>(kept: &Vec<T>, bytes_each: u64) -> u64 {
    u64::try_from(capacity_to_add(kept))
        .unwrap_or(u64::MAX)
        .saturating_mul(bytes_each)
}

fn piece_holding(slot: i32) -> i32 {
    slot.checked_div(ENTRIES_PER_PIECE).unwrap_or(0)
}

fn slot_in_its_piece(slot: i32) -> i32 {
    slot.checked_rem(ENTRIES_PER_PIECE).unwrap_or(0)
}

fn entry_at(table: &[u8], slot: i32) -> u32 {
    let at = usize::try_from(slot).unwrap_or(0).saturating_mul(4);
    Fields::of(table).u32_at(at)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;
    use crate::ole2::header::AS_THE_REFERENCE_READS;
    use crate::ole2::stream_bytes::{ChainedStream, StreamChain};

    const SECTOR_BYTES: usize = 512;
    const FAT_SECTOR: usize = 0;
    const FIRST_MINI_TABLE: usize = 1;
    const MINI_TABLES: usize = 4;
    const FIRST_OF_THE_MINI_STREAM: usize = FIRST_MINI_TABLE + MINI_TABLES;
    const SECTORS_OF_THE_MINI_STREAM: usize = 64;
    const SECTORS: usize = FIRST_OF_THE_MINI_STREAM + SECTORS_OF_THE_MINI_STREAM;
    const MINI_SECTORS_IN_A_TABLE: i32 = 128;
    const END_OF_CHAIN: u32 = 0xffff_fffe;
    const AMPLE: u64 = 64 * 1024;

    fn number(count: usize) -> i32 {
        i32::try_from(count).unwrap()
    }

    fn document() -> Vec<u8> {
        let mut document = vec![0u8; SECTOR_BYTES * (1 + SECTORS)];
        let mut put = |sector: usize, slot: usize, entry: u32| {
            let at = SECTOR_BYTES * (1 + sector) + slot * 4;
            document[at..at + 4].copy_from_slice(&entry.to_le_bytes());
        };
        for sector in FIRST_MINI_TABLE..SECTORS {
            let is_last = [FIRST_OF_THE_MINI_STREAM, SECTORS].contains(&(sector + 1));
            let next = u32::try_from(sector + 1).unwrap();
            put(
                FAT_SECTOR,
                sector,
                if is_last { END_OF_CHAIN } else { next },
            );
        }
        for mini in 0..MINI_TABLES * 128 {
            let next = u32::try_from(mini + 1).unwrap();
            put(FIRST_MINI_TABLE + mini / 128, mini % 128, next);
        }
        document
    }

    fn sectors_within(memory: &BoundedMemory, work: &WorkMeter) -> Sectors<'static> {
        sectors_whose_mini_tables_start_at(FIRST_MINI_TABLE, memory, work)
    }

    fn sectors_whose_mini_tables_start_at(
        first_mini_table: usize,
        memory: &BoundedMemory,
        work: &WorkMeter,
    ) -> Sectors<'static> {
        let document = document();
        let length = document.len();
        let mut header_fat_sectors = [UNREADABLE; HEADER_FAT_SECTORS];
        header_fat_sectors[0] = Sector(number(FAT_SECTOR));
        let geometry = Box::new(Geometry {
            sectors_hold: AS_THE_REFERENCE_READS,
            sector_shift: 9,
            mini_sector_shift: 6,
            mini_stream_cutoff: 1 << 20,
            fat_sector_count: 1,
            first_directory_sector: UNREADABLE,
            first_mini_fat_sector: Sector(number(first_mini_table)),
            first_difat_sector: UNREADABLE,
            header_fat_sectors,
            document_length: u64::try_from(length).unwrap(),
            highest_unit_number: i64::try_from(length / 64).unwrap(),
        });
        let sectors = Sectors::new(Object::held(document, work.clone()), geometry, memory);
        sectors.set_mini_stream_start(Sector(number(FIRST_OF_THE_MINI_STREAM)));
        sectors
    }

    fn work_of(work: &WorkMeter, reads: impl FnOnce()) -> u64 {
        let before = work.spent();
        reads();
        work.spent() - before
    }

    #[test]
    fn a_table_costs_what_is_done_to_have_its_entry() {
        let work = WorkMeter::unlimited();
        let memory = BoundedMemory::bounded_by(None);
        let sectors = sectors_within(&memory, &work);
        sectors.follow_the_mini_stream_to_its_end().unwrap();
        let next = |mini: i32| {
            assert_eq!(
                sectors.next_mini_sector(MiniSector(mini)).unwrap(),
                MiniSector(mini + 1)
            );
        };

        let read = work_of(&work, || next(0));
        let at_hand = work_of(&work, || next(1));
        next(MINI_SECTORS_IN_A_TABLE);
        let kept = work_of(&work, || next(2));

        assert_eq!(at_hand, 0);
        assert_eq!(kept, UNITS_FOR_A_TABLE_NOT_AT_HAND);
        assert!(
            read >= UNITS_FOR_A_TABLE_NOT_AT_HAND + UNITS_FOR_A_TABLE_READ,
            "{read}"
        );
    }

    #[test]
    fn a_few_entries_read_where_no_table_fits_are_paid_for_each_time() {
        let work = WorkMeter::unlimited();
        let sectors = sectors_within(&BoundedMemory::bounded_by(Some(0)), &work);
        let next = |sector: usize| {
            assert_eq!(
                sectors.next_sector(Sector(number(sector))).unwrap(),
                Sector(number(sector + 1))
            );
        };
        next(FIRST_OF_THE_MINI_STREAM);

        let far_apart = work_of(&work, || {
            next(FIRST_OF_THE_MINI_STREAM + 32);
            next(FIRST_OF_THE_MINI_STREAM);
        });

        let each = UNITS_FOR_A_TABLE_NOT_AT_HAND + UNITS_FOR_A_FEW_ENTRIES_READ;
        assert!(far_apart >= 2 * each, "{far_apart}");
    }

    #[test]
    fn a_sector_of_the_mini_stream_costs_work_when_it_is_not_the_one_at_hand() {
        let work = WorkMeter::unlimited();
        let sectors = sectors_within(&BoundedMemory::bounded_by(None), &work);
        sectors.follow_the_mini_stream_to_its_end().unwrap();
        let span = |mini: i32| {
            let offset = sectors.mini_span(MiniSector(mini)).unwrap().unwrap().offset;
            let first = SECTOR_BYTES * (1 + FIRST_OF_THE_MINI_STREAM);
            assert_eq!(
                offset,
                u64::try_from(first).unwrap() + 64 * u64::try_from(mini).unwrap()
            );
        };
        span(0);

        assert_eq!(work_of(&work, || span(7)), 0);
        assert_eq!(
            work_of(&work, || span(8)),
            UNITS_FOR_A_MINI_STREAM_SECTOR_NOT_AT_HAND
        );
    }

    #[test]
    fn each_mini_sector_of_a_stream_is_paid_for_each_time_it_is_walked() {
        const MINI_SECTORS: u32 = 64;
        let work = WorkMeter::unlimited();
        let sectors = Rc::new(sectors_within(&BoundedMemory::bounded_by(None), &work));
        let chain = StreamChain {
            start: 0,
            declared_size: MINI_SECTORS * 64,
        };
        let measured = || {
            ChainedStream::measured(Rc::clone(&sectors), chain)
                .unwrap()
                .unwrap();
        };
        measured();

        let again = work_of(&work, measured);

        assert!(
            again >= u64::from(MINI_SECTORS) * UNITS_FOR_A_MINI_SECTOR_WALKED,
            "{again}"
        );
    }

    #[test]
    fn a_mini_table_is_kept_whole_from_the_first_step_there_is_room_for_it_at() {
        let memory = BoundedMemory::bounded_by(Some(AMPLE));
        let sectors = sectors_within(&memory, &WorkMeter::unlimited());
        sectors.follow_the_mini_stream_to_its_end().unwrap();
        sectors.forget_the_tables();
        let without_tables = memory.held();
        let everything = memory.room_for(AMPLE - without_tables).unwrap();
        sectors.next_mini_sector(MiniSector(0)).unwrap();
        drop(everything);
        assert_eq!(memory.held(), without_tables);

        sectors.next_mini_sector(MiniSector(1)).unwrap();

        assert_eq!(memory.held(), without_tables + BYTES_OF_A_TABLE);
    }

    #[test]
    fn the_mini_streams_chain_is_kept_from_the_first_step_there_is_room_for_it_at() {
        let memory = BoundedMemory::bounded_by(Some(AMPLE));
        let sectors = sectors_within(&memory, &WorkMeter::unlimited());
        let everything = memory.room_for(AMPLE).unwrap();
        sectors.mini_span(MiniSector(0)).unwrap();
        drop(everything);
        assert_eq!(memory.held(), 0);

        sectors.mini_span(MiniSector(1)).unwrap();

        assert!(memory.held() > 0);
    }

    fn with_room_for_one_table_more(
        first_mini_table: usize,
        work: &WorkMeter,
        before: impl FnOnce(&Sectors<'_>),
    ) -> (Sectors<'static>, ChargedRoom) {
        let memory = BoundedMemory::bounded_by(Some(AMPLE));
        let sectors = sectors_whose_mini_tables_start_at(first_mini_table, &memory, work);
        sectors.follow_the_mini_stream_to_its_end().unwrap();
        sectors.forget_the_tables();
        before(&sectors);
        let all_but_one_table = AMPLE - memory.held() - BYTES_OF_A_TABLE;
        let held = memory.room_for(all_but_one_table).unwrap();
        (sectors, held)
    }

    #[test]
    fn where_one_mini_table_fits_the_next_one_takes_its_room_and_is_kept_whole() {
        let work = WorkMeter::unlimited();
        let (sectors, _held) = with_room_for_one_table_more(FIRST_MINI_TABLE, &work, |_| {});
        sectors.next_mini_sector(MiniSector(0)).unwrap();
        let held = sectors.memory.held();

        sectors
            .next_mini_sector(MiniSector(MINI_SECTORS_IN_A_TABLE))
            .unwrap();
        let far_in_the_same_table = work_of(&work, || {
            let last = MiniSector(2 * MINI_SECTORS_IN_A_TABLE - 1);
            assert_eq!(
                sectors.next_mini_sector(last).unwrap(),
                MiniSector(last.0 + 1)
            );
        });

        assert_eq!(far_in_the_same_table, 0);
        assert_eq!(sectors.memory.held(), held);
    }

    #[test]
    fn a_table_read_as_the_fat_too_does_not_give_its_room_to_the_next_mini_table() {
        let work = WorkMeter::unlimited();
        let memory = BoundedMemory::bounded_by(Some(AMPLE));
        let sectors = sectors_whose_mini_tables_start_at(FAT_SECTOR, &memory, &work);
        let place = PlaceOfAPiece::in_the_table(number(FAT_SECTOR), 0);
        let first = Sector(number(FAT_SECTOR));
        sectors.mini_fat_table(first, 0).unwrap();
        sectors
            .next_sector(Sector(number(FIRST_MINI_TABLE)))
            .unwrap();
        let _everything = memory.room_for(AMPLE - memory.held()).unwrap();

        sectors
            .mini_fat_table(Sector(number(FIRST_MINI_TABLE)), 0)
            .unwrap();

        assert!(sectors.tables.borrow().in_sectors.contains_key(&place));
    }

    #[test]
    fn a_table_at_hand_answers_for_no_sector_past_its_own_entries() {
        const SMALL_SECTOR_BYTES: usize = 128;
        const ENTRIES: usize = SMALL_SECTOR_BYTES / 4;
        const SECOND_TABLE: usize = 9;
        let mut document = vec![0u8; SECTOR_BYTES + SMALL_SECTOR_BYTES * 2 * ENTRIES];
        let mut put = |sector: usize, slot: usize, entry: usize| {
            let at = SECTOR_BYTES + sector * SMALL_SECTOR_BYTES + slot * 4;
            document[at..at + 4].copy_from_slice(&u32::try_from(entry).unwrap().to_le_bytes());
        };
        for slot in 0..ENTRIES {
            put(0, slot, slot + 1);
            put(SECOND_TABLE, slot, ENTRIES + slot + 1);
        }
        let mut header_fat_sectors = [UNREADABLE; HEADER_FAT_SECTORS];
        header_fat_sectors[0] = Sector(0);
        header_fat_sectors[1] = Sector(number(SECOND_TABLE));
        let memory = BoundedMemory::bounded_by(None);
        let geometry = Geometry {
            sector_shift: 7,
            fat_sector_count: 2,
            header_fat_sectors,
            document_length: u64::try_from(document.len()).unwrap(),
            ..sectors_within(&memory, &WorkMeter::unlimited())
                .geometry
                .read_by_the_format()
        };
        let geometry = Box::new(geometry.read_by_the_format());
        let sectors = Sectors::new(
            Object::held(document, WorkMeter::unlimited()),
            geometry,
            &memory,
        );

        for sector in 0..2 * number(ENTRIES) {
            let next = sectors.next_sector(Sector(sector)).unwrap();
            assert_eq!(next, Sector(sector + 1));
        }
    }
}
