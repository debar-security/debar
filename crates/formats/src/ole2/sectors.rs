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
const ENTRIES_PER_PIECE: i32 = 128;
const PAST_THE_FAT: Sector = Sector(-10);
const UNREADABLE: Sector = Sector(-1);
const LARGEST_OFFSET: u64 = 0x7fff_ffff;
const MAP_ENTRY_BYTES: u64 = 64;
const SHARED_TABLE_BYTES: u64 = PIECE_BYTES + 16;
const SECTOR_BYTES_KEPT: u64 = 4;
const FIRST_CHAIN_CAPACITY: usize = 4;
const UNITS_FOR_A_CHAIN_STEP: u64 = 4;
const UNITS_FOR_A_UNIT_WALKED: u64 = 2;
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
    walked_to: Option<WalkedTo>,
}

#[derive(Debug, Clone, Copy)]
struct WalkedTo {
    step: usize,
    sector: Sector,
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

type PiecesOf<K> = BTreeMap<(K, i32), Option<Rc<[u8]>>>;

pub struct Sectors<'o> {
    document: Object<'o>,
    geometry: Box<Geometry>,
    fat: RefCell<PiecesOf<i32>>,
    tables: RefCell<PiecesOf<Sector>>,
    chains: RefCell<Chains>,
    difat: RefCell<Chain>,
    mini_stream_start: Cell<Option<Sector>>,
    remembered: RefCell<GrowingRoom>,
    chains_held: RefCell<GrowingRoom>,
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
            fat: RefCell::new(BTreeMap::new()),
            tables: RefCell::new(BTreeMap::new()),
            chains: RefCell::new(Chains::default()),
            difat: RefCell::new(Chain::default()),
            mini_stream_start: Cell::new(None),
            remembered: RefCell::new(memory.to_read_faster().growing_room()),
            chains_held: RefCell::new(memory.to_read_faster().growing_room()),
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

    pub fn charge_a_unit_walked(&self) -> Result<(), InputError> {
        self.document
            .work()
            .charge_within_the_budget(UNITS_FOR_A_UNIT_WALKED)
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
        let held = self
            .memory
            .tried_before_another_way(&mut attempt)
            .or_else(|| {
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
        let (Ok(mut fat), Ok(mut tables), Ok(mut remembered)) = (
            self.fat.try_borrow_mut(),
            self.tables.try_borrow_mut(),
            self.remembered.try_borrow_mut(),
        ) else {
            return;
        };
        fat.clear();
        tables.clear();
        *remembered = self.memory.to_read_faster().growing_room();
    }

    fn forget_the_chains(&self) {
        let (Ok(mut chains), Ok(mut difat), Ok(mut held)) = (
            self.chains.try_borrow_mut(),
            self.difat.try_borrow_mut(),
            self.chains_held.try_borrow_mut(),
        ) else {
            return;
        };
        *chains = Chains::default();
        *difat = Chain::default();
        *held = self.memory.to_read_faster().growing_room();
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
        self.mini_stream_start.set(Some(start));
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
        if self.mini_stream_start.get().is_none() {
            return Ok(None);
        }
        let Ok(number) = u64::try_from(mini.0) else {
            return Ok(None);
        };
        let per_sector = self
            .geometry
            .sector_bytes()
            .checked_div(self.geometry.mini_sector_bytes())
            .unwrap_or(1)
            .max(1);
        let steps = number.checked_div(per_sector).unwrap_or(0);
        let within = number
            .checked_rem(per_sector)
            .unwrap_or(0)
            .saturating_mul(self.geometry.mini_sector_bytes());
        let sector = self.chain_from(ChainOf::MiniStream, steps)?;
        let Some(holding) = self.span(sector, self.geometry.sector_bytes()) else {
            return Ok(None);
        };
        let offset = holding.offset.saturating_add(within);
        let length = self.geometry.mini_sector_bytes();
        let present = length.min(self.geometry.document_length.saturating_sub(offset));
        Ok(Some(Span {
            offset,
            present,
            length,
        }))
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

    pub fn next_sector(&self, sector: Sector) -> Result<Sector, InputError> {
        if sector.is_end() {
            return Ok(sector);
        }
        let entries = self.geometry.sectors_hold.table_entries;
        let table_index = sector.0.checked_div(entries).unwrap_or(0);
        let slot = sector.0.checked_rem(entries).unwrap_or(0);
        if i64::from(table_index) > i64::from(self.geometry.fat_sector_count) {
            return Ok(PAST_THE_FAT);
        }
        let Some(table) = self.fat_table(table_index, piece_holding(slot))? else {
            return Ok(UNREADABLE);
        };
        Ok(Sector::from_field(entry_at(
            &table,
            slot_in_its_piece(slot),
        )))
    }

    pub fn next_mini_sector(&self, mini: MiniSector) -> Result<MiniSector, InputError> {
        let Ok(number) = u64::try_from(mini.0) else {
            return Ok(mini);
        };
        let entries = self.geometry.sectors_hold.table_entries;
        let per_table = u64::try_from(entries).unwrap_or(1);
        let steps = number.checked_div(per_table).unwrap_or(0);
        let slot = mini.0.checked_rem(entries).unwrap_or(0);
        let sector = self.chain_from(ChainOf::MiniFat, steps)?;
        let Some(table) = self.table(sector, piece_holding(slot))? else {
            return Ok(MiniSector(UNREADABLE.0));
        };
        Ok(MiniSector::from_field(entry_at(
            &table,
            slot_in_its_piece(slot),
        )))
    }

    pub fn chain_from(&self, of: ChainOf, steps: u64) -> Result<Sector, InputError> {
        let start = match of {
            ChainOf::Directory => self.geometry.first_directory_sector,
            ChainOf::MiniFat => self.geometry.first_mini_fat_sector,
            ChainOf::MiniStream => self.mini_stream_start.get().unwrap_or(UNREADABLE),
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
        self.walked_past_the_kept(chain, start, wanted, next)
    }

    fn walked_past_the_kept(
        &self,
        chain: &mut Chain,
        start: Sector,
        wanted: usize,
        next: impl Fn(&Self, Sector) -> Result<Sector, InputError>,
    ) -> Result<Sector, InputError> {
        let last_kept = chain
            .kept
            .len()
            .checked_sub(1)
            .and_then(|step| {
                Some(WalkedTo {
                    step,
                    sector: *chain.kept.get(step)?,
                })
            })
            .unwrap_or(WalkedTo {
                step: 0,
                sector: start,
            });
        let mut at = match chain.walked_to {
            Some(walked) if walked.step <= wanted && walked.step > last_kept.step => walked,
            Some(_) | None => last_kept,
        };
        while at.step < wanted && !at.sector.is_end() {
            at = WalkedTo {
                step: at.step.saturating_add(1),
                sector: self.stepped_on(&next, at.sector)?,
            };
        }
        chain.walked_to = Some(at);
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
        let more = remembered.capacity().max(FIRST_CHAIN_CAPACITY);
        let bytes = u64::try_from(more)
            .unwrap_or(u64::MAX)
            .saturating_mul(bytes_each);
        if !self.chains_held.borrow_mut().grown_by(bytes) {
            return false;
        }
        remembered.reserve_exact(more);
        true
    }

    fn remember(&self, bytes: u64) -> bool {
        self.remembered.borrow_mut().grown_by(bytes)
    }

    fn table(&self, sector: Sector, piece: i32) -> Result<Option<Rc<[u8]>>, InputError> {
        if let Some(cached) = self.tables.borrow().get(&(sector, piece)) {
            return Ok(cached.clone());
        }
        let read = match self.piece(sector, piece) {
            Some(span) => Some(Rc::from(self.read(span)?)),
            None => None,
        };
        let bytes = if read.is_some() {
            MAP_ENTRY_BYTES.saturating_add(SHARED_TABLE_BYTES)
        } else {
            MAP_ENTRY_BYTES
        };
        if self.remember(bytes) {
            self.tables
                .borrow_mut()
                .insert((sector, piece), read.clone());
        }
        Ok(read)
    }

    fn fat_table(&self, table_index: i32, piece: i32) -> Result<Option<Rc<[u8]>>, InputError> {
        if let Some(cached) = self.fat.borrow().get(&(table_index, piece)) {
            return Ok(cached.clone());
        }
        let holding = self.fat_sector_holding(table_index)?;
        let table = match holding {
            Some(sector) => self.table(sector, piece)?,
            None => None,
        };
        let charged =
            holding.is_none_or(|sector| self.tables.borrow().contains_key(&(sector, piece)));
        if charged && self.remember(MAP_ENTRY_BYTES) {
            self.fat
                .borrow_mut()
                .insert((table_index, piece), table.clone());
        }
        Ok(table)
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
        let Some(table) = self.table(difat, piece_holding(slot))? else {
            return Ok(None);
        };
        Ok(Some(Sector::from_field(entry_at(
            &table,
            slot_in_its_piece(slot),
        ))))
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
            .table(sector, piece_holding(slot))?
            .map_or(UNREADABLE, |table| {
                Sector::from_field(entry_at(&table, slot_in_its_piece(slot)))
            }))
    }

    fn fat_sectors_in_a_difat_sector(&self) -> i32 {
        self.geometry.sectors_hold.table_entries.saturating_sub(1)
    }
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
