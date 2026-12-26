use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, AfterTheWindow, BytesInUse, everything_in};
use crate::charged_list::ChargedList;
use crate::held_bytes::{BoundedMemory, ChargedRoom};
use crate::little_endian::Fields;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::ole2::header::{Geometry, Header, header_of};

const HIGHEST_SECTOR: u32 = 0xffff_fffa;
const END_OF_CHAIN: u32 = 0xffff_fffe;
const FREE: u32 = 0xffff_ffff;
const MINI_STREAM_CUTOFF: u32 = 4096;
const DIRECTORY_ENTRY_BYTES: usize = 128;
const ENTRY_TYPE_AT: usize = 66;
const ENTRY_START_AT: usize = 116;
const ENTRY_SIZE_AT: usize = 120;
const NO_ENTRY: u8 = 0;
const STORAGE: u8 = 1;
const ROOT: u8 = 5;
const TABLE_ENTRY_BYTES: u64 = 4;
const SECTORS_IN_A_WORD: u32 = 64;
const UNITS_FOR_A_TABLE_ENTRY_LOOKED_UP: u64 = 1;
const UNITS_FOR_A_SECTOR_READ: u64 = 128;

type Each<'e> = &'e mut dyn FnMut(ObjectWindow) -> AfterTheWindow;

pub fn bytes_in_use(
    document: &Object<'_>,
    accounts: &Accounts,
    each: Each<'_>,
) -> Result<BytesInUse, InputError> {
    let Header::Holds(geometry) = header_of(document)? else {
        each(everything_in(document));
        return Ok(BytesInUse::Stated);
    };
    let mut book = Tables {
        document,
        geometry: &geometry,
        memory: accounts.memory(),
        fat_sectors: ChargedList::within(accounts.memory()),
        read: None,
    };
    book.told_to(each)
        .map(|told| told.map_or(BytesInUse::NotLearnedForWantOfRoom, |()| BytesInUse::Stated))
}

pub fn end_of_a_document(
    document: &Object<'_>,
    memory: &BoundedMemory,
) -> Result<Vec<u64>, InputError> {
    let Header::Holds(geometry) = header_of(document)? else {
        return Ok(Vec::new());
    };
    let mut book = Tables {
        document,
        geometry: &geometry,
        memory,
        fat_sectors: ChargedList::within(memory),
        read: None,
    };
    Ok(book.end_of_the_last_sector_in_use()?.into_iter().collect())
}

struct Tables<'t, 'o> {
    document: &'t Object<'o>,
    geometry: &'t Geometry,
    memory: &'t BoundedMemory,
    fat_sectors: ChargedList<u32>,
    read: Option<TableRead>,
}

struct MiniStream {
    first_sector: u32,
    sectors: u64,
}

impl MiniStream {
    const NONE: Self = Self {
        first_sector: END_OF_CHAIN,
        sectors: 0,
    };
}

struct WhatLeadsToEach<'s> {
    led_to: &'s mut SectorSet,
    streams_start: &'s mut SectorSet,
}

struct TableRead {
    sector: u32,
    bytes: Vec<u8>,
}

struct SectorSet {
    words: Vec<u64>,
    _room: ChargedRoom,
}

impl SectorSet {
    fn of(sectors: u32, memory: &BoundedMemory) -> Option<Self> {
        let words = sectors.div_ceil(SECTORS_IN_A_WORD).max(1);
        let room = memory.room_for(u64::from(words).saturating_mul(8))?;
        Some(Self {
            words: vec![0; usize::try_from(words).ok()?],
            _room: room,
        })
    }

    fn place_of(sector: u32) -> (usize, u64) {
        let word = usize::try_from(sector / SECTORS_IN_A_WORD).unwrap_or(usize::MAX);
        (word, 1u64 << (sector % SECTORS_IN_A_WORD))
    }

    fn holds(&self, sector: u32) -> bool {
        let (word, bit) = Self::place_of(sector);
        self.words.get(word).is_some_and(|word| word & bit != 0)
    }

    fn newly_holds(&mut self, sector: u32) -> bool {
        let (word, bit) = Self::place_of(sector);
        self.words.get_mut(word).is_some_and(|word| {
            let new = *word & bit == 0;
            *word |= bit;
            new
        })
    }
}

struct TablesLeftBehind<'s> {
    sectors: u32,
    found: &'s mut SectorSet,
    judged: &'s mut SectorSet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entries {
    AgreeWithTheTables,
    StartWhereNoStreamCan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LedTo {
    ByNothing,
    ByAChainOrTheDirectory,
}

impl Tables<'_, '_> {
    fn told_to(&mut self, each: Each<'_>) -> Result<Option<()>, InputError> {
        let Some(()) = self.find_the_fat_sectors()? else {
            return Ok(None);
        };
        if !self.can_be_believed() {
            each(self.everything_after_the_header());
            return Ok(Some(()));
        }
        let sectors = self.sectors_with_an_entry();
        let (Some(mut structure), Some(mut led_to), Some(mut streams_start), Some(mut judged)) = (
            SectorSet::of(sectors, self.memory),
            SectorSet::of(sectors, self.memory),
            SectorSet::of(sectors, self.memory),
            SectorSet::of(sectors, self.memory),
        ) else {
            return Ok(None);
        };
        let directory = as_stored(self.geometry.first_directory_sector.0);
        let mini_fat = as_stored(self.geometry.first_mini_fat_sector.0);
        let mini_stream = self.mini_stream_named_in(directory)?;
        let mut a_sector_is_met_again = false;
        let mut past_the_mini_streams_size = END_OF_CHAIN;
        for (start, sectors_at_most) in [
            (directory, u64::MAX),
            (mini_fat, u64::MAX),
            (mini_stream.first_sector, mini_stream.sectors),
        ] {
            let mut left = sectors_at_most;
            self.each_in_a_chain(start, &mut |_, sector| {
                if left == 0 {
                    past_the_mini_streams_size = sector;
                    return Ok(false);
                }
                left = left.saturating_sub(1);
                let new = structure.newly_holds(sector);
                a_sector_is_met_again |= !new && sector < sectors;
                Ok(new)
            })?;
        }
        for table in self.fat_sectors.as_slice() {
            structure.newly_holds(*table);
        }
        if a_sector_is_met_again {
            each(self.everything_after_the_header());
            return Ok(Some(()));
        }
        let leads = WhatLeadsToEach {
            led_to: &mut led_to,
            streams_start: &mut streams_start,
        };
        if self.note_what_leads_to_each(directory, &structure, leads)?
            == Entries::StartWhereNoStreamCan
        {
            each(self.everything_after_the_header());
            return Ok(Some(()));
        }
        self.each_in_a_chain(past_the_mini_streams_size, &mut |_, sector| {
            Ok(!streams_start.holds(sector) && structure.newly_holds(sector))
        })?;
        let mut joined = Joined::told_to(each);
        for sector in 0..sectors {
            if !is_used(self.next_after(sector)?) || structure.holds(sector) {
                continue;
            }
            let led = if led_to.holds(sector) {
                LedTo::ByAChainOrTheDirectory
            } else {
                LedTo::ByNothing
            };
            if led == LedTo::ByNothing {
                let left_behind = TablesLeftBehind {
                    sectors,
                    found: &mut structure,
                    judged: &mut judged,
                };
                if self.is_a_table_left_behind(sector, left_behind)? {
                    continue;
                }
            }
            if joined.add(self.window(sector, 0, self.geometry.sector_bytes()))
                == AfterTheWindow::Stop
            {
                return Ok(Some(()));
            }
        }
        self.mini_sectors_told_to(mini_fat, mini_stream.first_sector, &mut joined)?;
        joined.end();
        Ok(Some(()))
    }

    fn mini_sectors_told_to(
        &mut self,
        mini_fat: u32,
        mini_stream: u32,
        joined: &mut Joined<'_>,
    ) -> Result<(), InputError> {
        let mini_bytes = self.geometry.mini_sector_bytes();
        let minis_in_a_sector = self
            .geometry
            .sector_bytes()
            .checked_div(mini_bytes)
            .unwrap_or(1)
            .max(1);
        let mut minis = 0u64;
        let mut table = Walked::from(mini_fat);
        let mut holding = Walked::from(mini_stream);
        let most = self
            .entries_in_a_sector()
            .saturating_mul(u64::from(self.sectors_present()));
        while minis < most {
            let within = minis.checked_rem(self.entries_in_a_sector()).unwrap_or(0);
            if within == 0 && minis > 0 {
                table = self.stepped(table)?;
            }
            let inside = minis.checked_rem(minis_in_a_sector).unwrap_or(0);
            if inside == 0 && minis > 0 {
                holding = self.stepped(holding)?;
            }
            let (Some(in_table), Some(sector)) = (table.sector(), holding.sector()) else {
                return Ok(());
            };
            minis = minis.saturating_add(1);
            if !is_used(self.entry_in(in_table, within)?) {
                continue;
            }
            let into = inside.saturating_mul(mini_bytes);
            if joined.add(self.window(sector, into, mini_bytes)) == AfterTheWindow::Stop {
                return Ok(());
            }
        }
        Ok(())
    }

    fn is_whole(&self, sector: u32) -> bool {
        let sector_bytes = self.geometry.sector_bytes();
        self.window(sector, 0, sector_bytes)
            .is_some_and(|window| window.length == sector_bytes)
    }

    fn can_be_believed(&self) -> bool {
        self.geometry.mini_stream_cutoff == MINI_STREAM_CUTOFF
            && u32::try_from(self.fat_sectors.len())
                .is_ok_and(|found| found >= self.geometry.fat_sector_count)
    }

    const fn everything_after_the_header(&self) -> ObjectWindow {
        let offset = self.geometry.data_start();
        ObjectWindow {
            offset,
            length: self.geometry.document_length.saturating_sub(offset),
        }
    }

    fn find_the_fat_sectors(&mut self) -> Result<Option<()>, InputError> {
        for sector in self.geometry.header_fat_sectors {
            match self.listed(as_stored(sector.0)) {
                Listed::GoOn => {}
                Listed::Ended => return Ok(Some(())),
                Listed::WithoutRoom => return Ok(None),
            }
        }
        let last = self.entries_in_a_sector().saturating_sub(1);
        let mut table = as_stored(self.geometry.first_difat_sector.0);
        while table <= HIGHEST_SECTOR {
            for at in 0..last {
                let sector = self.entry_in(table, at)?;
                match self.listed(sector) {
                    Listed::GoOn => {}
                    Listed::Ended => return Ok(Some(())),
                    Listed::WithoutRoom => return Ok(None),
                }
            }
            table = self.entry_in(table, last)?;
        }
        Ok(Some(()))
    }

    fn listed(&mut self, table: u32) -> Listed {
        let found = u32::try_from(self.fat_sectors.len()).unwrap_or(u32::MAX);
        let counted = found < self.geometry.fat_sector_count.min(self.sectors_present());
        let covers_more = self.sectors_with_an_entry() < self.sectors_present();
        let believed = counted || (covers_more && self.is_whole(table));
        if !believed {
            return Listed::Ended;
        }
        if self.fat_sectors.pushed(table) {
            Listed::GoOn
        } else {
            Listed::WithoutRoom
        }
    }

    fn mini_stream_named_in(&self, directory: u32) -> Result<MiniStream, InputError> {
        let bytes = self.sector_bytes(directory)?;
        let (entries, _) = bytes.as_chunks::<DIRECTORY_ENTRY_BYTES>();
        Ok(entries
            .first()
            .map(|root| Fields::of(root))
            .filter(|root| root.u32_at(ENTRY_SIZE_AT) > 0)
            .map_or(MiniStream::NONE, |root| MiniStream {
                first_sector: root.u32_at(ENTRY_START_AT),
                sectors: u64::from(root.u32_at(ENTRY_SIZE_AT))
                    .div_ceil(self.geometry.sector_bytes().max(1)),
            }))
    }

    fn note_what_leads_to_each(
        &mut self,
        directory: u32,
        structure: &SectorSet,
        leads: WhatLeadsToEach<'_>,
    ) -> Result<Entries, InputError> {
        let WhatLeadsToEach {
            led_to,
            streams_start,
        } = leads;
        let sectors = self.sectors_with_an_entry();
        for sector in 0..sectors {
            let next = self.next_after(sector)?;
            if next < HIGHEST_SECTOR {
                led_to.newly_holds(next);
            }
        }
        let mut entries_seen = Entries::AgreeWithTheTables;
        self.each_in_a_chain(directory, &mut |tables, sector| {
            let bytes = tables.sector_bytes(sector)?;
            let (entries, _) = bytes.as_chunks::<DIRECTORY_ENTRY_BYTES>();
            for entry in entries {
                let start = Fields::of(entry).u32_at(ENTRY_START_AT);
                led_to.newly_holds(start);
                if !holds_whole_sectors(entry) {
                    continue;
                }
                streams_start.newly_holds(start);
                if start < tables.sectors_present()
                    && (structure.holds(start) || !is_used(tables.next_after(start)?))
                {
                    entries_seen = Entries::StartWhereNoStreamCan;
                }
            }
            Ok(true)
        })?;
        Ok(entries_seen)
    }

    fn is_a_table_left_behind(
        &mut self,
        first: u32,
        left_behind: TablesLeftBehind<'_>,
    ) -> Result<bool, InputError> {
        let TablesLeftBehind {
            sectors,
            found,
            judged,
        } = left_behind;
        let mut is_a_table = true;
        self.each_in_a_chain(first, &mut |tables, sector| {
            if !judged.newly_holds(sector) {
                is_a_table = found.holds(sector);
                return Ok(false);
            }
            let bytes = tables.sector_bytes(sector)?;
            let (words, _) = bytes.as_chunks::<4>();
            is_a_table = words.iter().all(|word| {
                let next = u32::from_le_bytes(*word);
                next >= HIGHEST_SECTOR || next < sectors
            });
            Ok(is_a_table)
        })?;
        if is_a_table {
            self.each_in_a_chain(first, &mut |_, sector| Ok(found.newly_holds(sector)))?;
        }
        Ok(is_a_table)
    }

    fn each_in_a_chain(
        &mut self,
        start: u32,
        visit: &mut dyn FnMut(&mut Self, u32) -> Result<bool, InputError>,
    ) -> Result<(), InputError> {
        let mut at = start;
        let mut left = self.sectors_present();
        while at <= HIGHEST_SECTOR && left > 0 {
            if !visit(self, at)? {
                break;
            }
            at = self.next_after(at)?;
            left = left.saturating_sub(1);
        }
        Ok(())
    }

    fn stepped(&mut self, walked: Walked) -> Result<Walked, InputError> {
        let Some(sector) = walked.sector() else {
            return Ok(walked);
        };
        Ok(Walked::from(self.next_after(sector)?))
    }

    fn next_after(&mut self, sector: u32) -> Result<u32, InputError> {
        let entries = self.entries_in_a_sector();
        let table = u64::from(sector).checked_div(entries).unwrap_or(0);
        let at = u64::from(sector).checked_rem(entries).unwrap_or(0);
        let listed = usize::try_from(table)
            .ok()
            .and_then(|table| self.fat_sectors.as_slice().get(table))
            .copied();
        match listed {
            Some(holding) => self.entry_in(holding, at),
            None => Ok(FREE),
        }
    }

    fn entry_in(&mut self, table: u32, at: u64) -> Result<u32, InputError> {
        self.document
            .work()
            .charge_within_the_budget(UNITS_FOR_A_TABLE_ENTRY_LOOKED_UP)?;
        if self.read.as_ref().is_none_or(|read| read.sector != table) {
            let bytes = self.sector_bytes(table)?;
            self.read = Some(TableRead {
                sector: table,
                bytes,
            });
        }
        let at = usize::try_from(at.saturating_mul(TABLE_ENTRY_BYTES)).unwrap_or(usize::MAX);
        let entry = self
            .read
            .as_ref()
            .and_then(|read| read.bytes.get(at..)?.first_chunk::<4>());
        Ok(entry.map_or(END_OF_CHAIN, |entry| u32::from_le_bytes(*entry)))
    }

    fn sector_bytes(&self, sector: u32) -> Result<Vec<u8>, InputError> {
        let sector_bytes = self.geometry.sector_bytes();
        let Some(window) = self.window(sector, 0, sector_bytes) else {
            return Ok(Vec::new());
        };
        self.document
            .work()
            .charge_within_the_budget(UNITS_FOR_A_SECTOR_READ)?;
        let mut bytes = vec![0u8; usize::try_from(window.length).unwrap_or(0)];
        self.document.read_at(window.offset, &mut bytes)?;
        Ok(bytes)
    }

    fn entries_in_a_sector(&self) -> u64 {
        self.geometry
            .sector_bytes()
            .checked_div(TABLE_ENTRY_BYTES)
            .unwrap_or(1)
            .max(1)
    }

    fn end_of_the_last_sector_in_use(&mut self) -> Result<Option<u64>, InputError> {
        if self.find_the_fat_sectors()?.is_none() || !self.can_be_believed() {
            return Ok(None);
        }
        for sector in (0..self.sectors_with_an_entry()).rev() {
            if self.next_after(sector)? != FREE {
                return Ok(self
                    .window(sector, 0, self.geometry.sector_bytes())
                    .map(|last| last.end()));
            }
        }
        Ok(None)
    }

    fn sectors_with_an_entry(&self) -> u32 {
        let entries = self
            .entries_in_a_sector()
            .saturating_mul(u64::try_from(self.fat_sectors.len()).unwrap_or(u64::MAX));
        u32::try_from(entries)
            .unwrap_or(u32::MAX)
            .min(self.sectors_present())
    }

    fn sectors_present(&self) -> u32 {
        let after_the_header = self
            .geometry
            .document_length
            .saturating_sub(self.geometry.data_start());
        u32::try_from(after_the_header.div_ceil(self.geometry.sector_bytes().max(1)))
            .unwrap_or(u32::MAX)
    }

    fn window(&self, sector: u32, into: u64, length: u64) -> Option<ObjectWindow> {
        let offset = u64::from(sector)
            .checked_mul(self.geometry.sector_bytes())?
            .checked_add(self.geometry.data_start())?
            .checked_add(into)?;
        let present = self.geometry.document_length.checked_sub(offset)?;
        (present > 0).then(|| ObjectWindow {
            offset,
            length: length.min(present),
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct Walked(u32);

impl Walked {
    const fn from(sector: u32) -> Self {
        Self(sector)
    }

    const fn sector(self) -> Option<u32> {
        if self.0 <= HIGHEST_SECTOR {
            Some(self.0)
        } else {
            None
        }
    }
}

struct Joined<'e> {
    each: Each<'e>,
    last: Option<ObjectWindow>,
}

impl<'e> Joined<'e> {
    fn told_to(each: Each<'e>) -> Self {
        Self { each, last: None }
    }

    fn add(&mut self, window: Option<ObjectWindow>) -> AfterTheWindow {
        let Some(window) = window else {
            return AfterTheWindow::GoOn;
        };
        if let Some(last) = &mut self.last
            && last.offset.saturating_add(last.length) == window.offset
        {
            last.length = last.length.saturating_add(window.length);
            return AfterTheWindow::GoOn;
        }
        match self.last.replace(window) {
            Some(before) => (self.each)(before),
            None => AfterTheWindow::GoOn,
        }
    }

    fn end(self) {
        if let Some(last) = self.last {
            (self.each)(last);
        }
    }
}

const fn as_stored(sector: i32) -> u32 {
    u32::from_ne_bytes(sector.to_ne_bytes())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Listed {
    GoOn,
    Ended,
    WithoutRoom,
}

fn holds_whole_sectors(entry: &[u8; DIRECTORY_ENTRY_BYTES]) -> bool {
    let entry_type = entry.get(ENTRY_TYPE_AT).copied().unwrap_or(NO_ENTRY);
    !matches!(entry_type, NO_ENTRY | STORAGE | ROOT)
        && Fields::of(entry).u32_at(ENTRY_SIZE_AT) >= MINI_STREAM_CUTOFF
}

const fn is_used(next: u32) -> bool {
    next < HIGHEST_SECTOR || next == END_OF_CHAIN
}
