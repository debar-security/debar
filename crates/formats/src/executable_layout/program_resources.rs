mod entries_examined;

use std::collections::BTreeMap;
use std::ops::Range;

use debar_matching::ProgramResourceWork;

use crate::executable_layout::version_information::AddressMap;
use crate::executable_layout::version_information::resource_pages::ResourcePages;
use crate::executable_layout::walk_room::{WalkCutShort, WalkRoom};
use crate::held_bytes::BoundedMemory;
use entries_examined::EntriesExamined;

const SUBDIRECTORY: u32 = 0x8000_0000;
const DIRECTORY_HEADER_BYTES: u64 = 16;
const ENTRY_BYTES: u64 = 8;
const ENTRY_BYTES_IN_A_SLICE: usize = 8;
const ENTRIES_READ_AT_ONCE: u64 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResourceType {
    Icon,
    RawData,
    IconGroup,
    Version,
}

impl ResourceType {
    const fn id(self) -> u32 {
        match self {
            Self::Icon => 3,
            Self::RawData => 10,
            Self::IconGroup => 14,
            Self::Version => 16,
        }
    }

    const fn ends_at_a_name_cut_short(self) -> bool {
        match self {
            Self::Icon | Self::RawData | Self::IconGroup => true,
            Self::Version => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NameWanted {
    Any,
    FirstWithData,
    Id(u32),
}

impl NameWanted {
    fn admits(self, name: Entry) -> bool {
        name.is_subdirectory()
            && match self {
                Self::Any | Self::FirstWithData => true,
                Self::Id(id) => name.name == id,
            }
    }

    const fn entries_read(self) -> EntriesRead {
        match self {
            Self::Any | Self::FirstWithData => EntriesRead::NamedAndIds,
            Self::Id(_) => EntriesRead::Ids,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visited {
    Settled,
    ToBeVisitedAgain,
    StopTheWalk,
}

pub type VisitDataEntry<'v, 'p, 'o> =
    dyn FnMut(&mut Resources<'p, 'o>, u32) -> Result<Visited, WalkCutShort> + 'v;

pub struct Resources<'p, 'o> {
    pub pages: ResourcePages<'o>,
    pub addresses: &'p dyn AddressMap,
    pub room: WalkRoom,
    root: u32,
    first_name_with_data: BTreeMap<ResourceType, u32>,
    examined: BTreeMap<ExaminedAs, EntriesExamined>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ExaminedAs {
    resource_type: ResourceType,
    after_the_first_name_with_data: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WalkOn {
    Continue,
    Stop,
}

#[derive(Clone, Copy)]
struct Entry {
    name: u32,
    offset: u32,
}

impl Entry {
    const fn is_subdirectory(self) -> bool {
        self.offset & SUBDIRECTORY != 0
    }

    const fn target(self) -> u32 {
        self.offset & !SUBDIRECTORY
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntriesRead {
    NamedAndIds,
    Ids,
}

struct Listing {
    entries: Range<u64>,
    complete: bool,
}

impl<'p, 'o> Resources<'p, 'o> {
    pub fn new(
        pages: ResourcePages<'o>,
        addresses: &'p dyn AddressMap,
        root: u32,
        memory: &BoundedMemory,
    ) -> Self {
        Self {
            pages,
            addresses,
            room: WalkRoom::within(memory),
            root,
            first_name_with_data: BTreeMap::new(),
            examined: BTreeMap::new(),
        }
    }

    pub fn each_data_entry(
        &mut self,
        resource_type: ResourceType,
        wanted: NameWanted,
        visit: &mut VisitDataEntry<'_, 'p, 'o>,
    ) -> Result<(), WalkCutShort> {
        let Some(names) = self.names_of(resource_type, wanted)? else {
            return Ok(());
        };
        let mut unread = names.entries;
        while !unread.is_empty() {
            for name in self.next_entries(&mut unread)? {
                if wanted.admits(name)
                    && self.languages(resource_type, wanted, name, visit)? == WalkOn::Stop
                {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub fn contents_of(&mut self, data_entry: u32) -> Result<Option<u64>, WalkCutShort> {
        let Some(entry_at) = self.pages.file_offset(self.addresses, data_entry)? else {
            return Ok(None);
        };
        match self.pages.u32_at(entry_at)? {
            Some(address) => Ok(self.pages.file_offset(self.addresses, address)?),
            None => Ok(None),
        }
    }

    fn names_of(
        &mut self,
        resource_type: ResourceType,
        wanted: NameWanted,
    ) -> Result<Option<Listing>, WalkCutShort> {
        let Some(types) = self.listing(0, EntriesRead::Ids)? else {
            return Ok(None);
        };
        let mut unread = types.entries;
        while !unread.is_empty() {
            let names = self
                .next_entries(&mut unread)?
                .into_iter()
                .find(|entry| entry.name == resource_type.id() && entry.is_subdirectory());
            if let Some(names) = names {
                return self.listing(names.target(), wanted.entries_read());
            }
        }
        Ok(None)
    }

    fn languages(
        &mut self,
        resource_type: ResourceType,
        wanted: NameWanted,
        name: Entry,
        visit: &mut VisitDataEntry<'_, 'p, 'o>,
    ) -> Result<WalkOn, WalkCutShort> {
        let cut_short = if resource_type.ends_at_a_name_cut_short() {
            WalkOn::Stop
        } else {
            WalkOn::Continue
        };
        let Some(languages) = self.listing(name.target(), EntriesRead::NamedAndIds)? else {
            return Ok(cut_short);
        };
        let examined_as = ExaminedAs {
            resource_type,
            after_the_first_name_with_data: wanted == NameWanted::FirstWithData
                && self
                    .first_name_with_data
                    .get(&resource_type)
                    .is_some_and(|first| *first != name.name),
        };
        let mut left = languages.entries;
        loop {
            self.pages.charge(ProgramResourceWork::EntriesLookedFor)?;
            let examined = self.examined.entry(examined_as).or_default();
            let Some(unexamined) = examined.next_unexamined(left.clone()) else {
                break;
            };
            let mut unread = unexamined;
            let read_from = unread.start;
            let entries = self.next_entries(&mut unread)?;
            left.start = unread.start;
            if self.visited(examined_as, name, read_from, &entries, visit)? == WalkOn::Stop {
                return Ok(WalkOn::Stop);
            }
        }
        Ok(if languages.complete {
            WalkOn::Continue
        } else {
            cut_short
        })
    }

    fn visited(
        &mut self,
        examined_as: ExaminedAs,
        name: Entry,
        read_from: u64,
        entries: &[Entry],
        visit: &mut VisitDataEntry<'_, 'p, 'o>,
    ) -> Result<WalkOn, WalkCutShort> {
        let mut settled_from = read_from;
        let mut entry_end = read_from;
        for entry in entries {
            let entry_at = entry_end;
            entry_end = entry_at.saturating_add(ENTRY_BYTES);
            if entry.is_subdirectory() {
                continue;
            }
            if examined_as.after_the_first_name_with_data {
                return Ok(WalkOn::Stop);
            }
            let data_entry = self.root.wrapping_add(entry.offset);
            self.pages.charge(ProgramResourceWork::PlaceLookedUp)?;
            let examined = self.examined.entry(examined_as).or_default();
            if examined.holds_data_entry(data_entry) {
                continue;
            }
            self.first_name_with_data
                .entry(examined_as.resource_type)
                .or_insert(name.name);
            match visit(self, data_entry)? {
                Visited::StopTheWalk => return Ok(WalkOn::Stop),
                Visited::Settled => {
                    self.pages.charge(ProgramResourceWork::PlaceMarked)?;
                    self.examined
                        .entry(examined_as)
                        .or_default()
                        .record_data_entry(data_entry, &mut self.room)?;
                }
                Visited::ToBeVisitedAgain => {
                    self.record(examined_as, settled_from..entry_at)?;
                    settled_from = entry_end;
                }
            }
        }
        self.record(examined_as, settled_from..entry_end)?;
        Ok(WalkOn::Continue)
    }

    fn record(
        &mut self,
        examined_as: ExaminedAs,
        examined: Range<u64>,
    ) -> Result<(), WalkCutShort> {
        self.examined
            .entry(examined_as)
            .or_default()
            .record(examined, &mut self.room)
    }

    fn listing(&mut self, offset: u32, read: EntriesRead) -> Result<Option<Listing>, WalkCutShort> {
        let Some(at) = self
            .pages
            .file_offset(self.addresses, self.root.wrapping_add(offset))?
        else {
            return Ok(None);
        };
        let Some(header) = self.pages.array_at::<16>(at)? else {
            return Ok(None);
        };
        let [.., n0, n1, i0, i1] = header;
        let named = u64::from(u16::from_le_bytes([n0, n1]));
        let ids = u64::from(u16::from_le_bytes([i0, i1]));
        let first_entry_at = at.saturating_add(DIRECTORY_HEADER_BYTES);
        let (first, listed) = match read {
            EntriesRead::Ids => (
                first_entry_at.saturating_add(named.saturating_mul(ENTRY_BYTES)),
                ids,
            ),
            EntriesRead::NamedAndIds => (first_entry_at, named.saturating_add(ids)),
        };
        let in_the_object = self
            .pages
            .length()
            .saturating_sub(first)
            .checked_div(ENTRY_BYTES)
            .unwrap_or(0);
        let readable = listed.min(in_the_object);
        Ok(Some(Listing {
            entries: first..first.saturating_add(readable.saturating_mul(ENTRY_BYTES)),
            complete: readable == listed,
        }))
    }

    fn next_entries(&mut self, unread: &mut Range<u64>) -> Result<Vec<Entry>, WalkCutShort> {
        let start = unread.start;
        let end = start
            .saturating_add(ENTRIES_READ_AT_ONCE.saturating_mul(ENTRY_BYTES))
            .min(unread.end);
        unread.start = end;
        let entries: Vec<Entry> = self
            .pages
            .bytes(start, end.saturating_sub(start))?
            .map_or_else(Vec::new, |bytes| entries_in(&bytes));
        self.pages.charge(ProgramResourceWork::EntriesWalked {
            entries: entries.len(),
        })?;
        Ok(entries)
    }
}

fn entries_in(bytes: &[u8]) -> Vec<Entry> {
    bytes
        .as_chunks::<ENTRY_BYTES_IN_A_SLICE>()
        .0
        .iter()
        .map(|entry| {
            let [n0, n1, n2, n3, o0, o1, o2, o3] = *entry;
            Entry {
                name: u32::from_le_bytes([n0, n1, n2, n3]),
                offset: u32::from_le_bytes([o0, o1, o2, o3]),
            }
        })
        .collect()
}
