use std::collections::BTreeSet;

use debar_platform::input::InputError;

use crate::executable_layout::version_information::AddressMap;
use crate::executable_layout::version_information::resource_pages::ResourcePages;

const SUBDIRECTORY: u32 = 0x8000_0000;
const DIRECTORY_HEADER_BYTES: u64 = 16;
const NAMED_ENTRIES_AT: u64 = 12;
const ID_ENTRIES_AT: u64 = 14;
const ENTRY_BYTES: u64 = 8;
const ENTRY_BYTES_IN_A_SLICE: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResourceType {
    Icon,
    RawData,
    IconGroup,
}

impl ResourceType {
    const fn id(self) -> u32 {
        match self {
            Self::Icon => 3,
            Self::RawData => 10,
            Self::IconGroup => 14,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NameWanted {
    Any,
    Id(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visited {
    Changed,
    Unchanged,
    StopTheWalk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkEnd {
    Finished,
    Stopped,
}

pub struct Resources<'p, 'o> {
    pub pages: &'p mut ResourcePages<'o>,
    pub addresses: &'p dyn AddressMap,
    root: u32,
    quiet_languages: BTreeSet<(ResourceType, u64, u32)>,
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

struct Listing {
    entries: Vec<Entry>,
    complete: bool,
}

impl<'p, 'o> Resources<'p, 'o> {
    pub fn new(pages: &'p mut ResourcePages<'o>, addresses: &'p dyn AddressMap, root: u32) -> Self {
        Self {
            pages,
            addresses,
            root,
            quiet_languages: BTreeSet::new(),
        }
    }

    pub fn each_data_entry(
        &mut self,
        resource_type: ResourceType,
        name: NameWanted,
        visit: &mut dyn FnMut(&mut Self, u32, u32) -> Result<Visited, InputError>,
    ) -> Result<WalkEnd, InputError> {
        let Some(types) = self.listing(0, Skip::NamedEntries)? else {
            return Ok(WalkEnd::Finished);
        };
        let Some(chosen) = types
            .entries
            .iter()
            .find(|entry| entry.name == resource_type.id() && entry.is_subdirectory())
            .copied()
        else {
            return Ok(WalkEnd::Finished);
        };
        let names_skipped = match name {
            NameWanted::Any => Skip::Nothing,
            NameWanted::Id(_) => Skip::NamedEntries,
        };
        let Some(names) = self.listing(chosen.target(), names_skipped)? else {
            return Ok(WalkEnd::Finished);
        };
        for entry in &names.entries {
            let wanted = entry.is_subdirectory()
                && match name {
                    NameWanted::Any => true,
                    NameWanted::Id(id) => entry.name == id,
                };
            if !wanted {
                continue;
            }
            match self.languages(resource_type, *entry, visit)? {
                Some(WalkEnd::Stopped) => return Ok(WalkEnd::Stopped),
                Some(WalkEnd::Finished) => {}
                None => return Ok(WalkEnd::Finished),
            }
        }
        Ok(WalkEnd::Finished)
    }

    pub fn contents_of(&mut self, data_entry: u32) -> Result<Option<u64>, InputError> {
        let Some(entry_at) = self.pages.file_offset(self.addresses, data_entry)? else {
            return Ok(None);
        };
        match self.pages.u32_at(entry_at)? {
            Some(address) => self.pages.file_offset(self.addresses, address),
            None => Ok(None),
        }
    }

    fn languages(
        &mut self,
        resource_type: ResourceType,
        name: Entry,
        visit: &mut dyn FnMut(&mut Self, u32, u32) -> Result<Visited, InputError>,
    ) -> Result<Option<WalkEnd>, InputError> {
        let Some(directory_at) = self.directory_at(name.target())? else {
            return Ok(None);
        };
        let quiet = (resource_type, directory_at, name.name);
        if self.quiet_languages.contains(&quiet) {
            return Ok(Some(WalkEnd::Finished));
        }
        let Some(languages) = self.listing(name.target(), Skip::Nothing)? else {
            return Ok(None);
        };
        let mut changed = false;
        for entry in languages
            .entries
            .iter()
            .filter(|entry| !entry.is_subdirectory())
        {
            match visit(self, name.name, self.root.wrapping_add(entry.offset))? {
                Visited::StopTheWalk => return Ok(Some(WalkEnd::Stopped)),
                Visited::Changed => changed = true,
                Visited::Unchanged => {}
            }
        }
        if !languages.complete {
            return Ok(None);
        }
        if !changed {
            self.quiet_languages.insert(quiet);
        }
        Ok(Some(WalkEnd::Finished))
    }

    fn directory_at(&mut self, offset: u32) -> Result<Option<u64>, InputError> {
        let Some(at) = self
            .pages
            .file_offset(self.addresses, self.root.wrapping_add(offset))?
        else {
            return Ok(None);
        };
        Ok(self.pages.bytes(at, DIRECTORY_HEADER_BYTES)?.map(|_| at))
    }

    fn listing(&mut self, offset: u32, skip: Skip) -> Result<Option<Listing>, InputError> {
        let Some(at) = self.directory_at(offset)? else {
            return Ok(None);
        };
        let (Some(named), Some(ids)) = (
            self.pages.u16_at(at.saturating_add(NAMED_ENTRIES_AT))?,
            self.pages.u16_at(at.saturating_add(ID_ENTRIES_AT))?,
        ) else {
            return Ok(None);
        };
        let first_entry_at = at.saturating_add(DIRECTORY_HEADER_BYTES);
        let (first, listed) = match skip {
            Skip::NamedEntries => (
                first_entry_at.saturating_add(u64::from(named).saturating_mul(ENTRY_BYTES)),
                u64::from(ids),
            ),
            Skip::Nothing => (
                first_entry_at,
                u64::from(named).saturating_add(u64::from(ids)),
            ),
        };
        let in_the_object = self
            .pages
            .length()
            .saturating_sub(first)
            .checked_div(ENTRY_BYTES)
            .unwrap_or(0);
        let readable = listed.min(in_the_object);
        let entries = if readable == 0 {
            Vec::new()
        } else {
            self.pages
                .bytes(first, readable.saturating_mul(ENTRY_BYTES))?
                .map_or_else(Vec::new, |bytes| entries_in(&bytes))
        };
        Ok(Some(Listing {
            entries,
            complete: readable == listed,
        }))
    }
}

#[derive(Clone, Copy)]
enum Skip {
    Nothing,
    NamedEntries,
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
