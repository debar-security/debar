use std::collections::BTreeMap;

use crate::executable_layout::version_information::resource_pages::ResourcePages;
use crate::executable_layout::version_information::{AddressMap, WalkCutShort, WalkMemory};

const VERSION_TYPE: u32 = 0x10;
const SUBDIRECTORY: u32 = 0x8000_0000;
const DIRECTORY_HEADER_BYTES: u64 = 16;
const NAMED_ENTRIES_AT: u64 = 12;
const ID_ENTRIES_AT: u64 = 14;
const ENTRY_BYTES: u64 = 8;
const ENTRY_BYTES_IN_A_SLICE: usize = 8;
const ENTRIES_READ_AT_ONCE: u32 = 512;
const RUN_HELD_BYTES: u64 = 48;

type VisitDataEntry<'v> =
    dyn FnMut(&mut ResourcePages<'_>, &mut WalkMemory<'_>, u32) -> Result<(), WalkCutShort> + 'v;

pub fn each_version_data_entry(
    pages: &mut ResourcePages<'_>,
    addresses: &dyn AddressMap,
    root: u32,
    memory: &mut WalkMemory<'_>,
    visit: &mut VisitDataEntry<'_>,
) -> Result<(), WalkCutShort> {
    Walk {
        pages,
        addresses,
        root,
        memory,
        visit,
        examined_runs: Default::default(),
        room_for_runs: 0,
    }
    .whole_tree()
}

struct Walk<'w, 'o, 'm, 'v> {
    pages: &'w mut ResourcePages<'o>,
    addresses: &'w dyn AddressMap,
    root: u32,
    memory: &'w mut WalkMemory<'m>,
    visit: &'w mut VisitDataEntry<'v>,
    examined_runs: [BTreeMap<u64, u64>; 8],
    room_for_runs: usize,
}

struct Directory {
    first_entry_at: u64,
    named: u16,
    ids: u16,
}

#[derive(Clone, Copy)]
struct Entry {
    name: u32,
    offset: u32,
}

impl Directory {
    fn every_entry(&self) -> u32 {
        u32::from(self.named).saturating_add(u32::from(self.ids))
    }
}

impl Entry {
    const fn is_subdirectory(self) -> bool {
        self.offset & SUBDIRECTORY != 0
    }

    const fn target(self) -> u32 {
        self.offset & !SUBDIRECTORY
    }
}

impl Walk<'_, '_, '_, '_> {
    fn whole_tree(&mut self) -> Result<(), WalkCutShort> {
        let Some(types) = self.directory(0)? else {
            return Ok(());
        };
        let ids_at = types
            .first_entry_at
            .saturating_add(u64::from(types.named).saturating_mul(ENTRY_BYTES));
        let readable = self.readable_entries(ids_at, u32::from(types.ids));
        let mut examined = 0;
        while examined < readable {
            let type_entries = self.entries(ids_at, examined, readable)?;
            let versions = type_entries
                .iter()
                .find(|entry| entry.name == VERSION_TYPE && entry.is_subdirectory());
            if let Some(versions) = versions {
                return self.names(versions.target());
            }
            examined = examined.saturating_add(ENTRIES_READ_AT_ONCE);
        }
        Ok(())
    }

    fn names(&mut self, offset: u32) -> Result<(), WalkCutShort> {
        let Some(names) = self.directory(offset)? else {
            return Ok(());
        };
        let readable = self.readable_entries(names.first_entry_at, names.every_entry());
        let mut examined = 0;
        while examined < readable {
            let name_entries = self.entries(names.first_entry_at, examined, readable)?;
            for name in name_entries.iter().filter(|entry| entry.is_subdirectory()) {
                self.languages(name.target())?;
            }
            examined = examined.saturating_add(ENTRIES_READ_AT_ONCE);
        }
        Ok(())
    }

    fn languages(&mut self, offset: u32) -> Result<(), WalkCutShort> {
        let Some(languages) = self.directory(offset)? else {
            return Ok(());
        };
        let readable = self.readable_entries(languages.first_entry_at, languages.every_entry());
        let end = languages
            .first_entry_at
            .saturating_add(u64::from(readable).saturating_mul(ENTRY_BYTES));
        self.examine_data_entries(languages.first_entry_at, end)
    }

    fn examine_data_entries(&mut self, first: u64, end: u64) -> Result<(), WalkCutShort> {
        let residue = usize::try_from(first.checked_rem(ENTRY_BYTES).unwrap_or(0)).unwrap_or(0);
        let Some(runs) = self.examined_runs.get_mut(residue) else {
            return Ok(());
        };
        let mut position = first;
        while position < end {
            if let Some((_, &run_end)) = runs.range(..=position).next_back()
                && run_end > position
            {
                position = run_end;
                continue;
            }
            let unexamined_end = runs
                .range(position..)
                .next()
                .map_or(end, |(&run_start, _)| run_start.min(end));
            let read_end = position
                .saturating_add(u64::from(ENTRIES_READ_AT_ONCE).saturating_mul(ENTRY_BYTES))
                .min(unexamined_end);
            let Some(bytes) = self
                .pages
                .bytes(position, read_end.saturating_sub(position))?
            else {
                return Ok(());
            };
            for entry in entries_in(&bytes).filter(|entry| !entry.is_subdirectory()) {
                (self.visit)(
                    self.pages,
                    self.memory,
                    self.root.wrapping_add(entry.offset),
                )?;
            }
            record_run(runs, position, read_end);
            position = read_end;
        }
        let runs_held = self
            .examined_runs
            .iter()
            .map(BTreeMap::len)
            .fold(0, usize::saturating_add);
        if runs_held > self.room_for_runs {
            self.memory.grown_while_walking(RUN_HELD_BYTES)?;
            self.room_for_runs = runs_held;
        }
        Ok(())
    }

    fn directory(&mut self, offset: u32) -> Result<Option<Directory>, WalkCutShort> {
        let Some(at) = self
            .pages
            .file_offset(self.addresses, self.root.wrapping_add(offset))?
        else {
            return Ok(None);
        };
        if self.pages.bytes(at, DIRECTORY_HEADER_BYTES)?.is_none() {
            return Ok(None);
        }
        let named = self.pages.u16_at(at.saturating_add(NAMED_ENTRIES_AT))?;
        let ids = self.pages.u16_at(at.saturating_add(ID_ENTRIES_AT))?;
        Ok(named.zip(ids).map(|(named, ids)| Directory {
            first_entry_at: at.saturating_add(DIRECTORY_HEADER_BYTES),
            named,
            ids,
        }))
    }

    fn readable_entries(&self, first: u64, listed: u32) -> u32 {
        let in_the_object = self
            .pages
            .length()
            .saturating_sub(first)
            .checked_div(ENTRY_BYTES)
            .unwrap_or(0);
        u32::try_from(in_the_object.min(u64::from(listed))).unwrap_or(listed)
    }

    fn entries(
        &mut self,
        first: u64,
        examined: u32,
        readable: u32,
    ) -> Result<Vec<Entry>, WalkCutShort> {
        let listed = readable.saturating_sub(examined).min(ENTRIES_READ_AT_ONCE);
        let at = first.saturating_add(u64::from(examined).saturating_mul(ENTRY_BYTES));
        let bytes = self
            .pages
            .bytes(at, u64::from(listed).saturating_mul(ENTRY_BYTES))?
            .unwrap_or_default();
        Ok(entries_in(&bytes).collect())
    }
}

fn entries_in(bytes: &[u8]) -> impl Iterator<Item = Entry> + '_ {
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
}

fn record_run(runs: &mut BTreeMap<u64, u64>, start: u64, end: u64) {
    let mut merged_start = start;
    let mut merged_end = end;
    if let Some((&before_start, &before_end)) = runs.range(..start).next_back()
        && before_end == start
    {
        merged_start = before_start;
    }
    if let Some(after_end) = runs.remove(&end) {
        merged_end = after_end;
    }
    runs.insert(merged_start, merged_end);
}
