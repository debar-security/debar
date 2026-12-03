use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use debar_platform::input::InputError;

use crate::executable_layout::version_information::AddressMap;
use crate::executable_layout::version_information::resource_pages::ResourcePages;

const VERSION_TYPE: u32 = 0x10;
const SUBDIRECTORY: u32 = 0x8000_0000;
const DIRECTORY_HEADER_BYTES: u64 = 16;
const NAMED_ENTRIES_AT: u64 = 12;
const ID_ENTRIES_AT: u64 = 14;
const ENTRY_BYTES: u64 = 8;
const ENTRY_BYTES_IN_A_SLICE: usize = 8;

pub fn version_data_entries(
    pages: &mut ResourcePages<'_>,
    addresses: &dyn AddressMap,
    root: u32,
) -> Result<BTreeSet<u32>, InputError> {
    let mut walk = Walk {
        pages,
        addresses,
        root,
        data_entries: BTreeSet::new(),
        examined_runs: Default::default(),
    };
    walk.whole_tree()?;
    Ok(walk.data_entries)
}

struct Walk<'w, 'o> {
    pages: &'w mut ResourcePages<'o>,
    addresses: &'w dyn AddressMap,
    root: u32,
    data_entries: BTreeSet<u32>,
    examined_runs: [BTreeMap<u64, u64>; 8],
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

impl Entry {
    const fn is_subdirectory(self) -> bool {
        self.offset & SUBDIRECTORY != 0
    }

    const fn target(self) -> u32 {
        self.offset & !SUBDIRECTORY
    }
}

impl Walk<'_, '_> {
    fn whole_tree(&mut self) -> Result<(), InputError> {
        let Some(types) = self.directory(0)? else {
            return Ok(());
        };
        let ids_at = types
            .first_entry_at
            .saturating_add(u64::from(types.named).saturating_mul(ENTRY_BYTES));
        let type_entries = self.entries(ids_at, types.ids)?;
        let versions = type_entries
            .iter()
            .find(|entry| entry.name == VERSION_TYPE && entry.is_subdirectory());
        if let Some(versions) = versions {
            self.names(versions.target())?;
        }
        Ok(())
    }

    fn names(&mut self, offset: u32) -> Result<(), InputError> {
        let Some(names) = self.directory(offset)? else {
            return Ok(());
        };
        let name_entries =
            self.entries(names.first_entry_at, names.named.wrapping_add(names.ids))?;
        for name in name_entries.iter().filter(|entry| entry.is_subdirectory()) {
            if self.languages(name.target())?.is_break() {
                break;
            }
        }
        Ok(())
    }

    fn languages(&mut self, offset: u32) -> Result<ControlFlow<()>, InputError> {
        let Some(languages) = self.directory(offset)? else {
            return Ok(ControlFlow::Break(()));
        };
        let listed = languages.named.wrapping_add(languages.ids);
        let readable = self.readable_entries(languages.first_entry_at, listed);
        let end = languages
            .first_entry_at
            .saturating_add(u64::from(readable).saturating_mul(ENTRY_BYTES));
        self.examine_data_entries(languages.first_entry_at, end)?;
        Ok(if readable < listed {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        })
    }

    fn examine_data_entries(&mut self, first: u64, end: u64) -> Result<(), InputError> {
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
            let Some(bytes) = self
                .pages
                .bytes(position, unexamined_end.saturating_sub(position))?
            else {
                return Ok(());
            };
            for entry in entries_in(&bytes) {
                if !entry.is_subdirectory() {
                    self.data_entries
                        .insert(self.root.wrapping_add(entry.offset));
                }
            }
            record_run(runs, position, unexamined_end);
            position = unexamined_end;
        }
        Ok(())
    }

    fn directory(&mut self, offset: u32) -> Result<Option<Directory>, InputError> {
        let Some(at) = self.addresses.file_offset(self.root.wrapping_add(offset)) else {
            return Ok(None);
        };
        let at = u64::from(at);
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

    fn readable_entries(&self, first: u64, listed: u16) -> u16 {
        let in_the_object = self
            .pages
            .length()
            .saturating_sub(first)
            .checked_div(ENTRY_BYTES)
            .unwrap_or(0);
        u16::try_from(in_the_object.min(u64::from(listed))).unwrap_or(listed)
    }

    fn entries(&mut self, first: u64, listed: u16) -> Result<Vec<Entry>, InputError> {
        let readable = self.readable_entries(first, listed);
        if readable == 0 {
            return Ok(Vec::new());
        }
        let bytes = self
            .pages
            .bytes(first, u64::from(readable).saturating_mul(ENTRY_BYTES))?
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
