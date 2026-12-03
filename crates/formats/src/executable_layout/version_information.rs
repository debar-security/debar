use std::collections::HashSet;
use std::ops::ControlFlow;

use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::header_fields::{ByteOrder, HeaderFields, low_32_bits};
use crate::little_endian::read_within;

const VERSION_TYPE: u32 = 0x10;
const SUBDIRECTORY: u32 = 0x8000_0000;
const DIRECTORY_HEADER_BYTES: u64 = 16;
const NAMED_ENTRIES_AT: usize = 12;
const ID_ENTRIES_AT: usize = 14;
const DIRECTORY_ENTRY_BYTES: u64 = 8;
const MOST_VERSION_RESOURCES: usize = 16;
const DATA_ENTRY_BYTES: u64 = 16;
const LONGEST_BLOCK: u32 = 0xffff;

const VERSION_INFO_KEY: &str = "VS_VERSION_INFO";
const VERSION_INFO_FIXED_BYTES: u16 = 0x34;
const VERSION_INFO_CHILDREN_AT: usize = 0x5c;
const FIXED_FILE_INFO_SIGNATURE_AT: usize = 0x28;
const FIXED_FILE_INFO_SIGNATURE: u32 = 0xfeef_04bd;
const VAR_FILE_INFO_KEY: &str = "VarFileInfo";
const VAR_FILE_INFO_SHORTEST: usize = 0x1e;
const STRING_FILE_INFO_KEY: &str = "StringFileInfo";
const STRING_FILE_INFO_TABLES_AT: usize = 0x24;
const STRING_TABLE_STRINGS_AT: usize = 24;
const BLOCK_KEY_AT: usize = 6;
const SHORTEST_STRING: usize = 16;
const SHORTEST_VALUE: usize = 2;
const BLOCK_ALIGNMENT: usize = 4;

pub struct ResourceDirectory {
    pub address: u32,
    pub size: u32,
}

pub trait AddressMap {
    fn file_offset(&self, address: u32) -> Option<u32>;
}

pub fn string_keys(
    object: &dyn ObjectBytes,
    resources: &ResourceDirectory,
    addresses: &dyn AddressMap,
) -> Result<Vec<u32>, InputError> {
    if resources.size == 0 {
        return Ok(Vec::new());
    }
    let tree = ResourceTree {
        object,
        addresses,
        root: resources.address,
    };
    let mut keys = Vec::new();
    for data_entry in tree.version_data_entries()? {
        tree.read_string_keys(data_entry, &mut keys)?;
    }
    keys.sort_unstable();
    keys.dedup();
    Ok(keys)
}

struct ResourceTree<'t> {
    object: &'t dyn ObjectBytes,
    addresses: &'t dyn AddressMap,
    root: u32,
}

enum EntriesWalked {
    IdsOnly,
    Every,
}

struct Directory {
    file_offset: u64,
    entries: Vec<DirectoryEntry>,
    every_entry_read: bool,
}

#[derive(Clone, Copy)]
struct DirectoryEntry {
    name: u32,
    offset: u32,
}

impl DirectoryEntry {
    const fn is_subdirectory(self) -> bool {
        self.offset & SUBDIRECTORY != 0
    }

    const fn target(self) -> u32 {
        self.offset & !SUBDIRECTORY
    }
}

struct DataEntries {
    found: Vec<u32>,
    languages_without_data: HashSet<u64>,
}

impl ResourceTree<'_> {
    fn version_data_entries(&self) -> Result<Vec<u32>, InputError> {
        let mut entries = DataEntries {
            found: Vec::new(),
            languages_without_data: HashSet::new(),
        };
        let Some(types) = self.directory(0, &EntriesWalked::IdsOnly)? else {
            return Ok(entries.found);
        };
        let versions = types
            .entries
            .iter()
            .find(|entry| entry.name == VERSION_TYPE && entry.is_subdirectory());
        if let Some(versions) = versions {
            self.walk_names(versions.target(), &mut entries)?;
        }
        Ok(entries.found)
    }

    fn walk_names(&self, offset: u32, entries: &mut DataEntries) -> Result<(), InputError> {
        let Some(names) = self.directory(offset, &EntriesWalked::Every)? else {
            return Ok(());
        };
        for name in names.entries.iter().filter(|entry| entry.is_subdirectory()) {
            if self.walk_languages(name.target(), entries)?.is_break() {
                return Ok(());
            }
        }
        Ok(())
    }

    fn walk_languages(
        &self,
        offset: u32,
        entries: &mut DataEntries,
    ) -> Result<ControlFlow<()>, InputError> {
        let Some(at) = self.directory_file_offset(offset) else {
            return Ok(ControlFlow::Break(()));
        };
        if entries.languages_without_data.contains(&at) {
            return Ok(ControlFlow::Continue(()));
        }
        let Some(languages) = self.directory(offset, &EntriesWalked::Every)? else {
            return Ok(ControlFlow::Break(()));
        };
        let mut any_data = false;
        for language in languages
            .entries
            .iter()
            .filter(|entry| !entry.is_subdirectory())
        {
            any_data = true;
            entries.found.push(self.root.wrapping_add(language.offset));
            if entries.found.len() == MOST_VERSION_RESOURCES {
                return Ok(ControlFlow::Break(()));
            }
        }
        if !languages.every_entry_read {
            return Ok(ControlFlow::Break(()));
        }
        if !any_data {
            entries.languages_without_data.insert(languages.file_offset);
        }
        Ok(ControlFlow::Continue(()))
    }

    fn directory_file_offset(&self, offset: u32) -> Option<u64> {
        self.addresses
            .file_offset(self.root.wrapping_add(offset))
            .map(u64::from)
    }

    fn directory(
        &self,
        offset: u32,
        walked: &EntriesWalked,
    ) -> Result<Option<Directory>, InputError> {
        let Some(at) = self.directory_file_offset(offset) else {
            return Ok(None);
        };
        let Some(header) = read_within(self.object, at, DIRECTORY_HEADER_BYTES)? else {
            return Ok(None);
        };
        let fields = HeaderFields::of(&header, ByteOrder::Little);
        let (Some(named), Some(ids)) = (
            fields.u16_at(NAMED_ENTRIES_AT),
            fields.u16_at(ID_ENTRIES_AT),
        ) else {
            return Ok(None);
        };
        let (skipped, listed) = match walked {
            EntriesWalked::IdsOnly => (named, ids),
            EntriesWalked::Every => (0, named.wrapping_add(ids)),
        };
        let first_entry_at = at
            .saturating_add(DIRECTORY_HEADER_BYTES)
            .saturating_add(u64::from(skipped).saturating_mul(DIRECTORY_ENTRY_BYTES));
        let entries_in_the_object = self
            .object
            .length()
            .saturating_sub(first_entry_at)
            .checked_div(DIRECTORY_ENTRY_BYTES)
            .unwrap_or(0);
        let entries_read = u64::from(listed).min(entries_in_the_object);
        let entry_bytes = if entries_read == 0 {
            Vec::new()
        } else {
            let Some(entry_bytes) = read_within(
                self.object,
                first_entry_at,
                entries_read.saturating_mul(DIRECTORY_ENTRY_BYTES),
            )?
            else {
                return Ok(None);
            };
            entry_bytes
        };
        Ok(Some(Directory {
            file_offset: at,
            entries: directory_entries(&entry_bytes),
            every_entry_read: entries_read == u64::from(listed),
        }))
    }

    fn read_string_keys(&self, data_entry: u32, keys: &mut Vec<u32>) -> Result<(), InputError> {
        let Some(data_entry_at) = self.addresses.file_offset(data_entry) else {
            return Ok(());
        };
        let Some(data_entry) =
            read_within(self.object, u64::from(data_entry_at), DATA_ENTRY_BYTES)?
        else {
            return Ok(());
        };
        let fields = HeaderFields::of(&data_entry, ByteOrder::Little);
        let (Some(data_address), Some(size)) = (fields.u32_at(0), fields.u32_at(4)) else {
            return Ok(());
        };
        let Some(data_at) = self.addresses.file_offset(data_address) else {
            return Ok(());
        };
        let data_end = u64::from(data_at).saturating_add(u64::from(size));
        if size == 0 || data_end > self.object.length() {
            return Ok(());
        }
        let Some(data) = read_within(
            self.object,
            u64::from(data_at),
            u64::from(size.min(LONGEST_BLOCK)),
        )?
        else {
            return Ok(());
        };
        keys.extend(
            string_key_offsets(&data)
                .into_iter()
                .map(|key_at| low_32_bits(u64::from(data_at).saturating_add(key_at))),
        );
        Ok(())
    }
}

fn directory_entries(entry_bytes: &[u8]) -> Vec<DirectoryEntry> {
    entry_bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|entry| {
            let [n0, n1, n2, n3, o0, o1, o2, o3] = *entry;
            DirectoryEntry {
                name: u32::from_le_bytes([n0, n1, n2, n3]),
                offset: u32::from_le_bytes([o0, o1, o2, o3]),
            }
        })
        .collect()
}

fn string_key_offsets(data: &[u8]) -> Vec<u64> {
    let mut keys = Vec::new();
    let _ = read_version_info(data, &mut keys);
    keys
}

fn read_version_info(data: &[u8], keys: &mut Vec<u64>) -> Option<()> {
    if data.len() <= 4 {
        return None;
    }
    let length = usize::from(u16_at(data, 0)?);
    if length > data.len()
        || length <= VERSION_INFO_CHILDREN_AT
        || u16_at(data, 2)? != VERSION_INFO_FIXED_BYTES
        || !has_key(data, 0, VERSION_INFO_KEY)
        || u32_at(data, FIXED_FILE_INFO_SIGNATURE_AT)? != FIXED_FILE_INFO_SIGNATURE
    {
        return None;
    }
    let mut child = VERSION_INFO_CHILDREN_AT;
    let mut remaining = length.checked_sub(VERSION_INFO_CHILDREN_AT)?;
    let mut var_file_info_passed = false;
    while remaining > 6 {
        let child_length = usize::from(u16_at(data, child)?);
        if child_length > remaining {
            return None;
        }
        if !var_file_info_passed
            && child_length > VAR_FILE_INFO_SHORTEST
            && has_key(data, child, VAR_FILE_INFO_KEY)
        {
            var_file_info_passed = true;
            child = child.checked_add(child_length)?;
            remaining = remaining.checked_sub(child_length)?;
            continue;
        }
        if child_length <= STRING_FILE_INFO_TABLES_AT || !has_key(data, child, STRING_FILE_INFO_KEY)
        {
            return None;
        }
        return read_string_tables(
            data,
            child.checked_add(STRING_FILE_INFO_TABLES_AT)?,
            child_length.checked_sub(STRING_FILE_INFO_TABLES_AT)?,
            keys,
        );
    }
    None
}

fn read_string_tables(
    data: &[u8],
    mut table: usize,
    mut remaining: usize,
    keys: &mut Vec<u64>,
) -> Option<()> {
    while remaining > 6 {
        let table_length = usize::from(u16_at(data, table)?);
        if table_length > remaining || table_length <= STRING_TABLE_STRINGS_AT {
            return None;
        }
        remaining = remaining.checked_sub(table_length)?;
        read_strings(
            data,
            table.checked_add(STRING_TABLE_STRINGS_AT)?,
            table_length.checked_sub(STRING_TABLE_STRINGS_AT)?,
            keys,
        )?;
        table = table.checked_add(table_length)?;
    }
    Some(())
}

fn read_strings(
    data: &[u8],
    mut string: usize,
    mut remaining: usize,
    keys: &mut Vec<u64>,
) -> Option<()> {
    while remaining > 6 {
        let length = aligned_to_blocks(usize::from(u16_at(data, string)?));
        if length > remaining || length <= SHORTEST_STRING {
            return None;
        }
        let key_end = key_end(data.get(string..string.checked_add(length)?)?);
        if key_end < length && length.checked_sub(key_end)? > SHORTEST_VALUE {
            keys.push(u64::try_from(string.checked_add(BLOCK_KEY_AT)?).ok()?);
        }
        string = string.checked_add(length)?;
        remaining = remaining.checked_sub(length)?;
    }
    Some(())
}

fn key_end(string: &[u8]) -> usize {
    let mut at = BLOCK_KEY_AT;
    while let Some(unit) = string.get(at..at.saturating_add(2)) {
        at = at.saturating_add(2);
        if unit == [0, 0] {
            break;
        }
    }
    aligned_to_blocks(at)
}

const fn aligned_to_blocks(length: usize) -> usize {
    length.saturating_add(BLOCK_ALIGNMENT - 1) & !(BLOCK_ALIGNMENT - 1)
}

fn has_key(data: &[u8], block: usize, key: &str) -> bool {
    let Some(key_at) = block.checked_add(BLOCK_KEY_AT) else {
        return false;
    };
    let mut units = key.encode_utf16().chain([0]).flat_map(u16::to_le_bytes);
    let key_bytes = key.len().saturating_add(1).saturating_mul(2);
    key_at
        .checked_add(key_bytes)
        .and_then(|end| data.get(key_at..end))
        .is_some_and(|found| found.iter().all(|byte| units.next() == Some(*byte)))
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    HeaderFields::of(data, ByteOrder::Little).u16_at(at)
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    HeaderFields::of(data, ByteOrder::Little).u32_at(at)
}
