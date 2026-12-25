use std::collections::{BTreeMap, BTreeSet};

use debar_platform::input::InputError;

use crate::executable_layout::version_information::resource_pages::ResourcePages;

const VERSION_INFO_KEY: &str = "VS_VERSION_INFO";
const VERSION_INFO_FIXED_BYTES: u16 = 0x34;
const VERSION_INFO_CHILDREN_AT: u64 = 0x5c;
const FIXED_FILE_INFO_SIGNATURE_AT: u64 = 0x28;
const FIXED_FILE_INFO_SIGNATURE: u32 = 0xfeef_04bd;
const VAR_FILE_INFO_KEY: &str = "VarFileInfo";
const VAR_FILE_INFO_SHORTEST: u64 = 0x1e;
const STRING_FILE_INFO_KEY: &str = "StringFileInfo";
const STRING_FILE_INFO_TABLES_AT: u64 = 0x24;
const STRING_TABLE_STRINGS_AT: u64 = 24;
const BLOCK_KEY_AT: u64 = 6;
const SHORTEST_BLOCK_REMAINDER: u64 = 6;
const SHORTEST_STRING: u64 = 16;
const SHORTEST_VALUE: u64 = 2;
const BLOCK_ALIGNMENT: u64 = 4;
const VALUE_LENGTH_AT: u64 = 2;

pub struct VersionBlocks<'p, 'o> {
    pages: &'p mut ResourcePages<'o>,
    keys: BTreeSet<u64>,
    names_read: BTreeSet<u64>,
    strings_passed: BTreeMap<u64, Passed>,
    walks: Vec<Walked>,
}

#[derive(Clone, Copy)]
struct Passed {
    towards: u64,
    by_walk: usize,
}

#[derive(Clone, Copy)]
enum Walked {
    Finished,
    Stopped,
}

impl<'p, 'o> VersionBlocks<'p, 'o> {
    pub fn new(pages: &'p mut ResourcePages<'o>) -> Self {
        Self {
            pages,
            keys: BTreeSet::new(),
            names_read: BTreeSet::new(),
            strings_passed: BTreeMap::new(),
            walks: Vec::new(),
        }
    }

    pub fn pages(&mut self) -> &mut ResourcePages<'o> {
        self.pages
    }

    pub fn into_keys(self) -> Vec<u64> {
        self.keys.into_iter().collect()
    }

    pub fn keep_keys_of_a_resource_within(
        &mut self,
        start: u64,
        available: u64,
    ) -> Result<bool, InputError> {
        let Some(length) = self.pages.u16_at(start)?.map(u64::from) else {
            return Ok(false);
        };
        if length > available {
            return Ok(false);
        }
        if length <= VERSION_INFO_CHILDREN_AT
            || self.pages.u16_at(start.saturating_add(VALUE_LENGTH_AT))?
                != Some(VERSION_INFO_FIXED_BYTES)
            || !self.has_key(start, VERSION_INFO_KEY)?
            || self
                .pages
                .u32_at(start.saturating_add(FIXED_FILE_INFO_SIGNATURE_AT))?
                != Some(FIXED_FILE_INFO_SIGNATURE)
        {
            return Ok(true);
        }
        self.children(
            start.saturating_add(VERSION_INFO_CHILDREN_AT),
            length.saturating_sub(VERSION_INFO_CHILDREN_AT),
        )?;
        Ok(true)
    }

    fn children(&mut self, mut child: u64, mut remaining: u64) -> Result<(), InputError> {
        let mut var_file_info_passed = false;
        while remaining > SHORTEST_BLOCK_REMAINDER {
            let Some(child_length) = self.pages.u16_at(child)?.map(u64::from) else {
                return Ok(());
            };
            if child_length > remaining {
                return Ok(());
            }
            if !var_file_info_passed
                && child_length > VAR_FILE_INFO_SHORTEST
                && self.has_key(child, VAR_FILE_INFO_KEY)?
            {
                var_file_info_passed = true;
                child = child.saturating_add(child_length);
                remaining = remaining.saturating_sub(child_length);
                continue;
            }
            if child_length > STRING_FILE_INFO_TABLES_AT
                && self.has_key(child, STRING_FILE_INFO_KEY)?
            {
                self.string_tables(
                    child.saturating_add(STRING_FILE_INFO_TABLES_AT),
                    child_length.saturating_sub(STRING_FILE_INFO_TABLES_AT),
                )?;
            }
            return Ok(());
        }
        Ok(())
    }

    fn string_tables(&mut self, mut table: u64, mut remaining: u64) -> Result<(), InputError> {
        while remaining > SHORTEST_BLOCK_REMAINDER {
            let Some(table_length) = self.pages.u16_at(table)?.map(u64::from) else {
                return Ok(());
            };
            if table_length > remaining || table_length <= STRING_TABLE_STRINGS_AT {
                return Ok(());
            }
            remaining = remaining.saturating_sub(table_length);
            let strings = self.strings(
                table.saturating_add(STRING_TABLE_STRINGS_AT),
                table_length.saturating_sub(STRING_TABLE_STRINGS_AT),
            )?;
            if let Walked::Stopped = strings {
                return Ok(());
            }
            table = table.saturating_add(table_length);
        }
        Ok(())
    }

    fn strings(&mut self, first: u64, length: u64) -> Result<Walked, InputError> {
        let end = first.saturating_add(length);
        let by_walk = self.walks.len();
        let walked = self.strings_not_yet_passed(
            first,
            Passed {
                towards: end,
                by_walk,
            },
        )?;
        self.walks.push(walked);
        Ok(walked)
    }

    fn strings_not_yet_passed(
        &mut self,
        mut string: u64,
        walk: Passed,
    ) -> Result<Walked, InputError> {
        loop {
            let remaining = walk.towards.saturating_sub(string);
            if remaining <= SHORTEST_BLOCK_REMAINDER {
                return Ok(Walked::Finished);
            }
            self.pages.charge_records(1)?;
            let passed_before = self.strings_passed.insert(string, walk);
            if let Some(before) = passed_before
                && before.towards == walk.towards
                && let Some(walked) = self.walks.get(before.by_walk)
            {
                return Ok(*walked);
            }
            let Some(declared) = self.pages.u16_at(string)? else {
                return Ok(Walked::Stopped);
            };
            let length = aligned_to_blocks(u64::from(declared));
            if length > remaining || length <= SHORTEST_STRING {
                return Ok(Walked::Stopped);
            }
            if self.names_read.insert(string) {
                self.keep_key_of_string(string, length)?;
            }
            string = string.saturating_add(length);
        }
    }

    fn keep_key_of_string(&mut self, string: u64, length: u64) -> Result<(), InputError> {
        let Some(bytes) = self.pages.bytes(string, length)? else {
            return Ok(());
        };
        let key_end = key_end(&bytes);
        self.pages.charge_name(key_end)?;
        if key_end < length && length.saturating_sub(key_end) > SHORTEST_VALUE {
            self.pages.charge_records(1)?;
            self.keys.insert(string.saturating_add(BLOCK_KEY_AT));
        }
        Ok(())
    }

    fn has_key(&mut self, block: u64, key: &str) -> Result<bool, InputError> {
        let expected: Vec<u8> = key
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        let found = self.pages.bytes(
            block.saturating_add(BLOCK_KEY_AT),
            u64::try_from(expected.len()).unwrap_or(u64::MAX),
        )?;
        Ok(found.is_some_and(|found| found == expected))
    }
}

fn key_end(string: &[u8]) -> u64 {
    let units = string
        .get(usize::try_from(BLOCK_KEY_AT).unwrap_or(usize::MAX)..)
        .unwrap_or_default()
        .as_chunks::<2>()
        .0;
    let mut end = BLOCK_KEY_AT;
    for unit in units {
        end = end.saturating_add(2);
        if *unit == [0, 0] {
            break;
        }
    }
    aligned_to_blocks(end)
}

const fn aligned_to_blocks(length: u64) -> u64 {
    length.saturating_add(BLOCK_ALIGNMENT - 1) & !(BLOCK_ALIGNMENT - 1)
}
