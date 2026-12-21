use std::collections::BTreeMap;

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

pub struct VersionResource {
    pub length: u16,
    pub string_keys: Vec<u64>,
}

pub struct VersionBlocks<'p, 'o> {
    pages: &'p mut ResourcePages<'o>,
    keys_of_strings: BTreeMap<u64, Option<u64>>,
}

enum Walked {
    Finished,
    Stopped,
}

impl<'p, 'o> VersionBlocks<'p, 'o> {
    pub fn new(pages: &'p mut ResourcePages<'o>) -> Self {
        Self {
            pages,
            keys_of_strings: BTreeMap::new(),
        }
    }

    pub fn pages(&mut self) -> &mut ResourcePages<'o> {
        self.pages
    }

    pub fn resource_at(&mut self, start: u64) -> Result<Option<VersionResource>, InputError> {
        let Some(length) = self.pages.u16_at(start)? else {
            return Ok(None);
        };
        let mut resource = VersionResource {
            length,
            string_keys: Vec::new(),
        };
        let length = u64::from(length);
        if length <= VERSION_INFO_CHILDREN_AT
            || self.pages.u16_at(start.saturating_add(VALUE_LENGTH_AT))?
                != Some(VERSION_INFO_FIXED_BYTES)
            || !self.has_key(start, VERSION_INFO_KEY)?
            || self
                .pages
                .u32_at(start.saturating_add(FIXED_FILE_INFO_SIGNATURE_AT))?
                != Some(FIXED_FILE_INFO_SIGNATURE)
        {
            return Ok(Some(resource));
        }
        self.children(
            start.saturating_add(VERSION_INFO_CHILDREN_AT),
            length.saturating_sub(VERSION_INFO_CHILDREN_AT),
            &mut resource.string_keys,
        )?;
        Ok(Some(resource))
    }

    fn children(
        &mut self,
        mut child: u64,
        mut remaining: u64,
        keys: &mut Vec<u64>,
    ) -> Result<(), InputError> {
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
                    keys,
                )?;
            }
            return Ok(());
        }
        Ok(())
    }

    fn string_tables(
        &mut self,
        mut table: u64,
        mut remaining: u64,
        keys: &mut Vec<u64>,
    ) -> Result<(), InputError> {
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
                keys,
            )?;
            if let Walked::Stopped = strings {
                return Ok(());
            }
            table = table.saturating_add(table_length);
        }
        Ok(())
    }

    fn strings(
        &mut self,
        mut string: u64,
        mut remaining: u64,
        keys: &mut Vec<u64>,
    ) -> Result<Walked, InputError> {
        while remaining > SHORTEST_BLOCK_REMAINDER {
            let Some(declared) = self.pages.u16_at(string)? else {
                return Ok(Walked::Stopped);
            };
            let length = aligned_to_blocks(u64::from(declared));
            if length > remaining || length <= SHORTEST_STRING {
                return Ok(Walked::Stopped);
            }
            if let Some(key) = self.key_of_string(string, length)? {
                keys.push(key);
            }
            string = string.saturating_add(length);
            remaining = remaining.saturating_sub(length);
        }
        Ok(Walked::Finished)
    }

    fn key_of_string(&mut self, string: u64, length: u64) -> Result<Option<u64>, InputError> {
        if let Some(known) = self.keys_of_strings.get(&string) {
            return Ok(*known);
        }
        let key = match self.pages.bytes(string, length)? {
            Some(bytes) => {
                let key_end = key_end(&bytes);
                (key_end < length && length.saturating_sub(key_end) > SHORTEST_VALUE)
                    .then(|| string.saturating_add(BLOCK_KEY_AT))
            }
            None => None,
        };
        self.keys_of_strings.insert(string, key);
        Ok(key)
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
