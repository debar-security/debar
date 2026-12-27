use debar_matching::PlacesMarked;

use crate::executable_layout::version_information::resource_pages::ResourcePages;
use crate::executable_layout::version_information::{WalkCutShort, WalkMemory};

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

#[derive(Default)]
pub struct VersionBlocks {
    pub string_keys: PlacesMarked,
    strings_without_a_key: PlacesMarked,
    resources_read: PlacesMarked,
}

enum Walked {
    Finished,
    Stopped,
}

impl VersionBlocks {
    pub fn read_resource(
        &mut self,
        start: u64,
        available: u64,
        pages: &mut ResourcePages<'_>,
        memory: &mut WalkMemory<'_>,
    ) -> Result<(), WalkCutShort> {
        if self.resources_read.contains(start) {
            return Ok(());
        }
        let Some(length) = pages.u16_at(start)?.map(u64::from) else {
            return Ok(());
        };
        if length > available
            || length <= VERSION_INFO_CHILDREN_AT
            || pages.u16_at(start.saturating_add(VALUE_LENGTH_AT))?
                != Some(VERSION_INFO_FIXED_BYTES)
            || !has_key(pages, start, VERSION_INFO_KEY)?
            || pages.u32_at(start.saturating_add(FIXED_FILE_INFO_SIGNATURE_AT))?
                != Some(FIXED_FILE_INFO_SIGNATURE)
        {
            return Ok(());
        }
        memory.marked_while_walking(&mut self.resources_read, start)?;
        self.children(
            start.saturating_add(VERSION_INFO_CHILDREN_AT),
            length.saturating_sub(VERSION_INFO_CHILDREN_AT),
            pages,
            memory,
        )
    }

    fn children(
        &mut self,
        mut child: u64,
        mut remaining: u64,
        pages: &mut ResourcePages<'_>,
        memory: &mut WalkMemory<'_>,
    ) -> Result<(), WalkCutShort> {
        let mut var_file_info_passed = false;
        while remaining > SHORTEST_BLOCK_REMAINDER {
            let Some(child_length) = pages.u16_at(child)?.map(u64::from) else {
                return Ok(());
            };
            if child_length > remaining {
                return Ok(());
            }
            if !var_file_info_passed
                && child_length > VAR_FILE_INFO_SHORTEST
                && has_key(pages, child, VAR_FILE_INFO_KEY)?
            {
                var_file_info_passed = true;
                child = child.saturating_add(child_length);
                remaining = remaining.saturating_sub(child_length);
                continue;
            }
            if child_length > STRING_FILE_INFO_TABLES_AT
                && has_key(pages, child, STRING_FILE_INFO_KEY)?
            {
                self.string_tables(
                    child.saturating_add(STRING_FILE_INFO_TABLES_AT),
                    child_length.saturating_sub(STRING_FILE_INFO_TABLES_AT),
                    pages,
                    memory,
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
        pages: &mut ResourcePages<'_>,
        memory: &mut WalkMemory<'_>,
    ) -> Result<(), WalkCutShort> {
        while remaining > SHORTEST_BLOCK_REMAINDER {
            let Some(table_length) = pages.u16_at(table)?.map(u64::from) else {
                return Ok(());
            };
            if table_length > remaining || table_length <= STRING_TABLE_STRINGS_AT {
                return Ok(());
            }
            remaining = remaining.saturating_sub(table_length);
            let strings = self.strings(
                table.saturating_add(STRING_TABLE_STRINGS_AT),
                table_length.saturating_sub(STRING_TABLE_STRINGS_AT),
                pages,
                memory,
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
        pages: &mut ResourcePages<'_>,
        memory: &mut WalkMemory<'_>,
    ) -> Result<Walked, WalkCutShort> {
        while remaining > SHORTEST_BLOCK_REMAINDER {
            let Some(declared) = pages.u16_at(string)? else {
                return Ok(Walked::Stopped);
            };
            let length = aligned_to_blocks(u64::from(declared));
            if length > remaining || length <= SHORTEST_STRING {
                return Ok(Walked::Stopped);
            }
            self.string(string, length, pages, memory)?;
            string = string.saturating_add(length);
            remaining = remaining.saturating_sub(length);
        }
        Ok(Walked::Finished)
    }

    fn string(
        &mut self,
        string: u64,
        length: u64,
        pages: &mut ResourcePages<'_>,
        memory: &mut WalkMemory<'_>,
    ) -> Result<(), WalkCutShort> {
        let key = string.saturating_add(BLOCK_KEY_AT);
        if self.string_keys.contains(key) || self.strings_without_a_key.contains(string) {
            return Ok(());
        }
        let has_a_key = pages.bytes(string, length)?.is_some_and(|bytes| {
            let key_end = key_end(&bytes);
            key_end < length && length.saturating_sub(key_end) > SHORTEST_VALUE
        });
        if has_a_key {
            pages.charge_a_key()?;
            memory.marked_until_matched(&mut self.string_keys, key)
        } else {
            memory.marked_while_walking(&mut self.strings_without_a_key, string)
        }
    }
}

fn has_key(pages: &mut ResourcePages<'_>, block: u64, key: &str) -> Result<bool, WalkCutShort> {
    let expected: Vec<u8> = key
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    let found = pages.bytes(
        block.saturating_add(BLOCK_KEY_AT),
        u64::try_from(expected.len()).unwrap_or(u64::MAX),
    )?;
    Ok(found.is_some_and(|found| found == expected))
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
