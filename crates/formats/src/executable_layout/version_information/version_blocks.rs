use std::collections::BTreeSet;

use debar_platform::input::InputError;

use crate::executable_layout::version_information::resource_pages::ResourcePages;
use crate::executable_layout::version_information::string_chains::{
    Followed, StringChains, Walked,
};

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
pub const SHORTEST_BLOCK_REMAINDER: u64 = 6;
const SHORTEST_STRING: u64 = 16;
const SHORTEST_VALUE: u64 = 2;
const BLOCK_ALIGNMENT: u64 = 4;
const VALUE_LENGTH_AT: u64 = 2;

pub struct VersionBlocks<'p, 'o> {
    pages: &'p mut ResourcePages<'o>,
    keys: BTreeSet<u64>,
    strings: StringChains,
}

impl<'p, 'o> VersionBlocks<'p, 'o> {
    pub fn new(pages: &'p mut ResourcePages<'o>) -> Self {
        Self {
            pages,
            keys: BTreeSet::new(),
            strings: StringChains::default(),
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
        self.pages.charge_records(1)?;
        let mut place = self.strings.place_of(first);
        loop {
            self.pages.charge_records(1)?;
            match self.strings.followed(place, end) {
                Followed::ToItsEnd(walked) => return Ok(walked),
                Followed::Into(joined) => place = joined,
                Followed::ToAnUnreadString(string) => {
                    let length = self
                        .pages
                        .u16_at(string)?
                        .map(|declared| aligned_to_blocks(u64::from(declared)))
                        .filter(|length| *length > SHORTEST_STRING);
                    let Some(length) = length else {
                        self.strings.no_string_follows(place);
                        return Ok(Walked::Stopped);
                    };
                    if length > end.saturating_sub(string) {
                        return Ok(Walked::Stopped);
                    }
                    self.keep_key_of_string(string, length)?;
                    self.pages.charge_records(1)?;
                    place = self.strings.a_string_follows(place, length);
                }
            }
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

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    const PLACES_FOR_A_STRING: usize = 40;
    const ROOM_PAST_THE_LAST_PLACE: usize = 64;
    const LAYOUTS: usize = 300;
    const STRINGS_IN_A_ROW: usize = 400;
    const WALKS_OVER_A_LAYOUT: usize = 40;

    struct Picked(u64);

    impl Picked {
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 % u64::try_from(bound).unwrap()).unwrap()
        }
    }

    fn strings_laid_over_one_another(picked: &mut Picked) -> Vec<u8> {
        let mut bytes = vec![0; 4 * PLACES_FOR_A_STRING + ROOM_PAST_THE_LAST_PLACE];
        for place in 0..PLACES_FOR_A_STRING {
            let length = match picked.below(16) {
                0 => 12,
                shorter => u8::try_from(17 + shorter % 8).unwrap(),
            };
            bytes[4 * place] = length;
        }
        bytes
    }

    fn walked_on_its_own(bytes: &[u8], first: usize, end: usize, keys: &mut BTreeSet<u64>) -> bool {
        let mut string = first;
        while end - string > 6 {
            let length = usize::from(bytes[string]).next_multiple_of(4);
            if length <= 16 || length > end - string {
                return false;
            }
            keys.insert(u64::try_from(string + 6).unwrap());
            string += length;
        }
        true
    }

    #[test]
    fn a_walk_over_strings_read_before_costs_less_than_reading_one_of_them() {
        let bytes = [&[20, 0, 0, 0][..], &[0; 16]]
            .concat()
            .repeat(STRINGS_IN_A_ROW);
        let object: &[u8] = &bytes;
        let work = WorkMeter::unlimited();
        let mut pages = ResourcePages::new(&object, &work);
        let mut blocks = VersionBlocks::new(&mut pages);
        let mut units_to_walk = |first: usize, end: usize| {
            let before = work.spent();
            let walked = blocks
                .strings(
                    u64::try_from(first).unwrap(),
                    u64::try_from(end - first).unwrap(),
                )
                .unwrap();
            assert!(matches!(walked, Walked::Finished));
            work.spent() - before
        };
        let reading = units_to_walk(20, bytes.len());
        let one_before_them = units_to_walk(0, bytes.len());
        assert!(
            one_before_them * u64::try_from(STRINGS_IN_A_ROW).unwrap() < 3 * reading,
            "{one_before_them} units to read one string before them, {reading} to read them"
        );
        for (first, end, walked) in [
            (0, bytes.len(), "all of them"),
            (0, bytes.len() - 20, "all but the last"),
            (20, bytes.len(), "all but the first"),
        ] {
            let again = units_to_walk(first, end);
            assert!(
                again * u64::try_from(STRINGS_IN_A_ROW).unwrap() < reading,
                "{again} units to walk {walked} again, {reading} to read them"
            );
        }
    }

    #[test]
    fn strings_walked_before_end_a_walk_where_walking_them_alone_does() {
        let mut picked = Picked(0x9e37_79b9_7f4a_7c15);
        let mut outcomes = [0usize; 2];
        for _ in 0..LAYOUTS {
            let bytes = strings_laid_over_one_another(&mut picked);
            let object: &[u8] = &bytes;
            let work = WorkMeter::unlimited();
            let mut pages = ResourcePages::new(&object, &work);
            let mut blocks = VersionBlocks::new(&mut pages);
            let mut keys = BTreeSet::new();
            for _ in 0..WALKS_OVER_A_LAYOUT {
                let first = 4 * picked.below(PLACES_FOR_A_STRING);
                let length = picked.below(bytes.len() - first);
                let walked = blocks
                    .strings(
                        u64::try_from(first).unwrap(),
                        u64::try_from(length).unwrap(),
                    )
                    .unwrap();
                let finished = walked_on_its_own(&bytes, first, first + length, &mut keys);
                assert_eq!(
                    matches!(walked, Walked::Finished),
                    finished,
                    "{length} bytes of strings from {first} of {bytes:?}"
                );
                outcomes[usize::from(finished)] += 1;
            }
            assert_eq!(blocks.into_keys(), keys.into_iter().collect::<Vec<_>>());
        }
        assert!(outcomes.iter().all(|count| *count > 1_000), "{outcomes:?}");
    }
}
