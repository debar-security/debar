use debar_matching::{PlacesMarked, ResourceWork};

use crate::executable_layout::program_resources::Resources;
use crate::executable_layout::version_information::block_runs::{BlockRuns, Walked};
use crate::executable_layout::version_information::resource_pages::ResourcePages;
use crate::executable_layout::walk_room::{WalkCutShort, WalkRoom};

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
const KEY_BYTES_READ_AT_ONCE: usize = 128;
const VALUE_LENGTH_AT: u64 = 2;

pub struct VersionBlocks<'r> {
    resources_examined: PlacesMarked,
    tables_finished: PlacesMarked,
    tables: BlockRuns,
    strings: VersionStrings<'r>,
}

struct VersionStrings<'r> {
    keys: PlacesMarked,
    room_for_keys: &'r mut WalkRoom,
    without_a_key: PlacesMarked,
    runs: BlockRuns,
}

impl<'r> VersionBlocks<'r> {
    pub fn kept_within(room_for_keys: &'r mut WalkRoom) -> Self {
        Self {
            resources_examined: PlacesMarked::default(),
            tables_finished: PlacesMarked::default(),
            tables: BlockRuns::default(),
            strings: VersionStrings {
                keys: PlacesMarked::default(),
                room_for_keys,
                without_a_key: PlacesMarked::default(),
                runs: BlockRuns::default(),
            },
        }
    }

    pub fn into_keys(self) -> PlacesMarked {
        self.strings.keys
    }

    pub fn read_resource(
        &mut self,
        start: u64,
        available: u64,
        resources: &mut Resources<'_, '_>,
    ) -> Result<(), WalkCutShort> {
        resources.pages.charge(ResourceWork::PlaceLookedUp)?;
        if self.resources_examined.contains(start) {
            return Ok(());
        }
        let Some(length) = declared_length(&mut resources.pages, start)? else {
            return Ok(());
        };
        if length > available {
            return Ok(());
        }
        resources.pages.charge(ResourceWork::PlaceMarked)?;
        resources.room.mark(&mut self.resources_examined, start)?;
        if length <= VERSION_INFO_CHILDREN_AT
            || resources
                .pages
                .u16_at(start.saturating_add(VALUE_LENGTH_AT))?
                != Some(VERSION_INFO_FIXED_BYTES)
            || !has_key(&mut resources.pages, start, VERSION_INFO_KEY)?
            || resources
                .pages
                .u32_at(start.saturating_add(FIXED_FILE_INFO_SIGNATURE_AT))?
                != Some(FIXED_FILE_INFO_SIGNATURE)
        {
            return Ok(());
        }
        self.children(
            start.saturating_add(VERSION_INFO_CHILDREN_AT),
            length.saturating_sub(VERSION_INFO_CHILDREN_AT),
            resources,
        )
    }

    fn children(
        &mut self,
        mut child: u64,
        mut remaining: u64,
        resources: &mut Resources<'_, '_>,
    ) -> Result<(), WalkCutShort> {
        let mut var_file_info_passed = false;
        while remaining > SHORTEST_BLOCK_REMAINDER {
            let Some(child_length) = declared_length(&mut resources.pages, child)? else {
                return Ok(());
            };
            if child_length > remaining {
                return Ok(());
            }
            if !var_file_info_passed
                && child_length > VAR_FILE_INFO_SHORTEST
                && has_key(&mut resources.pages, child, VAR_FILE_INFO_KEY)?
            {
                var_file_info_passed = true;
                child = child.saturating_add(child_length);
                remaining = remaining.saturating_sub(child_length);
                continue;
            }
            if child_length > STRING_FILE_INFO_TABLES_AT
                && has_key(&mut resources.pages, child, STRING_FILE_INFO_KEY)?
            {
                self.string_tables(
                    child.saturating_add(STRING_FILE_INFO_TABLES_AT),
                    child.saturating_add(child_length),
                    resources,
                )?;
            }
            return Ok(());
        }
        Ok(())
    }

    fn string_tables(
        &mut self,
        first: u64,
        end: u64,
        resources: &mut Resources<'_, '_>,
    ) -> Result<Walked, WalkCutShort> {
        let Self {
            tables_finished,
            tables,
            strings,
            ..
        } = self;
        tables.walk(first, end, resources, &mut |table, left, resources| {
            let Some(length) = declared_length(&mut resources.pages, table)? else {
                return Ok(None);
            };
            if length <= STRING_TABLE_STRINGS_AT || length > left {
                return Ok(None);
            }
            resources.pages.charge(ResourceWork::PlaceLookedUp)?;
            if tables_finished.contains(table) {
                return Ok(Some(length));
            }
            let first_string = table.saturating_add(STRING_TABLE_STRINGS_AT);
            let walked = strings.walk(first_string, table.saturating_add(length), resources)?;
            if walked == Walked::Stopped {
                return Ok(None);
            }
            if !strings.runs.remember_from(first_string, resources)? {
                resources.pages.charge(ResourceWork::PlaceMarked)?;
                resources.room.mark(tables_finished, table)?;
            }
            Ok(Some(length))
        })
    }
}

impl VersionStrings<'_> {
    fn walk(
        &mut self,
        first: u64,
        end: u64,
        resources: &mut Resources<'_, '_>,
    ) -> Result<Walked, WalkCutShort> {
        let Self {
            keys,
            room_for_keys,
            without_a_key,
            runs,
        } = self;
        runs.walk(first, end, resources, &mut |string, left, resources| {
            let length = declared_length(&mut resources.pages, string)?
                .map(aligned_to_blocks)
                .filter(|length| *length > SHORTEST_STRING && *length <= left);
            let Some(length) = length else {
                return Ok(None);
            };
            let key = string.saturating_add(BLOCK_KEY_AT);
            resources.pages.charge(ResourceWork::PlaceLookedUp)?;
            if keys.contains(key) {
                return Ok(Some(length));
            }
            resources.pages.charge(ResourceWork::PlaceLookedUp)?;
            if without_a_key.contains(string) {
                return Ok(Some(length));
            }
            let has_a_key = has_a_key_and_a_value(string, length, resources)?;
            resources.pages.charge(ResourceWork::PlaceMarked)?;
            if has_a_key {
                room_for_keys.mark(keys, key)?;
            } else {
                resources.room.mark(without_a_key, string)?;
            }
            Ok(Some(length))
        })
    }
}

fn has_a_key_and_a_value(
    string: u64,
    length: u64,
    resources: &mut Resources<'_, '_>,
) -> Result<bool, WalkCutShort> {
    if !resources.pages.holds(string, length) {
        return Ok(false);
    }
    let key_end = key_end(string, length, &mut resources.pages)?;
    Ok(key_end < length && length.saturating_sub(key_end) > SHORTEST_VALUE)
}

fn key_end(string: u64, length: u64, pages: &mut ResourcePages<'_>) -> Result<u64, WalkCutShort> {
    let mut end = BLOCK_KEY_AT;
    let mut piece = [0; KEY_BYTES_READ_AT_ONCE];
    while end < length {
        let left = usize::try_from(length.saturating_sub(end)).unwrap_or(usize::MAX);
        let (read, _) = piece.split_at_mut(left.min(KEY_BYTES_READ_AT_ONCE));
        if !pages.fills(string.saturating_add(end), read)? {
            break;
        }
        let characters = read.as_chunks::<2>().0;
        let closing = characters.iter().position(|character| *character == [0, 0]);
        let passed = closing.map_or(characters.len(), |closing| closing.saturating_add(1));
        pages.charge(ResourceWork::KeyRead { characters: passed })?;
        end = end.saturating_add(u64::try_from(passed).unwrap_or(u64::MAX).saturating_mul(2));
        if closing.is_some() || passed == 0 {
            break;
        }
    }
    Ok(aligned_to_blocks(end))
}

fn declared_length(pages: &mut ResourcePages<'_>, block: u64) -> Result<Option<u64>, WalkCutShort> {
    Ok(pages.u16_at(block)?.map(u64::from))
}

fn has_key(pages: &mut ResourcePages<'_>, block: u64, key: &str) -> Result<bool, WalkCutShort> {
    let characters = key.encode_utf16().chain([0]);
    let length = characters.clone().count().saturating_mul(2);
    let found = pages.bytes(
        block.saturating_add(BLOCK_KEY_AT),
        u64::try_from(length).unwrap_or(u64::MAX),
    )?;
    pages.charge(ResourceWork::KeyRead { characters: length })?;
    Ok(found.is_some_and(|found| {
        characters
            .flat_map(u16::to_le_bytes)
            .eq(found.iter().copied())
    }))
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
    use std::collections::BTreeSet;

    use debar_matching::WorkMeter;
    use debar_platform::input::ObjectBytes;

    use super::*;
    use crate::executable_layout::version_information::AddressMap;
    use crate::held_bytes::BoundedMemory;

    const PLACES_FOR_A_STRING: [(usize, usize); 3] = [(40, 300), (4_000, 20), (30_000, 3)];
    const ROOM_PAST_THE_LAST_PLACE: usize = 64;
    const LONGEST_WALK: usize = 0xffff;
    const STRINGS_IN_A_ROW: usize = 400;
    const WALKS_OVER_A_LAYOUT: usize = 40;
    const FEW_BLOCKS: usize = 31;
    const STRING_BYTES: usize = 20;
    const TABLE_HEADER_BYTES: usize = 24;
    const TABLES_AT: usize = 0x5c + 0x24;

    struct NoAddresses;

    impl AddressMap for NoAddresses {
        fn file_offset(&self, _: u32) -> Option<u32> {
            None
        }
    }

    fn resources_of<'o>(object: &'o dyn ObjectBytes, work: &'o WorkMeter) -> Resources<'o, 'o> {
        Resources::new(
            ResourcePages::new(object, work),
            &NoAddresses,
            0,
            &BoundedMemory::default(),
        )
    }

    struct Picked(u64);

    impl Picked {
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 % u64::try_from(bound).unwrap()).unwrap()
        }
    }

    fn strings_laid_over_one_another(picked: &mut Picked, places: usize) -> Vec<u8> {
        let mut bytes = vec![0; 4 * places + ROOM_PAST_THE_LAST_PLACE];
        for place in 0..places {
            let length = match picked.below(places.min(4_000) / 2 - 4) {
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

    fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
        bytes[at..at + field.len()].copy_from_slice(field);
    }

    fn block_begun(bytes: &mut [u8], at: usize, key: &str) {
        let length = u16::try_from(bytes.len() - at).unwrap();
        put(bytes, at, &length.to_le_bytes());
        let key: Vec<u8> = key.encode_utf16().flat_map(u16::to_le_bytes).collect();
        put(bytes, at + 6, &key);
    }

    fn tables_of_strings(tables: usize, strings: usize) -> Vec<u8> {
        let length = TABLE_HEADER_BYTES + STRING_BYTES * strings;
        let mut table = vec![0; TABLE_HEADER_BYTES];
        put(&mut table, 0, &u16::try_from(length).unwrap().to_le_bytes());
        for _ in 0..strings {
            let mut string = vec![0; STRING_BYTES];
            put(&mut string, 0, &[u8::try_from(STRING_BYTES).unwrap()]);
            table.extend(string);
        }
        table.repeat(tables)
    }

    fn version_information(tables: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; TABLES_AT];
        bytes.extend_from_slice(tables);
        block_begun(&mut bytes, 0, VERSION_INFO_KEY);
        put(&mut bytes, 2, &VERSION_INFO_FIXED_BYTES.to_le_bytes());
        put(&mut bytes, 0x28, &FIXED_FILE_INFO_SIGNATURE.to_le_bytes());
        block_begun(&mut bytes, 0x5c, STRING_FILE_INFO_KEY);
        bytes
    }

    #[test]
    fn the_strings_of_a_table_are_not_walked_again_however_few_they_are() {
        let bytes = tables_of_strings(FEW_BLOCKS, FEW_BLOCKS);
        let object: &[u8] = &bytes;
        let work = WorkMeter::unlimited();
        let mut resources = resources_of(&object, &work);
        let mut room = WalkRoom::within(&BoundedMemory::default());
        let mut blocks = VersionBlocks::kept_within(&mut room);
        let mut units_to_walk = || {
            let before = work.spent();
            let walked = blocks
                .string_tables(0, u64::try_from(bytes.len()).unwrap(), &mut resources)
                .unwrap();
            assert_eq!(walked, Walked::Finished);
            work.spent() - before
        };
        let reading = units_to_walk();
        let again = units_to_walk();
        assert!(
            again * u64::try_from(FEW_BLOCKS).unwrap() < reading,
            "{again} units to walk the tables again, {reading} to read them"
        );
    }

    #[test]
    fn a_resource_longer_than_one_entry_states_is_read_where_another_states_enough() {
        let bytes = version_information(&tables_of_strings(1, 1));
        let object: &[u8] = &bytes;
        let work = WorkMeter::unlimited();
        let mut resources = resources_of(&object, &work);
        let mut room = WalkRoom::within(&BoundedMemory::default());
        let mut blocks = VersionBlocks::kept_within(&mut room);
        let length = u64::try_from(bytes.len()).unwrap();
        for available in [length - 1, length] {
            blocks.read_resource(0, available, &mut resources).unwrap();
        }
        let key = u64::try_from(TABLES_AT + TABLE_HEADER_BYTES + 6).unwrap();
        assert_eq!(blocks.into_keys(), [key].into_iter().collect());
    }

    #[test]
    fn a_walk_over_strings_read_before_costs_less_than_reading_one_of_them() {
        let bytes = [&[20, 0, 0, 0][..], &[0; 16]]
            .concat()
            .repeat(STRINGS_IN_A_ROW);
        let object: &[u8] = &bytes;
        let work = WorkMeter::unlimited();
        let mut resources = resources_of(&object, &work);
        let mut room = WalkRoom::within(&BoundedMemory::default());
        let mut blocks = VersionBlocks::kept_within(&mut room);
        let mut units_to_walk = |first: usize, end: usize| {
            let before = work.spent();
            let walked = blocks
                .strings
                .walk(
                    u64::try_from(first).unwrap(),
                    u64::try_from(end).unwrap(),
                    &mut resources,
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
        let layouts = PLACES_FOR_A_STRING
            .into_iter()
            .flat_map(|(places, layouts)| std::iter::repeat_n(places, layouts));
        for places in layouts {
            let bytes = strings_laid_over_one_another(&mut picked, places);
            let object: &[u8] = &bytes;
            let work = WorkMeter::unlimited();
            let mut resources = resources_of(&object, &work);
            let mut room = WalkRoom::within(&BoundedMemory::default());
            let mut blocks = VersionBlocks::kept_within(&mut room);
            let mut keys = BTreeSet::new();
            for _ in 0..WALKS_OVER_A_LAYOUT {
                let first = 4 * picked.below(places);
                let length = picked.below((bytes.len() - first).min(LONGEST_WALK));
                let walked = blocks
                    .strings
                    .walk(
                        u64::try_from(first).unwrap(),
                        u64::try_from(first + length).unwrap(),
                        &mut resources,
                    )
                    .unwrap();
                let finished = walked_on_its_own(&bytes, first, first + length, &mut keys);
                assert_eq!(
                    matches!(walked, Walked::Finished),
                    finished,
                    "{length} bytes of strings from {first} of {places} places"
                );
                outcomes[usize::from(finished)] += 1;
            }
            assert_eq!(blocks.into_keys(), keys.into_iter().collect());
        }
        assert!(outcomes.iter().all(|count| *count > 1_000), "{outcomes:?}");
    }
}
