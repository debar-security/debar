use debar_platform::input::ObjectBytes as _;

use crate::big_endian::{big_endian_u32, big_endian_u64};
use crate::hfs_plus::checked::{Checked, agreed};
use crate::hfs_plus::volume::{HEADER_AT, HEADER_BYTES, Volume};
use crate::object::Object;

const ATTRIBUTES_AT: usize = 4;
const NUMBERS_ARE_USED_AGAIN: u32 = 0x1000;
const HAS_BAD_BLOCKS: u32 = 0x200;
const CREATED_AT: usize = 16;
const FILES_AT: usize = 32;
const FOLDERS_AT: usize = 36;
const FREE_BLOCKS_AT: usize = 48;
const NEXT_BLOCK_AT: usize = 52;
const CLUMPS_OF_FILES_AT: [usize; 2] = [56, 60];
const NEXT_NUMBER_AT: usize = 64;
const ENCODINGS_AT: usize = 72;
const CLUMPS_OF_TREES_AND_THE_MAP_AT: [usize; 4] = [120, 200, 280, 360];
const BYTES_IN_A_CLUMP_OF_A_FILE: std::ops::RangeInclusive<u32> = 1..=1024 * 1024;
const CLUMP_OF_THE_ATTRIBUTES_AT: usize = 360;
const PART_OF_THE_VOLUME_FOR_A_CLUMP: u64 = 4;

pub struct CountsOfAVolume {
    pub files: u32,
    pub folders: u32,
    pub free_blocks: u32,
    pub numbers_end_before: Option<u32>,
    pub encodings: u64,
    pub has_bad_blocks: bool,
}

impl CountsOfAVolume {
    pub fn of(object: &Object<'_>, volume: &Volume) -> Checked<Self> {
        let mut header = [0u8; HEADER_BYTES];
        object.read_at(HEADER_AT, &mut header)?;
        let mut created = [0u8; 4];
        let [_, spare_at] = volume.places_of_a_spare_header(object);
        object.read_at(
            spare_at.saturating_add(u64::try_from(CREATED_AT).unwrap_or(0)),
            &mut created,
        )?;
        agreed(
            header
                .get(CREATED_AT..)
                .is_some_and(|date| date.starts_with(&created)),
        )?;
        let attributes = big_endian_u32(&header, ATTRIBUTES_AT);
        let numbers_are_used_again = attributes & NUMBERS_ARE_USED_AGAIN != 0;
        let is_of_whole_blocks = |clump: u32| clump.is_multiple_of(volume.block_size);
        let largest_of_a_tree = volume.length() / PART_OF_THE_VOLUME_FOR_A_CLUMP;
        let grows_by_whole_blocks = CLUMPS_OF_FILES_AT.iter().all(|at| {
            let clump = big_endian_u32(&header, *at);
            is_of_whole_blocks(clump) && BYTES_IN_A_CLUMP_OF_A_FILE.contains(&clump)
        }) && CLUMPS_OF_TREES_AND_THE_MAP_AT.iter().all(|at| {
            let clump = big_endian_u32(&header, *at);
            is_of_whole_blocks(clump) && u64::from(clump) <= largest_of_a_tree
        }) && big_endian_u32(&header, NEXT_BLOCK_AT) < volume.blocks
            && (volume.attributes.length == 0
                || big_endian_u32(&header, CLUMP_OF_THE_ATTRIBUTES_AT) != 0);
        agreed(grows_by_whole_blocks)?;
        Ok(Self {
            encodings: big_endian_u64(&header, ENCODINGS_AT),
            has_bad_blocks: attributes & HAS_BAD_BLOCKS != 0,
            files: big_endian_u32(&header, FILES_AT),
            folders: big_endian_u32(&header, FOLDERS_AT),
            free_blocks: big_endian_u32(&header, FREE_BLOCKS_AT),
            numbers_end_before: (!numbers_are_used_again)
                .then(|| big_endian_u32(&header, NEXT_NUMBER_AT)),
        })
    }
}
