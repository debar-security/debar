use debar_platform::input::InputError;

use crate::big_endian::{big_endian_u16, big_endian_u32};
use crate::little_endian::read_within;
use crate::object::Object;

pub const SMALLEST_BLOCK: u64 = 512;
pub const BLOCK_HOLDING_A_SECOND_MAP: u64 = 2048;
pub const BLOCKS_SHARED_BY_BOTH_MAPS: u64 = BLOCK_HOLDING_A_SECOND_MAP / SMALLEST_BLOCK;
const DRIVER_MARK: &[u8] = b"ER";
const DRIVER_BYTES: u64 = 8;
const BLOCK_SIZE_AT: usize = 2;
const BLOCKS_AT: usize = 4;
const MARK_AS_TYPED: &[u8] = b"PM\0\0";
const MARK: &[u8] = b"PM";
const ENTRY_BYTES: u64 = 136;
const ENTRIES_AT: usize = 4;
const FIRST_BLOCK_AT: usize = 8;
const BLOCKS_LISTED_AT: usize = 12;
const TYPE_AT: usize = 48;
const TYPE_ENDS_AT: usize = 80;
const TYPES_OF_THE_MAP: [&[u8]; 3] = [
    b"Apple_Partition_Map",
    b"Apple_partition_map",
    b"Apple_patition_map",
];
const TYPES_LISTED_IN_LARGE_BLOCKS: [&[u8]; 6] = [
    b"Apple_Driver",
    b"Apple_Driver43",
    b"Apple_Driver43_CD",
    b"Apple_Driver_ATA",
    b"Apple_Driver_ATAPI",
    b"Apple_Patches",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverMap {
    pub block_size: u32,
    pub blocks: u32,
}

impl DriverMap {
    pub fn of(disk: &Object<'_>) -> Result<Option<Self>, InputError> {
        if read_within(disk, SMALLEST_BLOCK, 4)?.is_none_or(|mark| mark != MARK_AS_TYPED) {
            return Ok(None);
        }
        Ok(read_within(disk, 0, DRIVER_BYTES)?
            .filter(|bytes| bytes.starts_with(DRIVER_MARK))
            .map(|bytes| Self {
                block_size: u32::from(big_endian_u16(&bytes, BLOCK_SIZE_AT)),
                blocks: big_endian_u32(&bytes, BLOCKS_AT),
            }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapEntry {
    pub is_marked: bool,
    pub lists_the_map: bool,
    pub is_listed_in_large_blocks: bool,
    pub entries: u32,
    pub first: u32,
    pub blocks: u32,
}

impl MapEntry {
    pub fn at(disk: &Object<'_>, at: u64) -> Result<Option<Self>, InputError> {
        Ok(read_within(disk, at, ENTRY_BYTES)?.map(|bytes| {
            let kind = bytes
                .get(TYPE_AT..TYPE_ENDS_AT)
                .unwrap_or_default()
                .split(|byte| *byte == 0)
                .next()
                .unwrap_or_default();
            Self {
                is_marked: bytes.starts_with(MARK),
                lists_the_map: TYPES_OF_THE_MAP.contains(&kind),
                is_listed_in_large_blocks: TYPES_LISTED_IN_LARGE_BLOCKS.contains(&kind),
                entries: big_endian_u32(&bytes, ENTRIES_AT),
                first: big_endian_u32(&bytes, FIRST_BLOCK_AT),
                blocks: big_endian_u32(&bytes, BLOCKS_LISTED_AT),
            }
        }))
    }
}
