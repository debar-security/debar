use debar_platform::input::{InputError, ObjectBytes as _};

use crate::big_endian::{big_endian_u16, big_endian_u32};
use crate::little_endian::read_within;
use crate::object::Object;

pub const SMALLEST_BLOCK: u64 = 512;
const BLOCK_SIZES: [u64; 4] = [512, 1024, 2048, 4096];
pub const BLOCK_HOLDING_A_SECOND_MAP: u64 = 2048;
pub const BLOCKS_SHARED_BY_BOTH_MAPS: u64 = BLOCK_HOLDING_A_SECOND_MAP / SMALLEST_BLOCK;
const DRIVER_MARK: &[u8] = b"ER";
const DRIVER_BYTES: u64 = 8;
const BLOCK_SIZE_AT: usize = 2;
const BLOCKS_AT: usize = 4;
const MARK_AS_TYPED: &[u8] = b"PM\0\0";
pub const MARK: &[u8] = b"PM";
const MARK_THE_OTHER_WAY_ROUND: &[u8] = b"MP";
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
        Ok(read_within(disk, 0, DRIVER_BYTES)?.and_then(|bytes| Self::read_from(&bytes)))
    }

    fn read_from(bytes: &[u8]) -> Option<Self> {
        bytes.starts_with(DRIVER_MARK).then(|| Self {
            block_size: u32::from(big_endian_u16(bytes, BLOCK_SIZE_AT)),
            blocks: big_endian_u32(bytes, BLOCKS_AT),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockSizeStated {
    By(DriverMap),
    Nowhere,
}

impl BlockSizeStated {
    pub fn on(disk: &Object<'_>) -> Result<Self, InputError> {
        Ok(read_within(disk, 0, DRIVER_BYTES)?
            .and_then(|bytes| DriverMap::read_from(&bytes))
            .map_or(Self::Nowhere, Self::By))
    }

    pub fn is(self, block_size: u64) -> bool {
        matches!(self, Self::By(drivers) if u64::from(drivers.block_size) == block_size)
    }

    pub fn block_sizes(self) -> impl Iterator<Item = u64> {
        let stated = match self {
            Self::By(drivers) => Some(u64::from(drivers.block_size)),
            Self::Nowhere => None,
        };
        let is_another = |size: &u64| *size > SMALLEST_BLOCK && !BLOCK_SIZES.contains(size);
        BLOCK_SIZES.into_iter().chain(stated.filter(is_another))
    }

    pub fn may_hold_a_second_map(self) -> bool {
        self == Self::Nowhere || self.is(BLOCK_HOLDING_A_SECOND_MAP)
    }
}

pub fn holds_a_map_somebody_reads(
    disk: &Object<'_>,
    stated: BlockSizeStated,
) -> Result<bool, InputError> {
    for block_size in stated.block_sizes() {
        if starts_a_map_in_either_order(disk, block_size, stated)?
            || MapEntry::starts_a_map_of(disk, block_size, stated)?.is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn starts_a_map_in_either_order(
    disk: &Object<'_>,
    block_size: u64,
    stated: BlockSizeStated,
) -> Result<bool, InputError> {
    let Some(entry) = read_within(disk, block_size, ENTRY_BYTES)? else {
        return Ok(false);
    };
    let blocks = disk.length().checked_div(block_size).unwrap_or_default();
    let first_block = big_endian_u32(&entry, FIRST_BLOCK_AT);
    let starts_there = |first_block: u32| u64::from(first_block) < blocks;
    Ok(entry.starts_with(MARK_AS_TYPED)
        || starts_in_either_order(&entry)
            && (stated != BlockSizeStated::Nowhere
                || starts_there(first_block)
                || starts_there(first_block.swap_bytes())))
}

pub fn starts_in_either_order(bytes: &[u8]) -> bool {
    bytes.starts_with(MARK) || bytes.starts_with(MARK_THE_OTHER_WAY_ROUND)
}

pub fn is_marked_where_its_driver_map_says(disk: &Object<'_>) -> Result<bool, InputError> {
    let BlockSizeStated::By(drivers) = BlockSizeStated::on(disk)? else {
        return Ok(false);
    };
    let block_size = u64::from(drivers.block_size);
    let mark = read_within(disk, block_size, MARK.length())?;
    Ok(block_size > SMALLEST_BLOCK && mark.is_some_and(|mark| starts_in_either_order(&mark)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapEntry {
    mark: MapMark,
    pub lists_the_map: bool,
    pub is_listed_in_large_blocks: bool,
    pub entries: u32,
    pub first: u32,
    pub blocks: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MapMark {
    AsTheReferenceTypesIt,
    WithItsReservedBytesSet,
    TheOtherWayRound,
    IsMissing,
}

impl MapMark {
    fn of(entry: &[u8]) -> Self {
        if entry.starts_with(MARK_AS_TYPED) {
            Self::AsTheReferenceTypesIt
        } else if entry.starts_with(MARK) {
            Self::WithItsReservedBytesSet
        } else if entry.starts_with(MARK_THE_OTHER_WAY_ROUND) {
            Self::TheOtherWayRound
        } else {
            Self::IsMissing
        }
    }
}

impl MapEntry {
    pub const fn is_marked(&self) -> bool {
        match self.mark {
            MapMark::AsTheReferenceTypesIt | MapMark::WithItsReservedBytesSet => true,
            MapMark::TheOtherWayRound | MapMark::IsMissing => false,
        }
    }

    pub fn is_marked_either_way(&self) -> bool {
        self.mark != MapMark::IsMissing
    }

    pub fn is_marked_as_the_format_says(&self) -> bool {
        self.mark == MapMark::AsTheReferenceTypesIt
    }

    pub fn at(disk: &Object<'_>, at: u64) -> Result<Option<Self>, InputError> {
        Ok(read_within(disk, at, ENTRY_BYTES)?.map(|bytes| {
            let kind = bytes
                .get(TYPE_AT..TYPE_ENDS_AT)
                .unwrap_or_default()
                .split(|byte| *byte == 0)
                .next()
                .unwrap_or_default();
            Self {
                mark: MapMark::of(&bytes),
                lists_the_map: TYPES_OF_THE_MAP.contains(&kind),
                is_listed_in_large_blocks: TYPES_LISTED_IN_LARGE_BLOCKS.contains(&kind),
                entries: big_endian_u32(&bytes, ENTRIES_AT),
                first: big_endian_u32(&bytes, FIRST_BLOCK_AT),
                blocks: big_endian_u32(&bytes, BLOCKS_LISTED_AT),
            }
        }))
    }

    pub fn starts_a_map_of(
        disk: &Object<'_>,
        block_size: u64,
        stated: BlockSizeStated,
    ) -> Result<Option<Self>, InputError> {
        let Some(first) = Self::at(disk, block_size)?.filter(Self::is_marked) else {
            return Ok(None);
        };
        let blocks = disk.length().checked_div(block_size).unwrap_or_default();
        let counts_what_the_disk_holds = first.entries > 0 && u64::from(first.entries) < blocks;
        let is_the_map_of_its_drivers = matches!(stated, BlockSizeStated::By(_))
            && (counts_what_the_disk_holds || first.mark == MapMark::AsTheReferenceTypesIt);
        Ok((first.lists_the_map || is_the_map_of_its_drivers).then_some(first))
    }
}
