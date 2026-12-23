use debar_platform::input::{InputError, ObjectBytes};

use crate::big_endian::{big_endian_u32, big_endian_u64};
use crate::module::ObjectWindow;
use crate::object::Object;

pub const HEADER_AT: u64 = 1024;
pub const HEADER_BYTES: usize = 512;
pub const EXTENTS_IN_A_RECORD: usize = 8;
const MARKS: [&[u8]; 2] = [b"H+\0\x04", b"HX\0\x05"];
const BLOCK_SIZE_AT: usize = 40;
const BLOCKS_AT: usize = 44;
const ALLOCATION_AT: usize = 112;
const EXTENTS_AT: usize = 192;
const CATALOG_AT: usize = 272;
const ATTRIBUTES_AT: usize = 352;
const STARTUP_AT: usize = 432;
const SMALLEST_BLOCK: u32 = 512;
const BLOCK_COUNT_IN_A_FORK_AT: usize = 12;
const EXTENTS_IN_A_FORK_AT: usize = 16;
const EXTENT_BYTES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Extent {
    pub first_block: u32,
    pub blocks: u32,
}

pub type ExtentRecord = [Extent; EXTENTS_IN_A_RECORD];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fork {
    pub length: u64,
    pub blocks: u32,
    pub extents: ExtentRecord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Volume {
    pub block_size: u32,
    pub blocks: u32,
    pub allocation: Fork,
    pub extents: Fork,
    pub catalog: Fork,
    pub attributes: Fork,
    pub startup: Fork,
}

impl Fork {
    pub fn at(bytes: &[u8], at: usize) -> Self {
        Self {
            length: big_endian_u64(bytes, at),
            blocks: big_endian_u32(bytes, at.saturating_add(BLOCK_COUNT_IN_A_FORK_AT)),
            extents: extents_at(bytes, at.saturating_add(EXTENTS_IN_A_FORK_AT)),
        }
    }
}

impl Volume {
    pub fn of(object: &Object<'_>) -> Result<Option<Self>, InputError> {
        let mut header = [0u8; HEADER_BYTES];
        let ends_at = HEADER_AT.saturating_add(header.length());
        if object.length() < ends_at {
            return Ok(None);
        }
        object.read_at(HEADER_AT, &mut header)?;
        let block_size = big_endian_u32(&header, BLOCK_SIZE_AT);
        if !MARKS.iter().any(|mark| header.starts_with(mark))
            || !block_size.is_power_of_two()
            || block_size < SMALLEST_BLOCK
        {
            return Ok(None);
        }
        Ok(Some(Self {
            block_size,
            blocks: big_endian_u32(&header, BLOCKS_AT),
            allocation: Fork::at(&header, ALLOCATION_AT),
            extents: Fork::at(&header, EXTENTS_AT),
            catalog: Fork::at(&header, CATALOG_AT),
            attributes: Fork::at(&header, ATTRIBUTES_AT),
            startup: Fork::at(&header, STARTUP_AT),
        }))
    }

    pub fn length(&self) -> u64 {
        u64::from(self.blocks).saturating_mul(u64::from(self.block_size))
    }

    pub fn block_holding(&self, offset: u64) -> u64 {
        offset
            .checked_div(u64::from(self.block_size))
            .unwrap_or(0)
    }

    pub fn window_of(&self, extent: Extent) -> ObjectWindow {
        let block_size = u64::from(self.block_size);
        ObjectWindow {
            offset: u64::from(extent.first_block).saturating_mul(block_size),
            length: u64::from(extent.blocks).saturating_mul(block_size),
        }
    }
}

pub fn extents_at(bytes: &[u8], at: usize) -> ExtentRecord {
    let mut extents = ExtentRecord::default();
    for (index, extent) in extents.iter_mut().enumerate() {
        let at = at.saturating_add(index.saturating_mul(EXTENT_BYTES));
        *extent = Extent {
            first_block: big_endian_u32(bytes, at),
            blocks: big_endian_u32(bytes, at.saturating_add(4)),
        };
    }
    extents
}
