use debar_platform::input::{InputError, ObjectBytes};

use crate::big_endian::{big_endian_u16, big_endian_u32, big_endian_u64};
use crate::module::ObjectWindow;
use crate::object::Object;

pub const HEADER_AT: u64 = 1024;
pub const HEADER_BYTES: usize = 512;
pub const EXTENTS_IN_A_RECORD: usize = 8;
const START_OF_A_TREE_BYTES: usize = 40;
const KIND_OF_A_NODE_AT: usize = 8;
const HEADER_NODE: u8 = 1;
const NODE_SIZE_AT: usize = 32;
const SMALLEST_NODE: u16 = 512;
pub const SPARE_HEADER_FROM_THE_END: u64 = 1024;
const MARKS_AS_THE_REFERENCE_READS_THEM: [&[u8]; 2] = [b"H+\0\x04", b"HX\0\x05"];
const MARKS: [&[u8]; 2] = [b"H+", b"HX"];
const MARKS_THE_OTHER_WAY_ROUND: [&[u8]; 2] = [b"+H", b"XH"];
const VERSIONS: [u16; 2] = [4, 5];
const VERSION_AT: usize = 2;
const ATTRIBUTES_OF_THE_VOLUME_AT: usize = 4;
const HAS_A_JOURNAL: u32 = 0x2000;
const JOURNAL_BLOCK_AT: usize = 12;
const BLOCK_SIZE_AT: usize = 40;
const BLOCKS_AT: usize = 44;
const ALLOCATION_AT: usize = 112;
const EXTENTS_AT: usize = 192;
const CATALOG_AT: usize = 272;
const ATTRIBUTES_AT: usize = 352;
const STARTUP_AT: usize = 432;
const SMALLEST_BLOCK_OF_MACOS: u32 = 512;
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
    pub mark: [u8; 4],
    pub journal_block: Option<u32>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadFrom {
    ItsHeader,
    ItsSpareHeader,
}

impl Volume {
    pub fn of(object: &Object<'_>) -> Result<Option<(Self, ReadFrom)>, InputError> {
        let marked = Self::at(object, HEADER_AT)?;
        if let Some(volume) = marked
            && volume.has_its_catalog_in(object)?
        {
            return Ok(Some((volume, ReadFrom::ItsHeader)));
        }
        let spare_at = object.length().saturating_sub(SPARE_HEADER_FROM_THE_END);
        let spare = Self::at(object, spare_at)?;
        if let Some(spare) = spare
            && spare.has_its_catalog_in(object)?
        {
            return Ok(Some((spare, ReadFrom::ItsSpareHeader)));
        }
        let has_a_tree = marked.is_some_and(|volume| volume.has_a_tree_within(object.length()));
        let spare_that_fills = spare.filter(|spare| !has_a_tree && spare.fills(object.length()));
        Ok(spare_that_fills
            .map(|volume| (volume, ReadFrom::ItsSpareHeader))
            .or_else(|| marked.map(|volume| (volume, ReadFrom::ItsHeader))))
    }

    pub fn is_marked_in(object: &Object<'_>) -> Result<bool, InputError> {
        let mut mark = [0u8; 2];
        if object.length() < HEADER_AT.saturating_add(mark.length()) {
            return Ok(false);
        }
        object.read_at(HEADER_AT, &mut mark)?;
        Ok(MARKS
            .iter()
            .chain(&MARKS_THE_OTHER_WAY_ROUND)
            .any(|known| *known == mark))
    }

    pub fn is_what_a_file_holds(object: &Object<'_>) -> Result<bool, InputError> {
        Ok(Self::of(object)?.is_some_and(|(volume, read_from)| {
            read_from == ReadFrom::ItsSpareHeader || volume.is_plausible_in(object.length())
        }))
    }

    pub fn is_what_a_header_describes(header: &[u8], object_length: u64) -> bool {
        header
            .first_chunk::<HEADER_BYTES>()
            .and_then(|header| Self::marked_in(header))
            .is_some_and(|volume| volume.is_plausible_in(object_length))
    }

    fn is_plausible_in(&self, object_length: u64) -> bool {
        self.is_one_macos_opens() || self.has_a_tree_within(object_length)
    }

    pub fn at(object: &Object<'_>, at: u64) -> Result<Option<Self>, InputError> {
        let mut header = [0u8; HEADER_BYTES];
        if object.length() < at.saturating_add(header.length()) {
            return Ok(None);
        }
        object.read_at(at, &mut header)?;
        Ok(Self::marked_in(&header))
    }

    pub fn is_one_macos_opens(&self) -> bool {
        VERSIONS.contains(&big_endian_u16(&self.mark, VERSION_AT))
            && self.block_size.is_power_of_two()
            && self.block_size >= SMALLEST_BLOCK_OF_MACOS
    }

    fn has_a_tree_within(&self, length: u64) -> bool {
        [self.catalog, self.extents]
            .iter()
            .flat_map(|fork| fork.extents)
            .any(|extent| extent.blocks > 0 && self.window_of(extent).offset < length)
    }

    fn has_its_catalog_in(&self, object: &Object<'_>) -> Result<bool, InputError> {
        let [first, ..] = self.catalog.extents;
        let mut start = [0u8; START_OF_A_TREE_BYTES];
        let at = self.window_of(first).offset;
        if first.blocks == 0 || at.saturating_add(start.length()) > object.length() {
            return Ok(false);
        }
        object.read_at(at, &mut start)?;
        let node_size = big_endian_u16(&start, NODE_SIZE_AT);
        Ok(start.get(KIND_OF_A_NODE_AT) == Some(&HEADER_NODE)
            && node_size.is_power_of_two()
            && node_size >= SMALLEST_NODE)
    }

    fn marked_in(header: &[u8]) -> Option<Self> {
        let block_size = big_endian_u32(header, BLOCK_SIZE_AT);
        let is_marked = MARKS.iter().any(|mark| header.starts_with(mark));
        if !is_marked || block_size == 0 {
            return None;
        }
        let has_a_journal =
            big_endian_u32(header, ATTRIBUTES_OF_THE_VOLUME_AT) & HAS_A_JOURNAL != 0;
        Some(Self {
            mark: header.first_chunk().copied().unwrap_or_default(),
            journal_block: has_a_journal.then(|| big_endian_u32(header, JOURNAL_BLOCK_AT)),
            block_size,
            blocks: big_endian_u32(header, BLOCKS_AT),
            allocation: Fork::at(header, ALLOCATION_AT),
            extents: Fork::at(header, EXTENTS_AT),
            catalog: Fork::at(header, CATALOG_AT),
            attributes: Fork::at(header, ATTRIBUTES_AT),
            startup: Fork::at(header, STARTUP_AT),
        })
    }

    pub fn is_marked_as_the_reference_reads(&self) -> bool {
        MARKS_AS_THE_REFERENCE_READS_THEM.contains(&self.mark.as_slice())
            && self.block_size.is_power_of_two()
    }

    pub fn fills(&self, length: u64) -> bool {
        self.length() <= length && length.saturating_sub(self.length()) < u64::from(self.block_size)
    }

    pub fn is_laid_out_as(&self, other: &Self) -> bool {
        let without_its_journal = |volume: &Self| Self {
            journal_block: None,
            ..*volume
        };
        without_its_journal(self) == without_its_journal(other)
    }

    pub fn places_of_a_spare_header(&self, object: &Object<'_>) -> [u64; 2] {
        [self.length(), object.length()].map(|end| end.saturating_sub(SPARE_HEADER_FROM_THE_END))
    }

    pub fn length(&self) -> u64 {
        u64::from(self.blocks).saturating_mul(u64::from(self.block_size))
    }

    pub fn block_holding(&self, offset: u64) -> u64 {
        offset.checked_div(u64::from(self.block_size)).unwrap_or(0)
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
