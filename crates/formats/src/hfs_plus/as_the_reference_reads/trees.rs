use debar_platform::input::{InputError, ObjectBytes};

use crate::big_endian::{big_endian_u16, big_endian_u32};
use crate::hfs_plus::as_the_reference_reads::forks::place_of_a_block;
use crate::hfs_plus::volume::{Fork, Volume};
use crate::object::Object;

pub const NODE_HEADER_BYTES: usize = 14;
const KIND_AT: usize = 8;
const HEADER_AND_ITS_THREE_RECORDS: [u8; 4] = [1, 0, 0, 3];
const LEAF: u8 = 0xff;
const HEIGHT_OF_A_LEAF: u8 = 1;
const FIRST_LEAF_AT: usize = 24;
const NODE_SIZE_AT: usize = 32;
const LONGEST_KEY_AT: usize = 34;
const NODES_AT: usize = 36;
const TREE_HEADER_BYTES: usize = 40;
const LARGEST_NODE: u32 = 32768;
const SMALLEST_NODE_OF_THE_EXTENTS: u32 = 512;
const SMALLEST_NODE_OF_THE_OTHERS: u32 = 4096;
const LONGEST_KEYS_OF_THE_CATALOG: std::ops::RangeInclusive<u16> = 6..=516;
const LONGEST_KEY_OF_THE_EXTENTS: u16 = 10;
const FEWEST_BYTES_A_RECORD: usize = 4;
const MARK_NO_EXTENT_HAS_TWICE: u32 = 0x1000_0000;
const UNITS_FOR_A_NODE: u64 = 8;
const UNITS_FOR_A_BLOCK_OF_A_NODE: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeFile {
    Extents,
    Catalog,
    Attributes,
}

#[derive(Debug, Clone, Copy)]
pub struct Tree {
    fork: Fork,
    pub node_size: u32,
    pub first_leaf: u32,
    pub nodes: u32,
}

impl Tree {
    pub fn of(
        object: &Object<'_>,
        volume: &Volume,
        file: TreeFile,
    ) -> Result<Option<Self>, InputError> {
        let (fork, smallest) = match file {
            TreeFile::Extents => (volume.extents, SMALLEST_NODE_OF_THE_EXTENTS),
            TreeFile::Catalog => (volume.catalog, SMALLEST_NODE_OF_THE_OTHERS),
            TreeFile::Attributes => (volume.attributes, SMALLEST_NODE_OF_THE_OTHERS),
        };
        let [first, ..] = fork.extents;
        let place = place_of_a_block(volume, first.first_block);
        if place.saturating_add(u64::from(volume.block_size)) > object.length() {
            return Ok(None);
        }
        let mut header = [0u8; TREE_HEADER_BYTES];
        object.read_at(place, &mut header)?;
        let kind_height_and_records = [
            header.get(KIND_AT).copied().unwrap_or(0),
            header.get(9).copied().unwrap_or(0),
            header.get(10).copied().unwrap_or(0),
            header.get(11).copied().unwrap_or(0),
        ];
        let node_size = u32::from(big_endian_u16(&header, NODE_SIZE_AT));
        let longest_key = big_endian_u16(&header, LONGEST_KEY_AT);
        let is_a_header = kind_height_and_records == HEADER_AND_ITS_THREE_RECORDS
            && big_endian_u32(&header, 4) == 0;
        let has_its_keys = match file {
            TreeFile::Extents => longest_key == LONGEST_KEY_OF_THE_EXTENTS,
            TreeFile::Catalog => LONGEST_KEYS_OF_THE_CATALOG.contains(&longest_key),
            TreeFile::Attributes => true,
        };
        let is_read = is_a_header
            && has_its_keys
            && node_size.is_power_of_two()
            && (smallest..=LARGEST_NODE).contains(&node_size);
        Ok(is_read.then_some(Self {
            fork,
            node_size,
            first_leaf: big_endian_u32(&header, FIRST_LEAF_AT),
            nodes: big_endian_u32(&header, NODES_AT),
        }))
    }

    pub fn is_a_catalog_of(&self, volume: &Volume) -> bool {
        let holds = u64::from(self.fork.blocks.wrapping_mul(volume.block_size));
        let nodes = u64::from(self.nodes.wrapping_mul(self.node_size));
        self.fork.blocks < volume.blocks && self.fork.length <= holds && self.fork.length >= nodes
    }

    pub fn node(
        &self,
        object: &Object<'_>,
        volume: &Volume,
        number: u32,
    ) -> Result<Option<Vec<u8>>, InputError> {
        object.work().charge_within_the_budget(UNITS_FOR_A_NODE)?;
        if number >= self.nodes || volume.block_size > self.node_size {
            return Ok(None);
        }
        let start = u64::from(number).saturating_mul(u64::from(self.node_size));
        let end = start.saturating_add(u64::from(self.node_size));
        let last = volume.block_holding(end.saturating_sub(1));
        let (Ok(first), Ok(last)) = (
            u32::try_from(volume.block_holding(start) & u64::from(u32::MAX)),
            u32::try_from(last & u64::from(u32::MAX)),
        ) else {
            return Ok(None);
        };
        if first >= self.fork.blocks || last >= self.fork.blocks {
            return Ok(None);
        }
        let mut node = Vec::new();
        let mut block = vec![0u8; usize::try_from(volume.block_size).unwrap_or(0)];
        for wanted in first..=last {
            object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_BLOCK_OF_A_NODE)?;
            let Some(place) = self
                .block_of_the_volume(wanted)
                .filter(|block| *block < volume.blocks)
                .map(|block| place_of_a_block(volume, block))
                .filter(|place| place.saturating_add(block.as_slice().length()) <= object.length())
            else {
                return Ok(None);
            };
            object.read_at(place, &mut block)?;
            node.extend_from_slice(&block);
        }
        Ok(Some(node))
    }

    fn block_of_the_volume(&self, wanted: u32) -> Option<u32> {
        let mut left = wanted;
        for extent in self.fork.extents {
            if extent.first_block == 0
                || extent.blocks == 0
                || extent.first_block & extent.blocks & MARK_NO_EXTENT_HAS_TWICE != 0
            {
                return None;
            }
            if left < extent.blocks {
                return Some(extent.first_block.wrapping_add(left));
            }
            left = left.saturating_sub(extent.blocks);
        }
        None
    }
}

pub struct RecordsOfALeaf {
    next: usize,
    count: usize,
    before: usize,
    pub offsets_start_at: usize,
}

pub enum RecordFound {
    At(usize),
    NoMore,
    EndsTheWalk,
}

impl RecordsOfALeaf {
    pub fn of(node: &[u8]) -> Option<Self> {
        let count = usize::from(big_endian_u16(node, 10));
        let is_a_leaf = node.get(KIND_AT) == Some(&LEAF)
            && node.get(9) == Some(&HEIGHT_OF_A_LEAF)
            && count <= node.len() / FEWEST_BYTES_A_RECORD;
        is_a_leaf.then(|| Self {
            next: 0,
            count,
            before: NODE_HEADER_BYTES,
            offsets_start_at: node
                .len()
                .saturating_sub(count.saturating_mul(2))
                .saturating_sub(2),
        })
    }

    pub const fn number_of_the_last(&self) -> usize {
        self.next.saturating_sub(1)
    }

    pub fn next(&mut self, node: &[u8]) -> RecordFound {
        if self.next >= self.count {
            return RecordFound::NoMore;
        }
        self.next = self.next.saturating_add(1);
        let at = usize::from(big_endian_u16(
            node,
            node.len().saturating_sub(self.next.saturating_mul(2)),
        ));
        if at >= self.offsets_start_at || at < self.before {
            return RecordFound::EndsTheWalk;
        }
        self.before = at;
        RecordFound::At(at)
    }
}
