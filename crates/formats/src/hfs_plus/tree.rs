use debar_platform::input::{InputError, ObjectBytes as _};

use crate::big_endian::{big_endian_u16, big_endian_u32};
use crate::held_bytes::{BoundedMemory, ChargedRoom};
use crate::limits::Limit;
use crate::module::ObjectWindow;
use crate::object::Object;

pub const NODE_HEADER_BYTES: usize = 14;
const TREE_HEADER_BYTES: usize = 40;
const KIND_AT: usize = 8;
const HEIGHT_AT: usize = 9;
const RECORDS_AT: usize = 10;
const HEADER_NODE: u8 = 1;
const MAP_NODE: u8 = 2;
const INDEX_NODE: u8 = 0;
const DEPTH_AT: usize = 14;
const ROOT_AT: usize = 16;
const MAP_OF_THE_HEADER: usize = 2;
pub const OFFSETS_OF_A_HEADER_BYTES: usize = 8;
const LEAF_NODE: u8 = 0xff;
const RECORDS_OF_ALL_LEAVES_AT: usize = 20;
const FIRST_LEAF_AT: usize = 24;
const NODE_SIZE_AT: usize = 32;
const NODES_AT: usize = 36;
const NODE_SIZES: std::ops::RangeInclusive<u16> = 512..=32768;
const BYTES_OF_A_NODE_FOR_A_UNIT: u64 = 64;
const UNITS_FOR_A_NODE: u64 = 16;
const UNITS_FOR_A_RECORD: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasRead {
    ToTheEnd,
    Damaged,
    NoRoom,
}

impl WasRead {
    pub const fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::NoRoom, _) | (_, Self::NoRoom) => Self::NoRoom,
            (Self::Damaged, _) | (_, Self::Damaged) => Self::Damaged,
            (Self::ToTheEnd, Self::ToTheEnd) => Self::ToTheEnd,
        }
    }

    pub const fn named(self) -> Option<Limit> {
        match self {
            Self::ToTheEnd => None,
            Self::Damaged => Some(Limit::DamagedStructure),
            Self::NoRoom => Some(Limit::ExtraSize),
        }
    }
}

pub struct LeafRecord<'n> {
    pub bytes: &'n [u8],
}

pub struct Tree<'o> {
    file: Object<'o>,
    node_size: u16,
    nodes: u32,
    depth: u16,
    root: u32,
    first_leaf: u32,
    records_of_all_leaves: u32,
}

pub struct Leaves<'o> {
    tree: Tree<'o>,
    next_leaf: u32,
    nodes_passed: u32,
    records_met: u32,
    is_damaged: bool,
    memory: BoundedMemory,
    room: Option<ChargedRoom>,
    had_no_room: bool,
    pub number: u32,
    pub node: Vec<u8>,
    next_record: usize,
    records: usize,
}

pub struct Node {
    pub number: u32,
    pub bytes: Vec<u8>,
}

impl Node {
    fn is_of(&self, kind: u8, height: u16) -> bool {
        self.bytes.get(KIND_AT) == Some(&kind)
            && self.bytes.get(HEIGHT_AT).copied().map(u16::from) == Some(height)
            && self.records().saturating_mul(4) <= self.bytes.len()
    }

    pub fn is_a_leaf(&self) -> bool {
        self.is_of(LEAF_NODE, 1)
    }

    pub fn is_an_index_of(&self, height: u16) -> bool {
        self.is_of(INDEX_NODE, height)
    }

    pub fn is_a_header(&self) -> bool {
        self.is_of(HEADER_NODE, 0)
    }

    pub fn is_a_map(&self) -> bool {
        self.is_of(MAP_NODE, 0)
    }

    pub fn next(&self) -> u32 {
        big_endian_u32(&self.bytes, 0)
    }

    pub fn records(&self) -> usize {
        usize::from(big_endian_u16(&self.bytes, RECORDS_AT))
    }

    pub fn offsets_start_at(&self) -> usize {
        self.bytes
            .len()
            .saturating_sub(self.records().saturating_add(1).saturating_mul(2))
    }

    pub fn record(&self, index: usize) -> Option<RecordPlace> {
        let at = self.offset_of(index);
        let ends_at = self.offset_of(index.saturating_add(1));
        (at >= NODE_HEADER_BYTES && at < ends_at && ends_at <= self.offsets_start_at())
            .then_some(RecordPlace { index, at, ends_at })
    }

    pub fn map_of_a_header(&self) -> (usize, usize) {
        let nowhere = self.bytes.len().saturating_sub(OFFSETS_OF_A_HEADER_BYTES);
        self.record(MAP_OF_THE_HEADER)
            .map_or((nowhere, nowhere), |place| (place.at, place.ends_at))
    }

    fn offset_of(&self, index: usize) -> usize {
        let back = index.saturating_add(1).saturating_mul(2);
        usize::from(big_endian_u16(
            &self.bytes,
            self.bytes.len().saturating_sub(back),
        ))
    }
}

pub struct RecordPlace {
    pub index: usize,
    pub at: usize,
    pub ends_at: usize,
}

impl<'o> Tree<'o> {
    pub fn of(file: Object<'o>) -> Result<Option<Self>, InputError> {
        let mut header = [0u8; TREE_HEADER_BYTES];
        if file.length() < header.length() {
            return Ok(None);
        }
        file.read_at(0, &mut header)?;
        let node_size = big_endian_u16(&header, NODE_SIZE_AT);
        let nodes = big_endian_u32(&header, NODES_AT);
        let is_read = header.get(KIND_AT) == Some(&HEADER_NODE)
            && node_size.is_power_of_two()
            && NODE_SIZES.contains(&node_size)
            && u64::from(nodes).saturating_mul(u64::from(node_size)) <= file.length();
        Ok(is_read.then(|| Self {
            file,
            node_size,
            nodes,
            depth: big_endian_u16(&header, DEPTH_AT),
            root: big_endian_u32(&header, ROOT_AT),
            first_leaf: big_endian_u32(&header, FIRST_LEAF_AT),
            records_of_all_leaves: big_endian_u32(&header, RECORDS_OF_ALL_LEAVES_AT),
        }))
    }

    pub const fn nodes(&self) -> u32 {
        self.nodes
    }

    pub const fn root(&self) -> u32 {
        self.root
    }

    pub const fn depth(&self) -> u16 {
        self.depth
    }

    pub const fn first_leaf(&self) -> u32 {
        self.first_leaf
    }

    pub const fn records_of_all_leaves(&self) -> u32 {
        self.records_of_all_leaves
    }

    pub fn charge(&self, units: u64) -> Result<(), InputError> {
        self.file.work().charge_within_the_budget(units)
    }

    pub fn charge_a_node(&self) -> Result<(), InputError> {
        self.charge(UNITS_FOR_A_NODE)
    }

    pub fn node(&self, number: u32) -> Result<Node, InputError> {
        self.charge_a_node()?;
        self.charge(u64::from(self.node_size) / BYTES_OF_A_NODE_FOR_A_UNIT)?;
        let mut node = Node {
            number,
            bytes: vec![0; usize::from(self.node_size)],
        };
        self.file
            .read_at(self.window_of(number, 0, 0).offset, &mut node.bytes)?;
        let records = node.records().min(node.bytes.len() / 4);
        self.charge(
            u64::try_from(records)
                .unwrap_or(u64::MAX)
                .saturating_mul(UNITS_FOR_A_RECORD),
        )?;
        Ok(node)
    }

    pub fn window_of(&self, node: u32, at: usize, length: usize) -> ObjectWindow {
        let node = u64::from(node).saturating_mul(u64::from(self.node_size));
        ObjectWindow {
            offset: node.saturating_add(u64::try_from(at).unwrap_or(u64::MAX)),
            length: u64::try_from(length).unwrap_or(u64::MAX),
        }
    }

    pub fn leaves(self, memory: &BoundedMemory) -> Leaves<'o> {
        Leaves {
            next_leaf: self.first_leaf,
            tree: self,
            nodes_passed: 0,
            records_met: 0,
            is_damaged: false,
            memory: memory.clone(),
            room: None,
            had_no_room: false,
            number: 0,
            node: Vec::new(),
            next_record: 0,
            records: 0,
        }
    }

    pub fn each_record(
        self,
        memory: &BoundedMemory,
        mut each: impl FnMut(LeafRecord<'_>) -> WasRead,
    ) -> Result<WasRead, InputError> {
        let mut leaves = self.leaves(memory);
        while let Some(record) = leaves.next()? {
            let bytes = leaves
                .node
                .get(record.at..record.ends_at)
                .unwrap_or_default();
            match each(LeafRecord { bytes }) {
                WasRead::ToTheEnd => {}
                WasRead::Damaged => leaves.is_damaged = true,
                WasRead::NoRoom => return Ok(WasRead::NoRoom),
            }
        }
        Ok(leaves.were_read())
    }
}

impl Leaves<'_> {
    pub fn next(&mut self) -> Result<Option<RecordPlace>, InputError> {
        loop {
            while self.next_record < self.records {
                self.tree
                    .file
                    .work()
                    .charge_within_the_budget(UNITS_FOR_A_RECORD)?;
                let index = self.next_record;
                self.next_record = index.saturating_add(1);
                self.records_met = self.records_met.saturating_add(1);
                let at = self.offset_of(index);
                let ends_at = self.offset_of(self.next_record);
                let offsets_start_at = self
                    .node
                    .len()
                    .saturating_sub(self.records.saturating_add(1).saturating_mul(2));
                if at >= NODE_HEADER_BYTES && at < ends_at && ends_at <= offsets_start_at {
                    return Ok(Some(RecordPlace { index, at, ends_at }));
                }
                self.is_damaged = true;
            }
            if !self.leaf_opened()? {
                return Ok(None);
            }
        }
    }

    pub fn window_of(&self, at: usize, length: usize) -> ObjectWindow {
        self.tree.window_of(self.number, at, length)
    }

    pub const fn a_record_is_damaged(&mut self) {
        self.is_damaged = true;
    }

    pub const fn were_read(&self) -> WasRead {
        if self.had_no_room {
            WasRead::NoRoom
        } else if self.is_damaged || self.records_met != self.tree.records_of_all_leaves {
            WasRead::Damaged
        } else {
            WasRead::ToTheEnd
        }
    }

    fn offset_of(&self, index: usize) -> usize {
        let back = index.saturating_add(1).saturating_mul(2);
        usize::from(big_endian_u16(
            &self.node,
            self.node.len().saturating_sub(back),
        ))
    }

    fn leaf_opened(&mut self) -> Result<bool, InputError> {
        self.records = 0;
        self.next_record = 0;
        if self.next_leaf == 0 {
            return Ok(false);
        }
        if self.next_leaf >= self.tree.nodes || self.nodes_passed >= self.tree.nodes {
            self.is_damaged = true;
            self.next_leaf = 0;
            return Ok(false);
        }
        self.tree
            .file
            .work()
            .charge_within_the_budget(UNITS_FOR_A_NODE)?;
        if self.room.is_none() {
            self.room = self.memory.room_for(u64::from(self.tree.node_size));
        }
        if self.room.is_none() {
            self.had_no_room = true;
            self.next_leaf = 0;
            return Ok(false);
        }
        self.nodes_passed = self.nodes_passed.saturating_add(1);
        self.number = self.next_leaf;
        self.node.resize(usize::from(self.tree.node_size), 0);
        let place = u64::from(self.number).saturating_mul(u64::from(self.tree.node_size));
        self.tree.file.read_at(place, &mut self.node)?;
        let records = usize::from(big_endian_u16(&self.node, RECORDS_AT));
        if self.node.get(KIND_AT) != Some(&LEAF_NODE)
            || self.node.get(HEIGHT_AT) != Some(&1)
            || records.saturating_mul(4) > self.node.len()
        {
            self.is_damaged = true;
            self.next_leaf = 0;
            return Ok(false);
        }
        self.records = records;
        self.next_leaf = big_endian_u32(&self.node, 0);
        Ok(true)
    }
}
