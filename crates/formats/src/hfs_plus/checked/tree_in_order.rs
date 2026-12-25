use std::cmp::Ordering;

use debar_platform::input::ObjectBytes as _;

use crate::big_endian::{big_endian_u16, big_endian_u32};
use crate::held_bytes::BoundedMemory;
use crate::hfs_plus::checked::{Checked, Stopped, agreed};
use crate::hfs_plus::nodes_used::{NODES_IN_A_BYTE, NodesUsed};
use crate::hfs_plus::tree::{NODE_HEADER_BYTES, Node, Tree};
use crate::object::Object;

const BACK_AT: usize = 4;
const LAST_LEAF_AT: usize = 28;
const BYTES_OF_A_FULL_KEY_AT: usize = 34;
const FREE_NODES_AT: usize = 40;
const TYPE_AT: usize = 50;
const TYPE_OF_A_VOLUMES_OWN_TREE: u8 = 0;
const TYPE_MACOS_GIVES_THE_ATTRIBUTES: u8 = 0xff;
const COMPARISON_AT: usize = 51;
const ATTRIBUTES_AT: usize = 52;
const HAS_LONG_KEYS: u32 = 2;
const HAS_KEYS_OF_ANY_LENGTH_IN_ITS_INDEX: u32 = 4;
const RECORDS_OF_A_HEADER: usize = 3;
const HEADER_RECORD_ENDS_AT: usize = 120;
const USER_RECORD_ENDS_AT: usize = 248;
const DEPTHS: std::ops::RangeInclusive<u16> = 0..=8;
const CHILD_BYTES: usize = 4;
const LENGTH_OF_A_KEY_BYTES: usize = 2;
const UNITS_FOR_A_BYTE_OF_THE_MAP: u64 = 2;
const BYTES_OF_A_KEY_FOR_A_UNIT: usize = 2;

#[derive(Clone, Copy)]
pub struct Record<'n> {
    pub key: &'n [u8],
    pub body: &'n [u8],
}

pub trait RecordsOfATree {
    fn takes_keys_up_to(&mut self, longest: u16, compared_as: u8) -> bool;
    fn are_attributes(&self) -> bool {
        false
    }
    fn is_a_key(&self, key: &[u8]) -> bool;
    fn compared(&self, one: &[u8], other: &[u8]) -> Ordering;
    fn next(&mut self, record: Record<'_>) -> Checked<()>;
}

struct Header {
    last_leaf: u32,
    longest_key: u16,
    free_nodes: u32,
    has_keys_of_any_length_in_its_index: bool,
}

struct Level {
    node: Node,
    next_record: usize,
}

#[derive(Default)]
struct Row {
    last_node: u32,
    says_next_is: u32,
    last_key: Vec<u8>,
}

struct Walk<'w, 'o> {
    tree: &'w Tree<'o>,
    header: &'w Header,
    records: &'w mut dyn RecordsOfATree,
    used: NodesUsed,
    rows: Vec<Row>,
    first_leaf: Option<u32>,
    leaf_records: u32,
}

pub fn each_record_in_order(
    file: &Object<'_>,
    memory: &BoundedMemory,
    records: &mut dyn RecordsOfATree,
) -> Checked<()> {
    let tree = Tree::of(file.clone())?.ok_or(Stopped::Contradicted)?;
    let first = tree.node(0)?;
    agreed(tree.window_of(tree.nodes(), 0, 0).offset == file.length())?;
    let header = header_of(&tree, &first, records)?;
    let used = NodesUsed::none_of(tree.nodes(), memory).ok_or(Stopped::NoRoom)?;
    let mut walk = Walk {
        tree: &tree,
        header: &header,
        records,
        used,
        rows: (0..tree.depth()).map(|_| Row::default()).collect(),
        first_leaf: None,
        leaf_records: 0,
    };
    walk.used.is_new(0);
    walk.every_node()?;
    walk.agrees_with_the_header()?;
    walk.agrees_with_the_map(&first)
}

fn header_of(tree: &Tree<'_>, first: &Node, records: &mut dyn RecordsOfATree) -> Checked<Header> {
    let places = [0, 1, 2].map(|index| first.record(index).map(|place| (place.at, place.ends_at)));
    let attributes = big_endian_u32(&first.bytes, ATTRIBUTES_AT);
    let longest_key = big_endian_u16(&first.bytes, BYTES_OF_A_FULL_KEY_AT);
    let compared_as = first.bytes.get(COMPARISON_AT).copied().unwrap_or(0);
    agreed(
        first.records() == RECORDS_OF_A_HEADER
            && places
                == [
                    Some((NODE_HEADER_BYTES, HEADER_RECORD_ENDS_AT)),
                    Some((HEADER_RECORD_ENDS_AT, USER_RECORD_ENDS_AT)),
                    Some((USER_RECORD_ENDS_AT, first.offsets_start_at())),
                ]
            && first.is_a_header()
            && big_endian_u32(&first.bytes, BACK_AT) == 0
            && first.bytes.get(TYPE_AT).is_some_and(|own| {
                *own == TYPE_OF_A_VOLUMES_OWN_TREE
                    || (*own == TYPE_MACOS_GIVES_THE_ATTRIBUTES && records.are_attributes())
            })
            && attributes & HAS_LONG_KEYS != 0
            && DEPTHS.contains(&tree.depth())
            && records.takes_keys_up_to(longest_key, compared_as),
    )?;
    Ok(Header {
        last_leaf: big_endian_u32(&first.bytes, LAST_LEAF_AT),
        longest_key,
        free_nodes: big_endian_u32(&first.bytes, FREE_NODES_AT),
        has_keys_of_any_length_in_its_index: records.are_attributes()
            || attributes & HAS_KEYS_OF_ANY_LENGTH_IN_ITS_INDEX != 0,
    })
}

impl Walk<'_, '_> {
    fn every_node(&mut self) -> Checked<()> {
        let depth = self.tree.depth();
        if depth == 0 {
            return agreed(self.tree.root() == 0);
        }
        let mut path = Vec::new();
        path.extend(self.entered(self.tree.root(), depth, None)?);
        while let Some(level) = path.last_mut() {
            let index = level.next_record;
            if index >= level.node.records() {
                path.pop();
                continue;
            }
            level.next_record = index.saturating_add(1);
            let record = record_of(&level.node, index)?;
            let child = record
                .body
                .first_chunk::<CHILD_BYTES>()
                .copied()
                .map(u32::from_be_bytes)
                .ok_or(Stopped::Contradicted)?;
            let height = depth.saturating_sub(u16::try_from(path.len()).unwrap_or(u16::MAX));
            let key = path
                .last()
                .and_then(|level| record_of(&level.node, index).ok())
                .map(|record| record.key.to_vec());
            path.extend(self.entered(child, height, key.as_deref())?);
        }
        agreed(self.rows.iter().all(|row| row.says_next_is == 0))
    }

    fn entered(
        &mut self,
        number: u32,
        height: u16,
        known_as: Option<&[u8]>,
    ) -> Checked<Option<Level>> {
        agreed(number < self.tree.nodes() && self.used.is_new(number))?;
        let node = self.tree.node(number)?;
        let is_a_leaf = height == 1;
        agreed(if is_a_leaf {
            node.is_a_leaf()
        } else {
            node.is_an_index_of(height)
        })?;
        let row = self
            .rows
            .get_mut(usize::from(height.saturating_sub(1)))
            .ok_or(Stopped::Contradicted)?;
        agreed(
            big_endian_u32(&node.bytes, BACK_AT) == row.last_node
                && (row.last_node == 0 || row.says_next_is == number)
                && node.records() > 0,
        )?;
        row.last_node = number;
        row.says_next_is = node.next();
        for index in 0..node.records() {
            let record = record_of(&node, index)?;
            self.tree
                .charge(u64::try_from(record.key.len() / BYTES_OF_A_KEY_FOR_A_UNIT).unwrap_or(0))?;
            agreed(
                record.key.len() <= usize::from(self.header.longest_key)
                    && self.records.is_a_key(record.key)
                    && (is_a_leaf
                        || self.header.has_keys_of_any_length_in_its_index
                        || record.key.len() == usize::from(self.header.longest_key))
                    && (index > 0
                        || known_as.is_none_or(|known| {
                            self.records.compared(known, record.key) == Ordering::Equal
                        }))
                    && (row.last_key.is_empty()
                        || self.records.compared(&row.last_key, record.key) == Ordering::Less),
            )?;
            row.last_key.clear();
            row.last_key.extend(record.key);
            if is_a_leaf {
                self.records.next(record)?;
            } else {
                agreed(record.body.len() == CHILD_BYTES)?;
            }
        }
        if !is_a_leaf {
            return Ok(Some(Level {
                node,
                next_record: 0,
            }));
        }
        self.first_leaf.get_or_insert(number);
        self.leaf_records = self
            .leaf_records
            .saturating_add(u32::try_from(node.records()).unwrap_or(u32::MAX));
        Ok(None)
    }

    fn agrees_with_the_header(&self) -> Checked<()> {
        agreed(
            self.tree.first_leaf() == self.first_leaf.unwrap_or(0)
                && self.header.last_leaf == self.rows.first().map_or(0, |row| row.last_node)
                && self.tree.records_of_all_leaves() == self.leaf_records,
        )
    }

    fn agrees_with_the_map(&mut self, first: &Node) -> Checked<()> {
        let mut maps_end_at = 0u32;
        let mut next = first.next();
        while next != 0 {
            agreed(next < self.tree.nodes() && self.used.is_new(next))?;
            next = self.tree.node(next)?.next();
        }
        let mut free = 0u32;
        let (at, ends_at) = first.map_of_a_header();
        self.piece_of_the_map(first.bytes.get(at..ends_at), &mut maps_end_at, &mut free)?;
        let mut next = first.next();
        while next != 0 {
            let node = self.tree.node(next)?;
            let map = node
                .record(0)
                .filter(|place| place.at == NODE_HEADER_BYTES)
                .and_then(|place| node.bytes.get(place.at..place.ends_at));
            agreed(node.is_a_map() && node.records() == 1)?;
            self.piece_of_the_map(map, &mut maps_end_at, &mut free)?;
            next = node.next();
        }
        agreed(maps_end_at >= self.tree.nodes() && free == self.header.free_nodes)
    }

    fn piece_of_the_map(&self, map: Option<&[u8]>, node: &mut u32, free: &mut u32) -> Checked<()> {
        let map = map.ok_or(Stopped::Contradicted)?;
        for byte in map {
            let left = self.tree.nodes().saturating_sub(*node).min(NODES_IN_A_BYTE);
            self.tree.charge(UNITS_FOR_A_BYTE_OF_THE_MAP)?;
            agreed(*byte == self.used.byte_of_a_map(*node / NODES_IN_A_BYTE))?;
            *free = free.saturating_add(left.saturating_sub(byte.count_ones()));
            *node = node.saturating_add(NODES_IN_A_BYTE);
        }
        Ok(())
    }
}

fn record_of(node: &Node, index: usize) -> Checked<Record<'_>> {
    let place = node.record(index).ok_or(Stopped::Contradicted)?;
    let bytes = node.bytes.get(place.at..place.ends_at).unwrap_or_default();
    let key_ends_at = usize::from(big_endian_u16(bytes, 0)).saturating_add(LENGTH_OF_A_KEY_BYTES);
    let is_placed = place.at.is_multiple_of(2) && (index > 0 || place.at == NODE_HEADER_BYTES);
    let body = bytes
        .get(key_ends_at.next_multiple_of(2)..)
        .filter(|_| is_placed)
        .ok_or(Stopped::Contradicted)?;
    Ok(Record {
        key: bytes
            .get(LENGTH_OF_A_KEY_BYTES..key_ends_at)
            .unwrap_or_default(),
        body,
    })
}
