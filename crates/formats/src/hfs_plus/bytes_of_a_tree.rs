use debar_platform::input::{InputError, ObjectBytes as _};

use crate::big_endian::{big_endian_u16, big_endian_u32};
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::hfs_plus::tree::{NODE_HEADER_BYTES, Node, OFFSETS_OF_A_HEADER_BYTES, Tree, WasRead};
use crate::module::ObjectWindow;
use crate::object::Object;

const RESERVED_IN_THE_HEADER_AT: usize = 56;
const USER_RECORD_ENDS_AT: usize = 248;
const NODES_IN_A_WORD: u32 = 64;
const UNITS_FOR_A_NODE_LOOKED_UP: u64 = 2;
const UNITS_FOR_A_BYTE_OF_THE_MAP: u64 = 2;
const CHILD_BYTES: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BytesOfARecord {
    pub key_end: usize,
    pub body_start: usize,
    pub record_end: usize,
}

pub struct BytesOfATree {
    pub unused: ChargedList<ObjectWindow>,
    pub read: WasRead,
}

struct NodesUsed {
    words: ChargedList<u64>,
}

struct Survey<'t, 'o> {
    tree: &'t Tree<'o>,
    used: NodesUsed,
    unused: ChargedList<ObjectWindow>,
    has_room: bool,
    is_contradicted: bool,
}

pub fn bytes_of_a_tree(
    file: &Object<'_>,
    memory: &BoundedMemory,
    bytes_of: fn(&[u8]) -> BytesOfARecord,
) -> Result<BytesOfATree, InputError> {
    let mut unused = ChargedList::within(memory);
    let Some(tree) = Tree::of(file.clone())? else {
        let has_room = file.length() == 0
            || unused.pushed(ObjectWindow {
                offset: 0,
                length: file.length(),
            });
        return Ok(BytesOfATree {
            unused,
            read: if has_room {
                WasRead::Damaged
            } else {
                WasRead::NoRoom
            },
        });
    };
    let mut survey = Survey {
        used: NodesUsed {
            words: ChargedList::within(memory),
        },
        tree: &tree,
        unused,
        has_room: true,
        is_contradicted: false,
    };
    survey.has_room = survey.used.has_room_for(tree.nodes());
    if survey.has_room {
        survey.leaves(bytes_of)?;
        survey.index(memory, bytes_of)?;
        survey.map(memory)?;
        survey.nodes_left(file)?;
    }
    Ok(BytesOfATree {
        read: if !survey.has_room {
            WasRead::NoRoom
        } else if survey.is_contradicted {
            WasRead::Damaged
        } else {
            WasRead::ToTheEnd
        },
        unused: survey.unused,
    })
}

impl NodesUsed {
    fn has_room_for(&mut self, nodes: u32) -> bool {
        (0..nodes.div_ceil(NODES_IN_A_WORD)).all(|_| self.words.pushed(0))
    }

    fn place_of(node: u32) -> (usize, u64) {
        let word = usize::try_from(node / NODES_IN_A_WORD).unwrap_or(usize::MAX);
        (word, 1u64.wrapping_shl(node % NODES_IN_A_WORD))
    }

    fn holds(&self, node: u32) -> bool {
        let (word, bit) = Self::place_of(node);
        self.words
            .as_slice()
            .get(word)
            .is_some_and(|word| word & bit != 0)
    }

    fn is_new(&mut self, node: u32) -> bool {
        let (word, bit) = Self::place_of(node);
        let Some(word) = self.words.get_mut(word) else {
            return false;
        };
        let is_new = *word & bit == 0;
        *word |= bit;
        is_new
    }
}

impl Survey<'_, '_> {
    fn unused_in(&mut self, node: u32, from: usize, to: usize) {
        if from < to {
            self.has_room &=
                self.unused
                    .pushed(self.tree.window_of(node, from, to.saturating_sub(from)));
        }
    }

    fn records_of(&mut self, node: &Node, bytes_of: impl Fn(&[u8]) -> BytesOfARecord) {
        let mut used_up_to = NODE_HEADER_BYTES;
        for index in 0..node.records() {
            let Some(place) = node.record(index) else {
                continue;
            };
            let bytes = node.bytes.get(place.at..place.ends_at).unwrap_or_default();
            let found = bytes_of(bytes);
            let within = |at: usize| place.at.saturating_add(at.min(bytes.len()));
            self.unused_in(node.number, used_up_to, place.at);
            self.unused_in(node.number, within(found.key_end), within(found.body_start));
            used_up_to = within(found.record_end);
        }
        self.unused_in(node.number, used_up_to, node.offsets_start_at());
    }

    fn leaves(&mut self, bytes_of: fn(&[u8]) -> BytesOfARecord) -> Result<(), InputError> {
        self.used.is_new(0);
        self.unused_in(0, RESERVED_IN_THE_HEADER_AT, USER_RECORD_ENDS_AT);
        let mut next = self.tree.first_leaf();
        while next != 0 && next < self.tree.nodes() && !self.used.holds(next) {
            let node = self.tree.node(next)?;
            if !node.is_a_leaf() {
                break;
            }
            self.used.is_new(next);
            self.records_of(&node, bytes_of);
            next = node.next();
        }
        Ok(())
    }

    fn index(
        &mut self,
        memory: &BoundedMemory,
        bytes_of: fn(&[u8]) -> BytesOfARecord,
    ) -> Result<(), InputError> {
        let root = self.tree.root();
        if root == self.tree.first_leaf() {
            return Ok(());
        }
        let mut waiting = ChargedList::within(memory);
        self.has_room &= waiting.pushed((root, self.tree.depth()));
        while let Some((number, height)) = waiting.pop() {
            self.tree.charge_a_node()?;
            if height == 1 {
                self.is_contradicted |= !self.used.holds(number);
                continue;
            }
            if number >= self.tree.nodes() || self.used.holds(number) {
                self.is_contradicted = true;
                continue;
            }
            let node = self.tree.node(number)?;
            if !node.is_an_index_of(height) {
                self.is_contradicted = true;
                continue;
            }
            self.used.is_new(number);
            let bytes_of_an_entry = |bytes: &[u8]| {
                let found = bytes_of(bytes);
                BytesOfARecord {
                    record_end: found.body_start.saturating_add(CHILD_BYTES),
                    ..found
                }
            };
            self.records_of(&node, bytes_of_an_entry);
            for index in 0..node.records() {
                let entry = node
                    .record(index)
                    .and_then(|place| node.bytes.get(place.at..place.ends_at))
                    .unwrap_or_default();
                let child_at = bytes_of(entry).body_start;
                if child_at.saturating_add(CHILD_BYTES) > entry.len() {
                    self.is_contradicted = true;
                    continue;
                }
                let child = big_endian_u32(entry, child_at);
                self.has_room &= waiting.pushed((child, height.saturating_sub(1)));
            }
            if !self.has_room {
                return Ok(());
            }
        }
        Ok(())
    }

    fn map(&mut self, memory: &BoundedMemory) -> Result<(), InputError> {
        let mut pieces = ChargedList::within(memory);
        let header = self.tree.node(0)?;
        let mut next = header.next();
        let (map_at, map_ends_at) = header.map_of_a_header();
        let offsets_at = header.bytes.len().saturating_sub(OFFSETS_OF_A_HEADER_BYTES);
        self.unused_in(0, USER_RECORD_ENDS_AT, map_at);
        self.unused_in(0, map_ends_at.max(USER_RECORD_ENDS_AT), offsets_at);
        self.has_room &= pieces.pushed((0, (map_at, map_ends_at)));
        while next != 0 && next < self.tree.nodes() && !self.used.holds(next) {
            let node = self.tree.node(next)?;
            if !node.is_a_map() {
                break;
            }
            self.used.is_new(next);
            let map = node
                .record(0)
                .map_or((NODE_HEADER_BYTES, NODE_HEADER_BYTES), |place| {
                    (place.at, place.ends_at)
                });
            self.unused_in(next, NODE_HEADER_BYTES, map.0);
            self.unused_in(next, map.1, node.offsets_start_at());
            self.has_room &= pieces.pushed((next, map));
            next = node.next();
        }
        let mut first = 0u32;
        for (number, (from, to)) in pieces.as_slice().iter().copied() {
            let node = self.tree.node(number)?;
            let map = node.bytes.get(from..to).unwrap_or_default();
            let of_the_nodes = usize::try_from(self.tree.nodes().saturating_sub(first).div_ceil(8))
                .unwrap_or(usize::MAX)
                .min(map.len());
            self.tree.charge(
                u64::try_from(of_the_nodes)
                    .unwrap_or(u64::MAX)
                    .saturating_mul(UNITS_FOR_A_BYTE_OF_THE_MAP),
            )?;
            let mut agrees = true;
            for byte in map.get(..of_the_nodes).unwrap_or_default() {
                let expected = (0..8u32).fold(0u8, |bits, bit| {
                    let is_used = self.used.holds(first.saturating_add(bit));
                    bits << 1 | u8::from(is_used)
                });
                agrees &= *byte == expected;
                first = first.saturating_add(8);
            }
            let starts_at = if agrees {
                from.saturating_add(of_the_nodes)
            } else {
                from
            };
            self.unused_in(number, starts_at, to);
        }
        Ok(())
    }

    fn nodes_left(&mut self, file: &Object<'_>) -> Result<(), InputError> {
        let nodes = self.tree.nodes();
        self.tree
            .charge(u64::from(nodes).saturating_mul(UNITS_FOR_A_NODE_LOOKED_UP))?;
        let mut first_of_a_run = None;
        for number in 0..=nodes {
            let is_left = number < nodes && !self.used.holds(number);
            match (first_of_a_run, is_left) {
                (None, true) => first_of_a_run = Some(number),
                (Some(first), false) => {
                    first_of_a_run = None;
                    let from = self.tree.window_of(first, 0, 0).offset;
                    let to = self.tree.window_of(number, 0, 0).offset;
                    self.has_room &= self.unused.pushed(ObjectWindow {
                        offset: from,
                        length: to.saturating_sub(from),
                    });
                }
                _ => {}
            }
        }
        let ends_at = self.tree.window_of(nodes, 0, 0).offset;
        if ends_at < file.length() {
            self.has_room &= self.unused.pushed(ObjectWindow {
                offset: ends_at,
                length: file.length().saturating_sub(ends_at),
            });
        }
        self.unused.sort_by_key(|window| window.offset);
        Ok(())
    }
}

pub fn key_and_body(record: &[u8], name: Option<(usize, usize)>) -> BytesOfARecord {
    let key = usize::from(big_endian_u16(record, 0));
    let body_start = key.saturating_add(2).next_multiple_of(2);
    let key_end = name.map_or(body_start, |(units_at, name_at)| {
        usize::from(big_endian_u16(record, units_at))
            .saturating_mul(2)
            .saturating_add(name_at)
    });
    BytesOfARecord {
        key_end: key_end.min(body_start),
        body_start,
        record_end: record.len(),
    }
}
