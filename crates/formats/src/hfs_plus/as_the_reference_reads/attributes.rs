use debar_platform::input::InputError;

use crate::big_endian::{big_endian_u16, big_endian_u32};
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::hfs_plus::as_the_reference_reads::trees::{RecordFound, RecordsOfALeaf, Tree};
use crate::hfs_plus::compression_header::{ATTRIBUTE_NAME, UNITS_IN_THE_NAME};
use crate::hfs_plus::volume::Volume;
use crate::object::Object;

const NUMBER_AT: usize = 4;
const UNITS_AT: usize = 12;
const NAME_AT: usize = 14;
const KIND_AT: usize = 48;
const SIZE_AT: usize = 60;
const VALUE_AT: usize = 64;
const HELD_IN_THE_RECORD: u32 = 0x10;
const LONGEST_VALUE: usize = 8192;
const UNITS_FOR_A_RECORD: u64 = 4;

#[derive(Debug, Clone, Copy)]
struct Found {
    number: u32,
    at: usize,
    length: usize,
}

pub struct FirstLeafOfTheAttributes {
    node: Vec<u8>,
    found: ChargedList<Found>,
}

impl FirstLeafOfTheAttributes {
    pub fn of(
        object: &Object<'_>,
        volume: &Volume,
        tree: Option<Tree>,
        memory: &BoundedMemory,
    ) -> Result<Self, InputError> {
        let mut leaf = Self {
            node: Vec::new(),
            found: ChargedList::within(memory),
        };
        let Some(tree) = tree.filter(|tree| tree.first_leaf != 0) else {
            return Ok(leaf);
        };
        let Some(node) = tree.node(object, volume, tree.first_leaf)? else {
            return Ok(leaf);
        };
        let Some(mut records) = RecordsOfALeaf::of(&node) else {
            return Ok(leaf);
        };
        while let RecordFound::At(at) = records.next(&node) {
            object.work().charge_within_the_budget(UNITS_FOR_A_RECORD)?;
            let ends_before = |length: usize| at.saturating_add(length) < records.offsets_start_at;
            let key = usize::from(big_endian_u16(&node, at));
            let units = big_endian_u16(&node, at.saturating_add(UNITS_AT));
            if !ends_before(NAME_AT)
                || !ends_before(key.saturating_add(4))
                || !ends_before(NAME_AT.saturating_add(usize::from(units)))
            {
                break;
            }
            let name = node.get(at.saturating_add(NAME_AT)..).unwrap_or_default();
            if units != UNITS_IN_THE_NAME
                || !name.starts_with(&ATTRIBUTE_NAME)
                || big_endian_u32(&node, at.saturating_add(KIND_AT)) != HELD_IN_THE_RECORD
            {
                continue;
            }
            let length = big_endian_u32(&node, at.saturating_add(SIZE_AT));
            if !leaf.found.pushed(Found {
                number: big_endian_u32(&node, at.saturating_add(NUMBER_AT)),
                at: at.saturating_add(VALUE_AT),
                length: usize::try_from(length).unwrap_or(usize::MAX),
            }) {
                break;
            }
        }
        leaf.found.sort_by_key(|found| found.number);
        leaf.node = node;
        Ok(leaf)
    }

    pub const fn bytes_held(&self) -> usize {
        self.node.capacity()
    }

    pub fn value_of(&self, number: u32) -> Option<Vec<u8>> {
        let found = self.found.as_slice();
        let first = found.partition_point(|found| found.number < number);
        let found = found
            .get(first)
            .filter(|found| found.number == number && found.length <= LONGEST_VALUE)?;
        let mut value = self
            .node
            .get(found.at..)
            .unwrap_or_default()
            .iter()
            .copied()
            .take(found.length)
            .collect::<Vec<u8>>();
        value.resize(found.length, 0);
        Some(value)
    }
}
