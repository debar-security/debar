use debar_platform::input::{InputError, ObjectBytes as _};

use crate::big_endian::big_endian_u32;
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::hfs_plus::bytes_of_a_tree::{BytesOfARecord, key_and_body};
use crate::hfs_plus::fork_in_place::{ForkInPlace, Placed};
use crate::hfs_plus::own_files::THE_EXTENTS_FILE;
use crate::hfs_plus::tree::{LeafRecord, LeavesRead, Tree};
use crate::hfs_plus::volume::{ExtentRecord, Fork, Volume, extents_at};
use crate::module::ObjectWindow;
use crate::object::Object;

const KEY_BYTES: usize = 12;
const KIND_OF_FORK_AT: usize = 2;
const NUMBER_AT: usize = 4;
const FIRST_BLOCK_AT: usize = 8;
const RECORD_BYTES: usize = 76;
const UNITS_FOR_AN_EXTENT: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KindOfFork {
    Data,
    Resource,
    Attribute([u8; 32]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    number: u32,
    kind: KindOfFork,
    first_block: u32,
}

#[derive(Debug, Clone, Copy)]
struct FurtherExtents {
    key: Key,
    extents: ExtentRecord,
}

pub struct Forks<'o> {
    object: Object<'o>,
    volume: Volume,
    further: ChargedList<FurtherExtents>,
    memory: BoundedMemory,
}

pub struct ForkFound<'o> {
    pub bytes: ForkInPlace<'o>,
    pub is_whole: bool,
    pub behind_its_end: ObjectWindow,
}

pub fn bytes_of_an_extent_record(record: &[u8]) -> BytesOfARecord {
    let found = key_and_body(record, None);
    BytesOfARecord {
        key_end: found.body_start.min(KEY_BYTES),
        record_end: found
            .body_start
            .saturating_add(RECORD_BYTES.saturating_sub(KEY_BYTES)),
        ..found
    }
}

impl<'o> Forks<'o> {
    pub fn of(object: &Object<'o>, volume: &Volume, memory: &BoundedMemory) -> Self {
        Self {
            object: object.clone(),
            volume: *volume,
            further: ChargedList::within(memory),
            memory: memory.clone(),
        }
    }

    pub fn further_extents_read(&mut self) -> Result<LeavesRead, InputError> {
        let fork = self.volume.extents;
        if fork.length == 0 {
            return Ok(LeavesRead::ToTheEnd);
        }
        let found = self.fork(&fork, THE_EXTENTS_FILE, KindOfFork::Data)?;
        let Some(tree) = Tree::of(found.bytes.into_an_object())? else {
            return Ok(LeavesRead::Damaged);
        };
        let further = &mut self.further;
        let mut has_room = true;
        let mut read = tree.each_record(|record: LeafRecord<'_>| {
            let bytes = record.bytes;
            let kind = match bytes.get(KIND_OF_FORK_AT) {
                Some(0) => KindOfFork::Data,
                Some(0xff) => KindOfFork::Resource,
                _ => return LeavesRead::Damaged,
            };
            if bytes.len() < RECORD_BYTES {
                return LeavesRead::Damaged;
            }
            has_room &= further.pushed(FurtherExtents {
                key: Key {
                    number: big_endian_u32(bytes, NUMBER_AT),
                    kind,
                    first_block: big_endian_u32(bytes, FIRST_BLOCK_AT),
                },
                extents: extents_at(bytes, KEY_BYTES),
            });
            LeavesRead::ToTheEnd
        })?;
        if !has_room {
            read = LeavesRead::NoRoom;
        }
        self.every_further_extent_was_read();
        Ok(read)
    }

    pub fn an_attribute_goes_on_in(
        &mut self,
        number: u32,
        name: [u8; 32],
        first_block: u32,
        extents: ExtentRecord,
    ) -> bool {
        self.further.pushed(FurtherExtents {
            key: Key {
                number,
                kind: KindOfFork::Attribute(name),
                first_block,
            },
            extents,
        })
    }

    pub fn every_further_extent_was_read(&mut self) {
        self.further.sort_by_key(|further| further.key);
    }

    pub fn fork(
        &self,
        fork: &Fork,
        number: u32,
        kind: KindOfFork,
    ) -> Result<ForkFound<'o>, InputError> {
        let mut found = ForkFound {
            bytes: ForkInPlace::empty(self.object.clone(), &self.memory),
            is_whole: true,
            behind_its_end: ObjectWindow {
                offset: 0,
                length: 0,
            },
        };
        let mut left = fork.length;
        let mut blocks_passed = 0u32;
        let mut extents = fork.extents;
        while left > 0 {
            let passed_before = blocks_passed;
            for extent in extents {
                self.object
                    .work()
                    .charge_within_the_budget(UNITS_FOR_AN_EXTENT)?;
                if extent.blocks == 0 || left == 0 {
                    break;
                }
                blocks_passed = blocks_passed.saturating_add(extent.blocks);
                let place = self.volume.window_of(extent);
                let wanted = place.length.min(left);
                let present = self
                    .object
                    .length()
                    .saturating_sub(place.offset)
                    .min(wanted);
                let is_placed = found.bytes.goes_on_in(ObjectWindow {
                    offset: place.offset,
                    length: present,
                })?;
                if present < wanted || is_placed == Placed::NoRoom {
                    found.is_whole = false;
                    return Ok(found);
                }
                left = left.saturating_sub(wanted);
                let end = place.offset.saturating_add(wanted);
                found.behind_its_end = ObjectWindow {
                    offset: end,
                    length: place.end().min(self.object.length()).saturating_sub(end),
                };
            }
            if left == 0 {
                break;
            }
            let further = (blocks_passed > passed_before)
                .then(|| self.extents_from(number, kind, blocks_passed))
                .flatten();
            let Some(further) = further else {
                found.is_whole = false;
                return Ok(found);
            };
            extents = further;
        }
        Ok(found)
    }

    fn extents_from(
        &self,
        number: u32,
        kind: KindOfFork,
        first_block: u32,
    ) -> Option<ExtentRecord> {
        let wanted = Key {
            number,
            kind,
            first_block,
        };
        let further = self.further.as_slice();
        let at = further.partition_point(|further| further.key < wanted);
        further
            .get(at)
            .filter(|further| further.key == wanted)
            .map(|further| further.extents)
    }
}
