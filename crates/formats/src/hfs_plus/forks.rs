use debar_platform::input::{InputError, ObjectBytes as _};

use crate::big_endian::big_endian_u32;
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::hfs_plus::bytes_of_a_tree::{BytesOfARecord, key_and_body};
use crate::hfs_plus::fork_in_place::{ForkInPlace, Placed};
use crate::hfs_plus::own_files::THE_EXTENTS_FILE;
use crate::hfs_plus::tree::{LeafRecord, Tree, WasRead};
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
    every_further_extent_is_held: bool,
    memory: BoundedMemory,
}

pub struct ForkFound<'o> {
    pub bytes: ForkInPlace<'o>,
    pub read: WasRead,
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
            every_further_extent_is_held: true,
            memory: memory.clone(),
        }
    }

    pub fn further_extents_read(&mut self) -> Result<WasRead, InputError> {
        let fork = self.volume.extents;
        if fork.length == 0 {
            return Ok(WasRead::ToTheEnd);
        }
        let found = self.fork(&fork, THE_EXTENTS_FILE, KindOfFork::Data)?;
        let of_the_fork = found.read;
        if of_the_fork == WasRead::NoRoom {
            self.every_further_extent_is_held = false;
        }
        let Some(tree) = Tree::of(found.bytes.into_an_object())? else {
            return Ok(of_the_fork.or(WasRead::Damaged));
        };
        let further = &mut self.further;
        let mut has_room = true;
        let mut read = tree.each_record(&self.memory, |record: LeafRecord<'_>| {
            let bytes = record.bytes;
            let kind = match bytes.get(KIND_OF_FORK_AT) {
                Some(0) => KindOfFork::Data,
                Some(0xff) => KindOfFork::Resource,
                _ => return WasRead::Damaged,
            };
            if bytes.len() < RECORD_BYTES {
                return WasRead::Damaged;
            }
            has_room &= further.pushed(FurtherExtents {
                key: Key {
                    number: big_endian_u32(bytes, NUMBER_AT),
                    kind,
                    first_block: big_endian_u32(bytes, FIRST_BLOCK_AT),
                },
                extents: extents_at(bytes, KEY_BYTES),
            });
            WasRead::ToTheEnd
        })?;
        if !has_room {
            self.every_further_extent_is_held = false;
            read = WasRead::NoRoom;
        }
        let has_one_for_each_place = self.every_further_extent_was_read();
        Ok(if of_the_fork == WasRead::NoRoom {
            of_the_fork
        } else {
            read.or(has_one_for_each_place)
        })
    }

    pub fn an_attribute_goes_on_in(
        &mut self,
        number: u32,
        name: [u8; 32],
        first_block: u32,
        extents: ExtentRecord,
    ) -> bool {
        let is_held = self.further.pushed(FurtherExtents {
            key: Key {
                number,
                kind: KindOfFork::Attribute(name),
                first_block,
            },
            extents,
        });
        self.every_further_extent_is_held &= is_held;
        is_held
    }

    pub fn every_further_extent_was_read(&mut self) -> WasRead {
        self.further.sort_by_key(|further| further.key);
        let is_told_once = self
            .further
            .as_slice()
            .windows(2)
            .all(|pair| !matches!(pair, [one, next] if one.key == next.key));
        if is_told_once {
            WasRead::ToTheEnd
        } else {
            WasRead::Damaged
        }
    }

    pub fn fork(
        &self,
        fork: &Fork,
        number: u32,
        kind: KindOfFork,
    ) -> Result<ForkFound<'o>, InputError> {
        let mut found = ForkFound {
            bytes: ForkInPlace::empty(self.object.clone(), &self.memory),
            read: WasRead::ToTheEnd,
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
                if is_placed == Placed::NoRoom {
                    found.read = WasRead::NoRoom;
                    return Ok(found);
                }
                if present < wanted {
                    found.read = WasRead::Damaged;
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
                found.read = if self.every_further_extent_is_held {
                    WasRead::Damaged
                } else {
                    WasRead::NoRoom
                };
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
