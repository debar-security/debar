use debar_platform::input::{InputError, ObjectBytes as _};
use sha2::{Digest as _, Sha256};

use crate::big_endian::{big_endian_u16, big_endian_u32};
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::hfs_plus::bytes_of_a_tree::{BytesOfARecord, key_and_body};
use crate::hfs_plus::compressed_content::is_unpacked_from_the_attribute;
use crate::hfs_plus::compression_header::{ATTRIBUTE_NAME, CompressionHeader, HEADER_BYTES};
use crate::hfs_plus::forks::{Forks, KindOfFork};
use crate::hfs_plus::own_files::THE_ATTRIBUTES_FILE;
use crate::hfs_plus::tree::{Leaves, Tree, WasRead};
use crate::hfs_plus::volume::{Fork, Volume, extents_at};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::repeated_byte::is_of_one_value;

const NUMBER_AT: usize = 4;
const FIRST_BLOCK_AT: usize = 8;
const UNITS_AT: usize = 12;
const NAME_AT: usize = 14;
const HELD_IN_THE_RECORD: u32 = 0x10;
const HELD_IN_A_FORK: u32 = 0x20;
const FURTHER_EXTENTS: u32 = 0x30;
const SIZE_IN_THE_BODY_AT: usize = 12;
const VALUE_IN_THE_BODY_AT: usize = 16;
const FORK_IN_THE_BODY_AT: usize = 8;
const FORK_BYTES: usize = 80;
const EXTENT_RECORD_BYTES: usize = 64;

#[derive(Debug, Clone, Copy)]
struct CompressionFound {
    number: u32,
    value: ObjectWindow,
    is_of_a_file: bool,
}

pub struct Attributes<'o> {
    file: Option<Object<'o>>,
    compressions: ChargedList<CompressionFound>,
    every_compression_is_held: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attribute {
    InTheRecord(ObjectWindow),
    InAFork {
        number: u32,
        fork: Fork,
        name: [u8; 32],
    },
}

enum Held<'n> {
    Within {
        at: usize,
        length: usize,
        is_a_compression: bool,
    },
    InAFork {
        fork: Fork,
        name: &'n [u8],
    },
    InFurtherExtents {
        body: usize,
        name: &'n [u8],
    },
    Nowhere,
}

impl<'o> Attributes<'o> {
    pub fn read(
        object: &Object<'o>,
        volume: &Volume,
        forks: &mut Forks<'o>,
        memory: &BoundedMemory,
    ) -> Result<(Self, WasRead), InputError> {
        let mut attributes = Self {
            file: None,
            compressions: ChargedList::within(memory),
            every_compression_is_held: true,
        };
        if volume.attributes.length == 0 {
            return Ok((attributes, WasRead::ToTheEnd));
        }
        let found = forks.fork(&volume.attributes, THE_ATTRIBUTES_FILE, KindOfFork::Data)?;
        let of_the_fork = found.read;
        let file = found.bytes.into_an_object();
        attributes.every_compression_is_held = of_the_fork != WasRead::NoRoom;
        let Some(tree) = Tree::of(file.clone())? else {
            return Ok((attributes, of_the_fork.or(WasRead::Damaged)));
        };
        let mut leaves = tree.leaves(memory);
        let mut has_room = true;
        while let Some(place) = leaves.next()? {
            let bytes = leaves.node.get(place.at..place.ends_at).unwrap_or_default();
            let number = big_endian_u32(bytes, NUMBER_AT);
            match record_in(bytes) {
                Held::Within {
                    at,
                    length,
                    is_a_compression: true,
                } => {
                    let value = leaves.window_of(place.at.saturating_add(at), length);
                    has_room &= attributes.compressions.pushed(CompressionFound {
                        number,
                        value,
                        is_of_a_file: false,
                    });
                }
                Held::InFurtherExtents { body, name } => {
                    has_room &= forks.an_attribute_goes_on_in(
                        number,
                        digest_of_a_name(object, name)?,
                        big_endian_u32(bytes, FIRST_BLOCK_AT),
                        extents_at(bytes, body.saturating_add(FORK_IN_THE_BODY_AT)),
                    );
                }
                Held::Nowhere => leaves.a_record_is_damaged(),
                Held::Within { .. } | Held::InAFork { .. } => {}
            }
            if !has_room {
                break;
            }
        }
        let has_one_for_each_place = forks.every_further_extent_was_read();
        attributes.compressions.sort_by_key(|found| found.number);
        attributes.file = Some(file);
        attributes.every_compression_is_held &= has_room;
        let read = if has_room {
            of_the_fork
                .or(leaves.were_read())
                .or(has_one_for_each_place)
        } else {
            WasRead::NoRoom
        };
        Ok((attributes, read))
    }

    pub fn every_compression_is_of_a_file(&self) -> bool {
        self.compressions
            .as_slice()
            .iter()
            .all(|found| found.is_of_a_file)
    }

    pub const fn every_compression_is_held(&self) -> bool {
        self.every_compression_is_held
    }

    pub fn compression_of(&mut self, number: u32) -> Option<Object<'o>> {
        let compressions = self.compressions.as_slice();
        let first = compressions.partition_point(|found| found.number < number);
        let found = self
            .compressions
            .get_mut(first)
            .filter(|found| found.number == number)?;
        found.is_of_a_file = true;
        self.file
            .as_ref()?
            .window(found.value.offset, found.value.length)
    }

    pub fn window(&self, value: ObjectWindow) -> Option<Object<'o>> {
        self.file.as_ref()?.window(value.offset, value.length)
    }

    pub fn leaves(&self, memory: &BoundedMemory) -> Result<Option<Leaves<'o>>, InputError> {
        let Some(file) = &self.file else {
            return Ok(None);
        };
        Ok(Tree::of(file.clone())?.map(|tree| tree.leaves(memory)))
    }
}

pub fn next_attribute(
    object: &Object<'_>,
    leaves: &mut Leaves<'_>,
) -> Result<Option<Attribute>, InputError> {
    while let Some(place) = leaves.next()? {
        let bytes = leaves.node.get(place.at..place.ends_at).unwrap_or_default();
        match record_in(bytes) {
            Held::Within {
                at,
                length,
                is_a_compression: false,
            } if length > 0 => {
                return Ok(Some(Attribute::InTheRecord(
                    leaves.window_of(place.at.saturating_add(at), length),
                )));
            }
            Held::Within {
                at,
                length,
                is_a_compression: true,
            } if keeps_bytes_nothing_unpacks(bytes.get(at..).unwrap_or_default(), length) => {
                let behind_the_header = place.at.saturating_add(at).saturating_add(HEADER_BYTES);
                return Ok(Some(Attribute::InTheRecord(leaves.window_of(
                    behind_the_header,
                    length.saturating_sub(HEADER_BYTES),
                ))));
            }
            Held::InAFork { fork, name } => {
                return Ok(Some(Attribute::InAFork {
                    number: big_endian_u32(bytes, NUMBER_AT),
                    fork,
                    name: digest_of_a_name(object, name)?,
                }));
            }
            Held::Within { .. } | Held::InFurtherExtents { .. } | Held::Nowhere => {}
        }
    }
    Ok(None)
}

fn keeps_bytes_nothing_unpacks(value: &[u8], length: usize) -> bool {
    let value = value.get(..length).unwrap_or_default();
    let behind_the_header = value.get(HEADER_BYTES..).unwrap_or_default();
    CompressionHeader::of(value).is_some_and(|header| !is_unpacked_from_the_attribute(&header))
        && !is_of_one_value(behind_the_header)
}

pub fn bytes_of_an_attribute(record: &[u8]) -> BytesOfARecord {
    let found = key_and_body(record, Some((UNITS_AT, NAME_AT)));
    let ends_at = match record_in(record) {
        Held::Within { at, length, .. } => at.saturating_add(length).next_multiple_of(2),
        Held::InAFork { .. } => found
            .body_start
            .saturating_add(FORK_IN_THE_BODY_AT)
            .saturating_add(FORK_BYTES),
        Held::InFurtherExtents { body, .. } => body
            .saturating_add(FORK_IN_THE_BODY_AT)
            .saturating_add(EXTENT_RECORD_BYTES),
        Held::Nowhere => found.body_start,
    };
    BytesOfARecord {
        record_end: ends_at,
        ..found
    }
}

fn record_in(bytes: &[u8]) -> Held<'_> {
    let key = usize::from(big_endian_u16(bytes, 0));
    let body = key.saturating_add(2).next_multiple_of(2);
    let name_bytes = usize::from(big_endian_u16(bytes, UNITS_AT)).saturating_mul(2);
    let name_ends_at = NAME_AT.saturating_add(name_bytes);
    let Some(name) = bytes.get(NAME_AT..name_ends_at) else {
        return Held::Nowhere;
    };
    if name_ends_at > body {
        return Held::Nowhere;
    }
    let holds = |length: usize| body.saturating_add(length) <= bytes.len();
    match big_endian_u32(bytes, body) {
        HELD_IN_THE_RECORD => {
            let size = big_endian_u32(bytes, body.saturating_add(SIZE_IN_THE_BODY_AT));
            let length = usize::try_from(size).unwrap_or(usize::MAX);
            if !holds(VALUE_IN_THE_BODY_AT.saturating_add(length)) {
                return Held::Nowhere;
            }
            Held::Within {
                at: body.saturating_add(VALUE_IN_THE_BODY_AT),
                length,
                is_a_compression: name == ATTRIBUTE_NAME,
            }
        }
        HELD_IN_A_FORK
            if holds(FORK_IN_THE_BODY_AT.saturating_add(FORK_BYTES)) && name != ATTRIBUTE_NAME =>
        {
            Held::InAFork {
                fork: Fork::at(bytes, body.saturating_add(FORK_IN_THE_BODY_AT)),
                name,
            }
        }
        FURTHER_EXTENTS if holds(FORK_IN_THE_BODY_AT.saturating_add(EXTENT_RECORD_BYTES)) => {
            Held::InFurtherExtents { body, name }
        }
        _ => Held::Nowhere,
    }
}

fn digest_of_a_name(object: &Object<'_>, name: &[u8]) -> Result<[u8; 32], InputError> {
    const UNITS_FOR_A_BLOCK_OF_A_DIGEST: u64 = 64;
    const BYTES_OF_A_BLOCK: u64 = 64;
    let blocks = (name.length() / BYTES_OF_A_BLOCK).saturating_add(2);
    object
        .work()
        .charge_within_the_budget(blocks.saturating_mul(UNITS_FOR_A_BLOCK_OF_A_DIGEST))?;
    Ok(Sha256::digest(name).into())
}
