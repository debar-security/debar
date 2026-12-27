use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::little_endian::Fields;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::udf::descriptor_tags::{
    ANCHOR, EXTENDED_FILE_ENTRY, FILE_ENTRY, FILE_IDENTIFIER, FILE_SET, IMPLEMENTATION_USE_VOLUME,
    INTEGRITY, LOGICAL_VOLUME, PARTITION, PRIMARY_VOLUME, TERMINATING, UNALLOCATED_SPACE,
    is_unrecorded,
};

const SECTOR_BYTES: usize = 2048;
const SECTOR: u64 = 2048;
const RECOGNITION_SECTORS: u64 = 3;
const UNRECORDED: u16 = 0;
const ORDER_THE_REFERENCE_READS: [u16; 9] = [
    PRIMARY_VOLUME,
    IMPLEMENTATION_USE_VOLUME,
    LOGICAL_VOLUME,
    PARTITION,
    UNALLOCATED_SPACE,
    TERMINATING,
    INTEGRITY,
    TERMINATING,
    ANCHOR,
];
const BLOCK_BYTES_AT: usize = 212;
const PARTITION_NUMBER_AT: usize = 22;
const PARTITION_START_AT: usize = 188;
const IDENTIFIER_BYTES: usize = 38;
const CHARACTERISTICS_AT: usize = 18;
const NAME_LENGTH_AT: usize = 19;
const WRITER_USE_LENGTH_AT: usize = 36;
const DIRECTORY: u8 = 2;
const ENTRY_BYTES: usize = 176;
const FLAGS_AT: usize = 34;
const ATTRIBUTES_LENGTH_AT: usize = 168;
const DESCRIPTORS_LENGTH_AT: usize = 172;
const UNITS_FOR_A_SECTOR: u64 = 24;
const UNITS_FOR_A_DESCRIPTOR: u64 = 12;

pub struct VolumesTheReferenceReads {
    at: u64,
    volume: Option<VolumeFields>,
    identifiers: ChargedList<Named>,
    entries: ChargedList<ReadAs>,
    next_pair: Option<usize>,
}

#[derive(Debug, Clone, Copy, Default)]
struct VolumeFields {
    block_bytes: u32,
    partition_starts_at: u32,
    partition_number: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Named {
    ADirectory,
    AFile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadAs {
    Window { offset: u32, length: u32 },
    WhatEndsTheReading,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoundInOrder {
    File(ObjectWindow),
    Ended,
    NoRoom,
}

impl VolumesTheReferenceReads {
    pub fn after_the_mark(mark_at: u64, memory: &BoundedMemory) -> Self {
        Self {
            at: mark_at.saturating_add(RECOGNITION_SECTORS.saturating_mul(SECTOR)),
            volume: None,
            identifiers: ChargedList::within(memory),
            entries: ChargedList::within(memory),
            next_pair: None,
        }
    }

    pub fn next(&mut self, object: &Object<'_>) -> Result<FoundInOrder, InputError> {
        let mut sector = [0u8; SECTOR_BYTES];
        loop {
            if let Some(pair) = self.next_pair {
                let (Some(named), Some(read_as)) = (
                    self.identifiers.as_slice().get(pair),
                    self.entries.as_slice().get(pair),
                ) else {
                    self.identifiers.clear();
                    self.entries.clear();
                    self.next_pair = None;
                    self.volume = None;
                    continue;
                };
                self.next_pair = pair.checked_add(1);
                match (named, read_as) {
                    (Named::ADirectory, ReadAs::Window { .. } | ReadAs::WhatEndsTheReading) => {}
                    (Named::AFile, ReadAs::WhatEndsTheReading) => return Ok(FoundInOrder::Ended),
                    (Named::AFile, ReadAs::Window { offset, length }) => {
                        let window = ObjectWindow {
                            offset: u64::from(*offset),
                            length: u64::from(*length),
                        };
                        if window.length == 0 || window.end() > object.length() {
                            return Ok(FoundInOrder::Ended);
                        }
                        return Ok(FoundInOrder::File(window));
                    }
                }
                continue;
            }
            let Some(volume) = self.volume else {
                let Some(volume) = self.volume_described_next(&mut sector, object)? else {
                    return Ok(FoundInOrder::Ended);
                };
                self.volume = Some(volume);
                continue;
            };
            if !read_sector(object, self.at, &mut sector)? {
                return Ok(FoundInOrder::Ended);
            }
            self.at = self.at.saturating_add(SECTOR);
            let has_room = match Fields::of(&sector).u16_at(0) {
                FILE_IDENTIFIER => self.add_the_identifiers_of(&sector, object)?,
                FILE_ENTRY => self.add_the_entries_of(&sector, volume, object)?,
                EXTENDED_FILE_ENTRY | TERMINATING | UNRECORDED => true,
                _ => {
                    self.next_pair = Some(0);
                    true
                }
            };
            if !has_room {
                return Ok(FoundInOrder::NoRoom);
            }
        }
    }

    fn volume_described_next(
        &mut self,
        sector: &mut [u8; SECTOR_BYTES],
        object: &Object<'_>,
    ) -> Result<Option<VolumeFields>, InputError> {
        let mut volume = VolumeFields::default();
        for expected in ORDER_THE_REFERENCE_READS {
            if !self.skip_to_a_recorded_sector(sector, object)?
                || Fields::of(sector).u16_at(0) != expected
            {
                return Ok(None);
            }
            self.at = self.at.saturating_add(SECTOR);
            let fields = Fields::of(sector);
            if expected == LOGICAL_VOLUME {
                volume.block_bytes = fields.u32_at(BLOCK_BYTES_AT);
            } else if expected == PARTITION {
                volume.partition_starts_at = fields.u32_at(PARTITION_START_AT);
                volume.partition_number = fields.u16_at(PARTITION_NUMBER_AT);
            }
        }
        if self.skip_to_a_recorded_sector(sector, object)?
            && Fields::of(sector).u16_at(0) == FILE_SET
        {
            self.at = self.at.saturating_add(SECTOR);
        }
        Ok(Some(volume))
    }

    fn skip_to_a_recorded_sector(
        &mut self,
        sector: &mut [u8; SECTOR_BYTES],
        object: &Object<'_>,
    ) -> Result<bool, InputError> {
        while read_sector(object, self.at, sector)? {
            if !is_unrecorded(sector) {
                return Ok(true);
            }
            self.at = self.at.saturating_add(SECTOR);
        }
        Ok(false)
    }

    fn add_the_identifiers_of(
        &mut self,
        sector: &[u8],
        object: &Object<'_>,
    ) -> Result<bool, InputError> {
        let mut left = sector;
        while Fields::of(left).u16_at(0) == FILE_IDENTIFIER && left.len() >= IDENTIFIER_BYTES {
            object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_DESCRIPTOR)?;
            let byte = |at: usize| left.get(at).copied().unwrap_or(0);
            let unpadded = IDENTIFIER_BYTES
                .saturating_add(usize::from(Fields::of(left).u16_at(WRITER_USE_LENGTH_AT)))
                .saturating_add(usize::from(byte(NAME_LENGTH_AT)));
            let Some(rest) = left.get(unpadded.next_multiple_of(4)..) else {
                break;
            };
            let named = if byte(CHARACTERISTICS_AT) & DIRECTORY == 0 {
                Named::AFile
            } else {
                Named::ADirectory
            };
            if !self.identifiers.pushed(named) {
                return Ok(false);
            }
            left = rest;
        }
        Ok(true)
    }

    fn add_the_entries_of(
        &mut self,
        sector: &[u8],
        volume: VolumeFields,
        object: &Object<'_>,
    ) -> Result<bool, InputError> {
        let mut left = sector;
        while Fields::of(left).u16_at(0) == FILE_ENTRY && left.len() >= ENTRY_BYTES {
            object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_DESCRIPTOR)?;
            let fields = Fields::of(left);
            let length_at = |at: usize| usize::try_from(fields.u32_at(at)).unwrap_or(usize::MAX);
            let descriptors_at = ENTRY_BYTES.saturating_add(length_at(ATTRIBUTES_LENGTH_AT));
            let end = descriptors_at.saturating_add(length_at(DESCRIPTORS_LENGTH_AT));
            let Some((entry, rest)) = left.split_at_checked(end) else {
                break;
            };
            let descriptors = entry.get(descriptors_at..).unwrap_or_default();
            if !self
                .entries
                .pushed(volume.window_of(fields.u16_at(FLAGS_AT), descriptors))
            {
                return Ok(false);
            }
            left = rest;
        }
        Ok(true)
    }
}

impl VolumeFields {
    const fn starts_at(self, block: u32) -> u32 {
        self.partition_starts_at
            .wrapping_mul(self.block_bytes)
            .wrapping_add(block.wrapping_mul(self.block_bytes))
    }

    fn window_of(self, flags: u16, descriptors: &[u8]) -> ReadAs {
        let fields = Fields::of(descriptors);
        let with_its_partition = |length_at: usize, place_at: usize| {
            if fields.u16_at(place_at.saturating_add(4)) == self.partition_number {
                ReadAs::Window {
                    offset: self
                        .starts_at(fields.u32_at(place_at))
                        .wrapping_add(self.partition_starts_at),
                    length: fields.u32_at(length_at),
                }
            } else {
                ReadAs::WhatEndsTheReading
            }
        };
        match (flags & 3, descriptors.len()) {
            (0, 8) => ReadAs::Window {
                offset: self.starts_at(fields.u32_at(4)),
                length: fields.u32_at(0),
            },
            (1, 16) => with_its_partition(0, 4),
            (2, 20) => with_its_partition(4, 12),
            _ => ReadAs::WhatEndsTheReading,
        }
    }
}

fn read_sector(
    object: &Object<'_>,
    at: u64,
    into: &mut [u8; SECTOR_BYTES],
) -> Result<bool, InputError> {
    if at
        .checked_add(SECTOR)
        .is_none_or(|end| end > object.length())
    {
        return Ok(false);
    }
    object.work().charge_within_the_budget(UNITS_FOR_A_SECTOR)?;
    object.read_at(at, into)?;
    Ok(true)
}
