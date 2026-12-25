use std::ops::Range;

use debar_platform::input::InputError;
use sha2::{Digest as _, Sha256};

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::iso_9660::stretches_read::{NextToRead, StretchesRead};
use crate::iso_9660::structures_used::{StructureRead, StructuresUsed};
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, SYSTEM_AREA_SECTORS, Volume};
use crate::little_endian::Fields;
use crate::object::Object;
use crate::udf::descriptor_tags::{
    ANCHOR, IMPLEMENTATION_USE_VOLUME, INTEGRITY, LOGICAL_VOLUME, PARTITION, PRIMARY_VOLUME,
    SEQUENCE_GOES_ON, Standing, TAG_BYTES, TERMINATING, Tag, UNALLOCATED_SPACE, is_unrecorded,
    units_to_check,
};
use crate::udf::extents::is_one_byte_repeated;
use crate::udf::file_entries::{AllocationDescriptor, Place};

pub const LARGEST_BLOCK_BYTES: u64 = 32_768;
const SMALLEST_BLOCK_BYTES: u64 = 512;
const SECTOR_SIZES: [u64; 7] = [2048, 512, 4096, 1024, 8192, 16_384, 32_768];
const ANCHOR_SECTOR: u64 = 256;
const ANCHOR_SECTOR_OF_AN_OPEN_DISC: u64 = 512;
const SECTORS_AN_END_MAY_BE_SHORT_OF_THE_LAST_ANCHOR: [u64; 5] = [0, 1, 2, 150, 152];
const DESCRIPTOR_BYTES: usize = 512;
const PARTITION_WRITER_USE: Range<usize> = 228..356;
const LOGICAL_VOLUME_WRITER_USE: Range<usize> = 304..432;
const WRITER_USE_OF_A_DESCRIPTOR_FOR_IT: Range<usize> = 52..512;
const MAIN_SEQUENCE_AT: usize = 16;
const RESERVE_SEQUENCE_AT: usize = 24;
const NEXT_SEQUENCE_AT: usize = 20;
const PARTITION_NUMBER_AT: usize = 22;
const PARTITION_START_AT: usize = 188;
const BLOCK_BYTES_AT: usize = 212;
const FILE_SETS_AT: usize = 248;
const MAPS_LENGTH_AT: usize = 264;
const MAPS_AT: usize = 440;
const MAPS_FROM_THE_DESCRIPTOR: u64 = 440;
const INTEGRITY_AT: usize = 432;
const NEXT_INTEGRITY_AT: usize = 28;
const INTEGRITY_PARTITIONS_AT: usize = 72;
const INTEGRITY_WRITER_USE_LENGTH_AT: usize = 76;
const INTEGRITY_FIXED_BYTES: usize = 80;
const FREE_STRETCHES_AT: usize = 20;
const FREE_STRETCHES_FIXED_BYTES: usize = 24;
const PLACE_BYTES: usize = 8;
const ANCHOR_BYTES: usize = 32;
const SPACE_TABLES_AT: [usize; 4] = [56, 64, 80, 88];
const UNITS_FOR_A_DESCRIPTOR: u64 = 16;
const SECTOR_OF_AN_IMAGE: usize = 2048;
const UNITS_FOR_A_SECTOR_LOOKED_AT: u64 = 64;
const UNITS_FOR_ONE_COMPARED: u64 = 2;
const UNITS_FOR_ONE_TOLD_APART: u64 = 32;
const BYTES_TOLD_APART_FOR_A_UNIT: usize = 2;

pub struct Sequence {
    pub sector_bytes: u64,
    pub partitions: ChargedList<PartitionDescribed>,
    pub volumes: ChargedList<VolumeDescribed>,
    pub space_tables: ChargedList<SpaceTableStated>,
    integrity_read: StretchesRead,
    pub standing: SequenceStanding,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceStanding {
    Read,
    SomethingWasDamaged,
    NoRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionDescribed {
    pub number: u16,
    pub starts_at_sector: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpaceTableStated {
    pub of_the_partition_at_sector: u32,
    pub block: u32,
    pub length: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeDescribed {
    pub block_bytes: u64,
    pub file_sets: AllocationDescriptor,
    pub descriptor_at: u64,
    pub maps_length: usize,
    maps: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatedByASequence {
    pub sector_bytes: u64,
    pub of_the_partitions: [u8; 32],
    pub of_the_file_sets: [u8; 32],
    pub of_the_maps: [u8; 32],
}

impl StatedByASequence {
    pub fn states_two_things_otherwise_than(&self, other: &Self) -> bool {
        let stated_otherwise = [
            self.of_the_partitions != other.of_the_partitions,
            self.of_the_file_sets != other.of_the_file_sets,
            self.of_the_maps != other.of_the_maps,
        ];
        self.sector_bytes == other.sector_bytes
            && stated_otherwise.into_iter().filter(|is| *is).count() > 1
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredSequence {
    pub sector_bytes: u64,
    pub first_sector: u32,
    pub length: u32,
}

pub struct SequencesFound {
    pub sequences: ChargedList<StoredSequence>,
    pub standing: AnchorStanding,
    pub one_belongs_elsewhere: bool,
    pub had_room: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorStanding {
    Sound,
    OnlyDamagedOnes,
    None,
}

impl SequencesFound {
    pub fn of(
        volume: &Volume,
        session_starts_at_sector: u64,
        memory: &BoundedMemory,
        used: &StructuresUsed,
        object: &Object<'_>,
    ) -> Result<Self, InputError> {
        let mut found = Self {
            sequences: ChargedList::within(memory),
            standing: AnchorStanding::None,
            one_belongs_elsewhere: false,
            had_room: true,
        };
        let of_the_session = session_starts_at_sector
            .saturating_sub(SYSTEM_AREA_SECTORS)
            .saturating_mul(SECTOR_DATA_BYTES);
        let last_filled = last_that_is_not_blank(volume, object)?;
        for sector_bytes in SECTOR_SIZES {
            let last = volume
                .addresses_in_the_object()
                .checked_div(sector_bytes)
                .unwrap_or(0)
                .saturating_sub(1);
            let in_the_session = of_the_session.checked_div(sector_bytes).unwrap_or(0);
            let from_the_start = [ANCHOR_SECTOR, ANCHOR_SECTOR_OF_AN_OPEN_DISC]
                .into_iter()
                .flat_map(|sector| [sector, in_the_session.saturating_add(sector)]);
            let from_the_end = SECTORS_AN_END_MAY_BE_SHORT_OF_THE_LAST_ANCHOR
                .into_iter()
                .filter_map(|short| last.checked_sub(short))
                .flat_map(|sector| [Some(sector), sector.checked_sub(ANCHOR_SECTOR)])
                .flatten();
            let mut last_sound = None;
            let before_what_is_blank = last_filled.into_iter().flat_map(|address| {
                let first = address.checked_div(sector_bytes).unwrap_or(0);
                let held = SECTOR_DATA_BYTES.checked_div(sector_bytes).unwrap_or(0);
                first..first.saturating_add(held.max(1))
            });
            for sector in from_the_start
                .chain(from_the_end)
                .chain(before_what_is_blank)
            {
                let mut anchor = [0u8; DESCRIPTOR_BYTES];
                let address = sector.saturating_mul(sector_bytes);
                if !volume.read_at_the_address(address, &mut anchor, object)? {
                    continue;
                }
                object
                    .work()
                    .charge_within_the_budget(units_to_check(DESCRIPTOR_BYTES))?;
                let tag = Tag::of(&anchor);
                if tag.is(ANCHOR) && tag.belongs_at(sector) {
                    found.standing = AnchorStanding::Sound;
                    found.add_those_of(&anchor, sector_bytes);
                    used.read(anchor_read(&anchor), address, volume, object)?;
                    last_sound = last_sound.max(Some(sector));
                } else if tag.is(ANCHOR) {
                    found.one_belongs_elsewhere |= !SECTOR_SIZES.into_iter().any(|size| {
                        address
                            .checked_div(size)
                            .is_some_and(|sector| tag.belongs_at(sector))
                    });
                }
            }
            if let Some(sector) = last_sound {
                found.read_those_before(sector, sector_bytes, volume, used, object)?;
            }
        }
        if found.standing == AnchorStanding::None {
            let mut anchor = [0u8; DESCRIPTOR_BYTES];
            let address = ANCHOR_SECTOR.saturating_mul(SECTOR_DATA_BYTES);
            if volume.read_at_the_address(address, &mut anchor, object)?
                && Tag::of(&anchor).identifier == ANCHOR
            {
                found.standing = AnchorStanding::OnlyDamagedOnes;
                found.add_those_of(&anchor, SECTOR_DATA_BYTES);
                used.read(anchor_read(&anchor), address, volume, object)?;
            }
        }
        Ok(found)
    }

    fn read_those_before(
        &mut self,
        last: u64,
        sector_bytes: u64,
        volume: &Volume,
        used: &StructuresUsed,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        for sector in (0..last).rev() {
            let mut anchor = [0u8; DESCRIPTOR_BYTES];
            let address = sector.saturating_mul(sector_bytes);
            object
                .work()
                .charge_within_the_budget(units_to_check(DESCRIPTOR_BYTES))?;
            let is_there = volume.read_at_the_address(address, &mut anchor, object)?;
            let tag = Tag::of(&anchor);
            if !is_there || !tag.is(ANCHOR) || !tag.belongs_at(sector) {
                break;
            }
            object.work().charge_within_the_budget(
                UNITS_FOR_ONE_COMPARED
                    .saturating_mul(u64::try_from(self.sequences.len()).unwrap_or(u64::MAX)),
            )?;
            self.add_those_of(&anchor, sector_bytes);
            used.read(anchor_read(&anchor), address, volume, object)?;
        }
        Ok(())
    }

    fn add_those_of(&mut self, anchor: &[u8], sector_bytes: u64) {
        let fields = Fields::of(anchor);
        for at in [MAIN_SEQUENCE_AT, RESERVE_SEQUENCE_AT] {
            let sequence = StoredSequence {
                sector_bytes,
                first_sector: fields.u32_at(at.saturating_add(4)),
                length: fields.u32_at(at),
            };
            if sequence.length > 0 && !self.sequences.as_slice().contains(&sequence) {
                self.had_room &= self.sequences.pushed(sequence);
            }
        }
    }
}

impl Sequence {
    pub fn read(
        stored: StoredSequence,
        volume: &Volume,
        memory: &BoundedMemory,
        used: &StructuresUsed,
        object: &Object<'_>,
    ) -> Result<Self, InputError> {
        let mut sequence = Self {
            sector_bytes: stored.sector_bytes,
            partitions: ChargedList::within(memory),
            volumes: ChargedList::within(memory),
            space_tables: ChargedList::within(memory),
            integrity_read: StretchesRead::within(memory),
            standing: SequenceStanding::Read,
        };
        let mut already_read = StretchesRead::within(memory);
        let mut goes_on_at = ChargedList::within(memory);
        let mut next = Some((stored.first_sector, stored.length));
        while let Some((first_sector, length)) = next {
            let start = u64::from(first_sector).saturating_mul(stored.sector_bytes);
            let sectors = start..start.saturating_add(u64::from(length));
            sequence.read_descriptors(
                sectors,
                &mut goes_on_at,
                &mut already_read,
                volume,
                used,
                object,
            )?;
            next = goes_on_at.pop();
        }
        sequence
            .partitions
            .sort_by_key(|partition| (partition.number, partition.starts_at_sector));
        Ok(sequence)
    }

    pub fn stated(&self, object: &Object<'_>) -> Result<StatedByASequence, InputError> {
        let things = self.partitions.len().saturating_add(self.volumes.len());
        object.work().charge_within_the_budget(
            u64::try_from(things)
                .unwrap_or(u64::MAX)
                .saturating_mul(UNITS_FOR_ONE_TOLD_APART),
        )?;
        let mut of_the_partitions = Sha256::new();
        for partition in self.partitions.as_slice() {
            of_the_partitions.update(partition.number.to_le_bytes());
            of_the_partitions.update(partition.starts_at_sector.to_le_bytes());
        }
        let mut of_the_file_sets = Sha256::new();
        let mut of_the_maps = Sha256::new();
        for volume in self.volumes.as_slice() {
            of_the_file_sets.update(volume.file_sets.place.key().to_le_bytes());
            of_the_maps.update(volume.block_bytes.to_le_bytes());
            of_the_maps.update(volume.maps);
        }
        Ok(StatedByASequence {
            sector_bytes: self.sector_bytes,
            of_the_partitions: of_the_partitions.finalize().into(),
            of_the_file_sets: of_the_file_sets.finalize().into(),
            of_the_maps: of_the_maps.finalize().into(),
        })
    }

    pub fn partitions_numbered(&self, number: u16) -> &[PartitionDescribed] {
        let partitions = self.partitions.as_slice();
        let from = partitions.partition_point(|partition| partition.number < number);
        let to = partitions.partition_point(|partition| partition.number <= number);
        partitions.get(from..to).unwrap_or_default()
    }

    fn read_descriptors(
        &mut self,
        sectors: std::ops::Range<u64>,
        goes_on_at: &mut ChargedList<(u32, u32)>,
        already_read: &mut StretchesRead,
        volume: &Volume,
        used: &StructuresUsed,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let sector = &mut vec![0u8; usize::try_from(self.sector_bytes).unwrap_or(DESCRIPTOR_BYTES)];
        let mut at = sectors.start;
        while at < sectors.end {
            match already_read.next_in(at, at.saturating_add(self.sector_bytes)) {
                NextToRead::Stretch { .. } => {}
                NextToRead::Nothing => return Ok(()),
                NextToRead::NoRoomToNoteIt => {
                    self.standing = SequenceStanding::NoRoom;
                    return Ok(());
                }
            }
            if !volume.read_at_the_address(at, sector, object)? {
                self.something_was_damaged();
                return Ok(());
            }
            object.work().charge_within_the_budget(
                UNITS_FOR_A_DESCRIPTOR
                    .saturating_add(units_to_check(sector.len()))
                    .saturating_add(units_to_compare(self.partitions.len())),
            )?;
            if is_unrecorded(sector) {
                return Ok(());
            }
            let tag = Tag::of(sector);
            if !tag.belongs_at(at.checked_div(self.sector_bytes).unwrap_or(0)) {
                self.something_was_damaged();
            }
            used.read(descriptor_read(tag, sector), at, volume, object)?;
            let fields = Fields::of(sector);
            match tag.identifier {
                TERMINATING if tag.standing != Standing::NoTag => return Ok(()),
                SEQUENCE_GOES_ON => self.note_the_room(goes_on_at.pushed((
                    fields.u32_at(NEXT_SEQUENCE_AT.saturating_add(4)),
                    fields.u32_at(NEXT_SEQUENCE_AT),
                ))),
                PARTITION => {
                    let starts_at_sector = fields.u32_at(PARTITION_START_AT);
                    self.add_a_partition(PartitionDescribed {
                        number: fields.u16_at(PARTITION_NUMBER_AT),
                        starts_at_sector,
                    });
                    self.add_the_space_tables(starts_at_sector, &fields, object)?;
                }
                LOGICAL_VOLUME => {
                    self.add_a_volume(sector, at, object)?;
                    let first = fields.u32_at(INTEGRITY_AT.saturating_add(4));
                    let length = fields.u32_at(INTEGRITY_AT);
                    self.note_the_integrity_kept_at((first, length), volume, used, object)?;
                }
                _ => {}
            }
            at = at.saturating_add(self.sector_bytes);
        }
        Ok(())
    }

    fn add_the_space_tables(
        &mut self,
        starts_at_sector: u32,
        fields: &Fields<'_>,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        for at in SPACE_TABLES_AT {
            let AllocationDescriptor { length, place, .. } = AllocationDescriptor::of(
                fields.u32_at(at),
                Place {
                    block: fields.u32_at(at.saturating_add(4)),
                    partition: 0,
                },
            );
            let table = SpaceTableStated {
                of_the_partition_at_sector: starts_at_sector,
                block: place.block,
                length,
            };
            if length == 0 {
                continue;
            }
            object.work().charge_within_the_budget(
                UNITS_FOR_ONE_COMPARED
                    .saturating_mul(u64::try_from(self.space_tables.len()).unwrap_or(u64::MAX)),
            )?;
            if !self.space_tables.as_slice().contains(&table) {
                let there_was_room = self.space_tables.pushed(table);
                self.note_the_room(there_was_room);
            }
        }
        Ok(())
    }

    fn note_the_integrity_kept_at(
        &mut self,
        first: (u32, u32),
        volume: &Volume,
        used: &StructuresUsed,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let mut sector = vec![0u8; usize::try_from(self.sector_bytes).unwrap_or(DESCRIPTOR_BYTES)];
        let mut next = Some(first);
        while let Some((first_sector, length)) = next.take() {
            let start = u64::from(first_sector).saturating_mul(self.sector_bytes);
            let NextToRead::Stretch { start: mut at, end } = self
                .integrity_read
                .next_in(start, start.saturating_add(u64::from(length)))
            else {
                return Ok(());
            };
            while at < end {
                object.work().charge_within_the_budget(
                    UNITS_FOR_A_DESCRIPTOR.saturating_add(units_to_check(sector.len())),
                )?;
                if !volume.read_at_the_address(at, &mut sector, object)? {
                    return Ok(());
                }
                let tag = Tag::of(&sector);
                if tag.is(INTEGRITY) {
                    used.read(descriptor_read(tag, &sector), at, volume, object)?;
                    let fields = Fields::of(&sector);
                    let more = fields.u32_at(NEXT_INTEGRITY_AT);
                    if more > 0 {
                        next = Some((fields.u32_at(NEXT_INTEGRITY_AT.saturating_add(4)), more));
                    }
                } else if tag.is(TERMINATING) {
                    used.read(descriptor_read(tag, &sector), at, volume, object)?;
                } else if !is_unrecorded(&sector) {
                    break;
                }
                at = at.saturating_add(self.sector_bytes);
            }
        }
        Ok(())
    }

    const fn note_the_room(&mut self, there_was_some: bool) {
        if !there_was_some {
            self.standing = SequenceStanding::NoRoom;
        }
    }

    fn something_was_damaged(&mut self) {
        if self.standing == SequenceStanding::Read {
            self.standing = SequenceStanding::SomethingWasDamaged;
        }
    }

    fn add_a_partition(&mut self, partition: PartitionDescribed) {
        if !self.partitions.as_slice().contains(&partition) {
            let there_was_room = self.partitions.pushed(partition);
            self.note_the_room(there_was_room);
        }
    }

    fn add_a_volume(
        &mut self,
        stored: &[u8],
        descriptor_at: u64,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let fields = Fields::of(stored);
        let maps_length = usize::try_from(fields.u32_at(MAPS_LENGTH_AT)).unwrap_or(usize::MAX);
        let block_bytes = u64::from(fields.u32_at(BLOCK_BYTES_AT));
        if !block_bytes.is_power_of_two()
            || !(SMALLEST_BLOCK_BYTES..=LARGEST_BLOCK_BYTES).contains(&block_bytes)
            || maps_length > stored.len().saturating_sub(MAPS_AT)
        {
            self.something_was_damaged();
            return Ok(());
        }
        if block_bytes != self.sector_bytes {
            self.something_was_damaged();
        }
        let maps = stored
            .get(MAPS_AT..MAPS_AT.saturating_add(maps_length))
            .unwrap_or_default();
        object.work().charge_within_the_budget(
            u64::try_from(maps.len().div_ceil(BYTES_TOLD_APART_FOR_A_UNIT)).unwrap_or(u64::MAX),
        )?;
        let there_was_room = self.volumes.pushed(VolumeDescribed {
            block_bytes,
            file_sets: AllocationDescriptor::long_at(stored, FILE_SETS_AT),
            descriptor_at,
            maps_length,
            maps: Sha256::digest(maps).into(),
        });
        self.note_the_room(there_was_room);
        Ok(())
    }
}

fn last_that_is_not_blank(volume: &Volume, object: &Object<'_>) -> Result<Option<u64>, InputError> {
    let mut sector = [0u8; SECTOR_OF_AN_IMAGE];
    let mut end = volume
        .addresses_in_the_object()
        .checked_div(SECTOR_DATA_BYTES)
        .unwrap_or(0);
    while let Some(last) = end.checked_sub(1) {
        object
            .work()
            .charge_within_the_budget(UNITS_FOR_A_SECTOR_LOOKED_AT)?;
        let address = last.saturating_mul(SECTOR_DATA_BYTES);
        if !volume.read_at_the_address(address, &mut sector, object)? {
            return Ok(None);
        }
        if !is_one_byte_repeated(&sector) {
            return Ok(Some(address));
        }
        end = last;
    }
    Ok(None)
}

fn anchor_read(anchor: &[u8]) -> StructureRead<'_> {
    StructureRead::of(anchor.get(..ANCHOR_BYTES).unwrap_or_default()).using(0..ANCHOR_BYTES)
}

fn descriptor_read(tag: Tag, sector: &[u8]) -> StructureRead<'_> {
    let fields = Fields::of(sector);
    let length_at = |at: usize| usize::try_from(fields.u32_at(at)).unwrap_or(usize::MAX);
    let places_counted_at = |at: usize| length_at(at).saturating_mul(PLACE_BYTES);
    let as_far_as = |end: usize| {
        StructureRead::of(sector.get(..end.min(sector.len())).unwrap_or_default())
            .using(0..TAG_BYTES)
    };
    let field = |at: usize, bytes: usize| at..at.saturating_add(bytes);
    let is_a_tag = tag.standing != Standing::NoTag;
    match tag.identifier {
        PARTITION => SPACE_TABLES_AT.iter().fold(
            as_far_as(DESCRIPTOR_BYTES)
                .using(field(PARTITION_NUMBER_AT, 2))
                .using(field(PARTITION_START_AT, 4))
                .holding_a_field(PARTITION_WRITER_USE),
            |read, at| read.using(field(*at, PLACE_BYTES)),
        ),
        SEQUENCE_GOES_ON => as_far_as(DESCRIPTOR_BYTES).using(field(NEXT_SEQUENCE_AT, PLACE_BYTES)),
        LOGICAL_VOLUME => {
            let end = MAPS_AT.saturating_add(length_at(MAPS_LENGTH_AT));
            as_far_as(end)
                .using(field(BLOCK_BYTES_AT, 4))
                .using(FILE_SETS_AT..MAPS_LENGTH_AT.saturating_add(4))
                .using(INTEGRITY_AT..end)
                .holding_a_field(LOGICAL_VOLUME_WRITER_USE)
        }
        PRIMARY_VOLUME if is_a_tag => as_far_as(DESCRIPTOR_BYTES),
        IMPLEMENTATION_USE_VOLUME if is_a_tag => {
            as_far_as(DESCRIPTOR_BYTES).holding_a_field(WRITER_USE_OF_A_DESCRIPTOR_FOR_IT)
        }
        UNALLOCATED_SPACE if is_a_tag => as_far_as(
            FREE_STRETCHES_FIXED_BYTES.saturating_add(places_counted_at(FREE_STRETCHES_AT)),
        )
        .using(field(FREE_STRETCHES_AT, 4)),
        INTEGRITY if is_a_tag => {
            let writer_use_at = INTEGRITY_FIXED_BYTES
                .saturating_add(places_counted_at(INTEGRITY_PARTITIONS_AT))
                .min(sector.len());
            let end = writer_use_at
                .saturating_add(length_at(INTEGRITY_WRITER_USE_LENGTH_AT))
                .min(sector.len());
            as_far_as(end)
                .using(field(NEXT_INTEGRITY_AT, PLACE_BYTES))
                .using(INTEGRITY_PARTITIONS_AT..INTEGRITY_FIXED_BYTES)
                .holding_a_field(INTEGRITY_FIXED_BYTES..writer_use_at)
                .holding_a_field(writer_use_at..end)
        }
        TERMINATING if is_a_tag => as_far_as(TAG_BYTES),
        _ => StructureRead::of(&[]),
    }
}

fn units_to_compare(partitions: usize) -> u64 {
    u64::try_from(partitions)
        .unwrap_or(u64::MAX)
        .saturating_mul(UNITS_FOR_ONE_COMPARED)
}

impl VolumeDescribed {
    pub const fn maps_at(&self) -> u64 {
        self.descriptor_at.saturating_add(MAPS_FROM_THE_DESCRIPTOR)
    }
}

#[cfg(test)]
mod tests {
    use super::StatedByASequence;

    #[test]
    fn only_sequences_of_one_sector_size_contradict_each_other() {
        let of_the_first = StatedByASequence {
            sector_bytes: 2_048,
            of_the_partitions: [0; 32],
            of_the_file_sets: [0; 32],
            of_the_maps: [0; 32],
        };
        let of_the_same_sectors = StatedByASequence {
            of_the_partitions: [1; 32],
            of_the_maps: [1; 32],
            ..of_the_first
        };
        let of_other_sectors = StatedByASequence {
            sector_bytes: 512,
            ..of_the_same_sectors
        };

        assert!(of_the_same_sectors.states_two_things_otherwise_than(&of_the_first));
        assert!(!of_other_sectors.states_two_things_otherwise_than(&of_the_first));
    }
}
