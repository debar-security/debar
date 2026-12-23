use debar_platform::input::InputError;
use sha2::{Digest as _, Sha256};

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::iso_9660::stretches_read::{NextToRead, StretchesRead};
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, SYSTEM_AREA_SECTORS, Volume};
use crate::little_endian::Fields;
use crate::object::Object;
use crate::udf::descriptor_tags::{
    ANCHOR, LOGICAL_VOLUME, PARTITION, SEQUENCE_GOES_ON, Standing, TERMINATING, Tag, is_unrecorded,
    units_to_check,
};
use crate::udf::file_entries::AllocationDescriptor;

pub const LARGEST_BLOCK_BYTES: u64 = 32_768;
const SMALLEST_BLOCK_BYTES: u64 = 512;
const SECTOR_SIZES: [u64; 7] = [2048, 512, 4096, 1024, 8192, 16_384, 32_768];
const ANCHOR_SECTOR: u64 = 256;
const ANCHOR_SECTOR_OF_AN_OPEN_DISC: u64 = 512;
const SECTORS_AN_END_MAY_BE_SHORT_OF_THE_LAST_ANCHOR: [u64; 5] = [0, 1, 2, 150, 152];
const DESCRIPTOR_BYTES: usize = 512;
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
const UNITS_FOR_A_DESCRIPTOR: u64 = 16;
const UNITS_FOR_ONE_COMPARED: u64 = 2;
const UNITS_FOR_ONE_TOLD_APART: u64 = 32;
const BYTES_TOLD_APART_FOR_A_UNIT: usize = 2;

pub struct Sequence {
    pub sector_bytes: u64,
    pub partitions: ChargedList<PartitionDescribed>,
    pub volumes: ChargedList<VolumeDescribed>,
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
            for sector in from_the_start.chain(from_the_end) {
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
                } else if tag.is(ANCHOR) {
                    found.one_belongs_elsewhere |= !SECTOR_SIZES.into_iter().any(|size| {
                        address
                            .checked_div(size)
                            .is_some_and(|sector| tag.belongs_at(sector))
                    });
                }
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
            }
        }
        Ok(found)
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
        object: &Object<'_>,
    ) -> Result<Self, InputError> {
        let mut sequence = Self {
            sector_bytes: stored.sector_bytes,
            partitions: ChargedList::within(memory),
            volumes: ChargedList::within(memory),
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
            let fields = Fields::of(sector);
            match tag.identifier {
                TERMINATING if tag.standing != Standing::NoTag => return Ok(()),
                SEQUENCE_GOES_ON => self.note_the_room(goes_on_at.pushed((
                    fields.u32_at(NEXT_SEQUENCE_AT.saturating_add(4)),
                    fields.u32_at(NEXT_SEQUENCE_AT),
                ))),
                PARTITION => self.add_a_partition(PartitionDescribed {
                    number: fields.u16_at(PARTITION_NUMBER_AT),
                    starts_at_sector: fields.u32_at(PARTITION_START_AT),
                }),
                LOGICAL_VOLUME => self.add_a_volume(sector, at, object)?,
                _ => {}
            }
            at = at.saturating_add(self.sector_bytes);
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
