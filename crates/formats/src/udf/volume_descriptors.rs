use debar_platform::input::InputError;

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
const SEQUENCE_NUMBER_AT: usize = 16;
const NEXT_SEQUENCE_AT: usize = 20;
const PARTITION_NUMBER_AT: usize = 22;
const PARTITION_START_AT: usize = 188;
const VOLUME_NAME: std::ops::Range<usize> = 84..212;
const VOLUME_NAME_BYTES: usize = 128;
const BLOCK_BYTES_AT: usize = 212;
const FILE_SETS_AT: usize = 248;
const MAPS_LENGTH_AT: usize = 264;
const MAPS_AT: usize = 440;
const MAPS_FROM_THE_DESCRIPTOR: u64 = 440;
const UNITS_FOR_A_DESCRIPTOR: u64 = 16;
const UNITS_FOR_ONE_COMPARED: u64 = 2;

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
    written_as: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeDescribed {
    pub block_bytes: u64,
    pub file_sets: AllocationDescriptor,
    pub descriptor_at: u64,
    pub maps_length: usize,
    name: [u8; VOLUME_NAME_BYTES],
    written_as: u32,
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
                if tag.is(ANCHOR) && tag.is_sound() && u64::from(tag.location) == sector {
                    found.standing = AnchorStanding::Sound;
                    found.add_those_of(&anchor, sector_bytes);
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
        let mut next = Some((stored.first_sector, stored.length));
        while let Some((first_sector, length)) = next.take() {
            let start = u64::from(first_sector).saturating_mul(stored.sector_bytes);
            let end = start.saturating_add(u64::from(length));
            next = sequence.read_descriptors(start..end, &mut already_read, volume, object)?;
        }
        Ok(sequence)
    }

    fn read_descriptors(
        &mut self,
        sectors: std::ops::Range<u64>,
        already_read: &mut StretchesRead,
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<Option<(u32, u32)>, InputError> {
        let sector = &mut vec![0u8; usize::try_from(self.sector_bytes).unwrap_or(DESCRIPTOR_BYTES)];
        let mut at = sectors.start;
        while at < sectors.end {
            match already_read.next_in(at, at.saturating_add(self.sector_bytes)) {
                NextToRead::Stretch { .. } => {}
                NextToRead::Nothing => return Ok(None),
                NextToRead::NoRoomToNoteIt => {
                    self.standing = SequenceStanding::NoRoom;
                    return Ok(None);
                }
            }
            if !volume.read_at_the_address(at, sector, object)? {
                self.something_was_damaged();
                return Ok(None);
            }
            object.work().charge_within_the_budget(
                UNITS_FOR_A_DESCRIPTOR.saturating_add(units_to_check(sector.len())),
            )?;
            if is_unrecorded(sector) {
                return Ok(None);
            }
            let described = self.partitions.len().saturating_add(self.volumes.len());
            object.work().charge_within_the_budget(
                u64::try_from(described)
                    .unwrap_or(u64::MAX)
                    .saturating_mul(UNITS_FOR_ONE_COMPARED),
            )?;
            let tag = Tag::of(sector);
            if !tag.is_sound() {
                self.something_was_damaged();
            }
            let fields = Fields::of(sector);
            match tag.identifier {
                TERMINATING if tag.standing != Standing::NoTag => return Ok(None),
                SEQUENCE_GOES_ON => {
                    return Ok(Some((
                        fields.u32_at(NEXT_SEQUENCE_AT.saturating_add(4)),
                        fields.u32_at(NEXT_SEQUENCE_AT),
                    )));
                }
                PARTITION => self.add_a_partition(PartitionDescribed {
                    number: fields.u16_at(PARTITION_NUMBER_AT),
                    starts_at_sector: fields.u32_at(PARTITION_START_AT),
                    written_as: fields.u32_at(SEQUENCE_NUMBER_AT),
                }),
                LOGICAL_VOLUME => self.add_a_volume(sector, at),
                _ => {}
            }
            at = at.saturating_add(self.sector_bytes);
        }
        Ok(None)
    }

    fn something_was_damaged(&mut self) {
        if self.standing == SequenceStanding::Read {
            self.standing = SequenceStanding::SomethingWasDamaged;
        }
    }

    fn add_a_partition(&mut self, partition: PartitionDescribed) {
        let mut before = None;
        self.partitions.for_each_mut(|other| {
            if other.number == partition.number {
                if other.written_as <= partition.written_as {
                    *other = partition;
                }
                before = Some(());
            }
        });
        if before.is_none() && !self.partitions.pushed(partition) {
            self.standing = SequenceStanding::NoRoom;
        }
    }

    fn add_a_volume(&mut self, stored: &[u8], descriptor_at: u64) {
        let fields = Fields::of(stored);
        let maps_length = usize::try_from(fields.u32_at(MAPS_LENGTH_AT)).unwrap_or(usize::MAX);
        let block_bytes = u64::from(fields.u32_at(BLOCK_BYTES_AT));
        if !block_bytes.is_power_of_two()
            || !(SMALLEST_BLOCK_BYTES..=LARGEST_BLOCK_BYTES).contains(&block_bytes)
            || maps_length > stored.len().saturating_sub(MAPS_AT)
        {
            self.something_was_damaged();
            return;
        }
        let mut name = [0u8; VOLUME_NAME_BYTES];
        if let Some(found) = stored.get(VOLUME_NAME) {
            name.copy_from_slice(found);
        }
        let volume = VolumeDescribed {
            block_bytes,
            file_sets: AllocationDescriptor::long_at(stored, FILE_SETS_AT),
            descriptor_at,
            maps_length,
            name,
            written_as: fields.u32_at(SEQUENCE_NUMBER_AT),
        };
        let mut before = None;
        self.volumes.for_each_mut(|other| {
            if other.name == volume.name {
                if other.written_as <= volume.written_as {
                    *other = volume;
                }
                before = Some(());
            }
        });
        if before.is_none() && !self.volumes.pushed(volume) {
            self.standing = SequenceStanding::NoRoom;
        }
    }
}

impl VolumeDescribed {
    pub const fn maps_at(&self) -> u64 {
        self.descriptor_at.saturating_add(MAPS_FROM_THE_DESCRIPTOR)
    }
}
