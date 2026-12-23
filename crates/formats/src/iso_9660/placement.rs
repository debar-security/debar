use debar_platform::input::{InputError, ObjectBytes};

use crate::iso_9660::directory_records::{DirectoryRecord, SHORTEST_RECORD, StoredTwice};
use crate::iso_9660::reference_reading::{root_record_of, sector_bytes_shown_by};
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, SYSTEM_AREA_SECTORS, Volume};
use crate::little_endian::Fields;
use crate::object::Object;

pub const DESCRIPTOR_BYTES: usize = 2048;
const DESCRIPTOR_AND_THE_NEXT_ONES_MARK_BYTES: u64 = 2454;
const PRIMARY: u8 = 1;
const VERSION_AT: usize = 6;
const VERSION: u8 = 1;
const STANDARD_IDENTIFIER: &[u8] = b"CD001";
const LETTERS_OF_THE_IDENTIFIER_THAT_SUFFICE: usize = 4;
const VOLUME_BLOCKS_AT: usize = 80;
const SHORT_FIELDS_STORED_TWICE_AT: [usize; 3] = [120, 124, 128];
const BLOCK_SIZE_AT: usize = 128;
const PATH_TABLE_SIZE_AT: usize = 132;
const FIELDS_THAT_AGREE_IN_A_DESCRIPTOR: usize = 3;
const MOST_DESCRIPTORS_BEFORE_THE_PRIMARY_ONE: u64 = 15;

pub enum Placement {
    At(Placed),
    NoPlaceHoldsItsRoot,
    ReadForAnEarlierMark,
    NoVolume,
}

pub struct Placed {
    pub volume: Volume,
    pub first_descriptor: u64,
    pub first_session_before: Option<u64>,
}

pub struct Descriptor(pub [u8; DESCRIPTOR_BYTES]);

impl Descriptor {
    pub fn read(
        object: &Object<'_>,
        volume: &Volume,
        sector: u64,
    ) -> Result<Option<Self>, InputError> {
        let at = volume.sector_at(sector);
        if at.saturating_add(SECTOR_DATA_BYTES) > object.length() {
            return Ok(None);
        }
        let mut bytes = [0u8; DESCRIPTOR_BYTES];
        object.read_at(at, &mut bytes)?;
        Ok(Some(Self(bytes)))
    }

    pub fn kind(&self) -> u8 {
        self.0.first().copied().unwrap_or(0)
    }

    pub fn identifier(&self) -> &[u8] {
        self.0.get(1..6).unwrap_or_default()
    }

    pub fn is_of_the_standard(&self) -> bool {
        self.identifier()
            .iter()
            .zip(STANDARD_IDENTIFIER)
            .filter(|(stored, expected)| stored == expected)
            .count()
            >= LETTERS_OF_THE_IDENTIFIER_THAT_SUFFICE
    }

    fn is_primary(&self) -> bool {
        self.is_of_the_standard() && self.kind() == PRIMARY
    }
}

pub fn placement_of(object: &Object<'_>, mark_at: u64) -> Result<Placement, InputError> {
    let readable = object
        .length()
        .saturating_sub(mark_at)
        .min(DESCRIPTOR_AND_THE_NEXT_ONES_MARK_BYTES);
    let mut stored = vec![0u8; usize::try_from(readable).unwrap_or(0)];
    object.read_at(mark_at, &mut stored)?;
    let sector_bytes = sector_bytes_shown_by(&stored).unwrap_or(SECTOR_DATA_BYTES);
    let root = root_record_of(&stored);
    let place = Place {
        object,
        mark_at,
        sector_bytes,
        block_sizes: block_sizes_of(&stored),
        root: &root,
    };
    if let Some(volume) = place.volume_with_its_first_descriptor_at(Some(mark_at))? {
        return Ok(Placement::At(Placed {
            volume,
            first_descriptor: SYSTEM_AREA_SECTORS,
            first_session_before: None,
        }));
    }
    if !describes_a_volume(&stored) {
        return Ok(if is_followed_by_another_descriptor(&stored) {
            Placement::NoPlaceHoldsItsRoot
        } else {
            Placement::NoVolume
        });
    }
    for before in 1..=MOST_DESCRIPTORS_BEFORE_THE_PRIMARY_ONE {
        let first_at = mark_at.checked_sub(before.saturating_mul(sector_bytes));
        let Some(volume) = place.volume_with_its_first_descriptor_at(first_at)? else {
            continue;
        };
        return Ok(
            match place.primary_descriptor_leading_to_the_mark_in(&volume)? {
                LeadingToTheMark::APrimaryOne => Placement::ReadForAnEarlierMark,
                LeadingToTheMark::NoPrimaryOne | LeadingToTheMark::Nothing => {
                    Placement::At(Placed {
                        volume,
                        first_descriptor: SYSTEM_AREA_SECTORS,
                        first_session_before: None,
                    })
                }
            },
        );
    }
    place.in_a_session_after_the_first()
}

fn describes_a_volume(descriptor: &[u8]) -> bool {
    let short_fields = Fields::of(descriptor);
    let short_ones = SHORT_FIELDS_STORED_TWICE_AT.iter().filter(|at| {
        let little_endian = short_fields.u16_at(**at);
        little_endian != 0
            && little_endian == short_fields.u16_at(at.saturating_add(2)).swap_bytes()
    });
    let long_ones = [VOLUME_BLOCKS_AT, PATH_TABLE_SIZE_AT]
        .into_iter()
        .map(|at| StoredTwice::at(descriptor, at))
        .filter(|field| field.little_endian != 0 && field.agrees());
    short_ones.count().saturating_add(long_ones.count()) >= FIELDS_THAT_AGREE_IN_A_DESCRIPTOR
}

fn is_followed_by_another_descriptor(stored: &[u8]) -> bool {
    let is_versioned = |descriptor: &[u8]| descriptor.get(VERSION_AT) == Some(&VERSION);
    let next = sector_bytes_shown_by(stored)
        .and_then(|sector_bytes| usize::try_from(sector_bytes).ok())
        .and_then(|next_at| stored.get(next_at..));
    is_versioned(stored) && next.is_some_and(is_versioned)
}

fn block_sizes_of(descriptor: &[u8]) -> [u32; 3] {
    let fields = Fields::of(descriptor);
    [
        u32::from(fields.u16_at(BLOCK_SIZE_AT)),
        u32::from(fields.u16_at(BLOCK_SIZE_AT.saturating_add(2)).swap_bytes()),
        2048,
    ]
}

enum LeadingToTheMark {
    APrimaryOne,
    NoPrimaryOne,
    Nothing,
}

struct Place<'p, 'o> {
    object: &'p Object<'o>,
    mark_at: u64,
    sector_bytes: u64,
    block_sizes: [u32; 3],
    root: &'p DirectoryRecord<'p>,
}

impl Place<'_, '_> {
    fn volume_with_its_first_descriptor_at(
        &self,
        at: Option<u64>,
    ) -> Result<Option<Volume>, InputError> {
        let Some(at) = at else {
            return Ok(None);
        };
        for block_bytes in self.block_sizes.into_iter().filter(|size| *size > 0) {
            let Some(volume) =
                Volume::starting_before(at, self.sector_bytes, block_bytes, self.object)
            else {
                continue;
            };
            let extent = self.root.extent();
            for block in [extent.little_endian, extent.big_endian] {
                if begins_as_a_directory(
                    self.object,
                    &volume,
                    block,
                    self.root.extended_attribute_blocks(),
                )? {
                    return Ok(Some(volume));
                }
            }
        }
        Ok(None)
    }

    fn primary_descriptor_leading_to_the_mark_in(
        &self,
        volume: &Volume,
    ) -> Result<LeadingToTheMark, InputError> {
        let mut found = LeadingToTheMark::NoPrimaryOne;
        for sector in SYSTEM_AREA_SECTORS.. {
            if volume.sector_at(sector) >= self.mark_at {
                break;
            }
            match Descriptor::read(self.object, volume, sector)? {
                Some(descriptor) if descriptor.is_primary() => {
                    found = LeadingToTheMark::APrimaryOne;
                }
                Some(descriptor) if descriptor.is_of_the_standard() => {}
                Some(_) | None => return Ok(LeadingToTheMark::Nothing),
            }
        }
        Ok(found)
    }

    fn in_a_session_after_the_first(&self) -> Result<Placement, InputError> {
        let first_at = self.sector_bytes.checked_mul(SYSTEM_AREA_SECTORS);
        let mark_sector = self.mark_at.checked_div(self.sector_bytes).unwrap_or(0);
        if self.mark_at.checked_rem(self.sector_bytes) != Some(0) {
            return Ok(Placement::NoPlaceHoldsItsRoot);
        }
        let Some(volume) = self.volume_with_its_first_descriptor_at(first_at)? else {
            return Ok(Placement::NoPlaceHoldsItsRoot);
        };
        Ok(
            match self.primary_descriptor_leading_to_the_mark_in(&volume)? {
                LeadingToTheMark::APrimaryOne => Placement::ReadForAnEarlierMark,
                LeadingToTheMark::NoPrimaryOne | LeadingToTheMark::Nothing => {
                    Placement::At(Placed {
                        volume,
                        first_descriptor: mark_sector,
                        first_session_before: Some(SYSTEM_AREA_SECTORS),
                    })
                }
            },
        )
    }
}

pub fn begins_as_a_directory(
    object: &Object<'_>,
    volume: &Volume,
    block: u32,
    extended_attribute_blocks: u8,
) -> Result<bool, InputError> {
    let first_block = u64::from(block).saturating_add(u64::from(extended_attribute_blocks));
    let at = volume.place_of(volume.address_of(first_block));
    let mut stored = [0u8; SHORTEST_RECORD];
    let end = at.checked_add(u64::try_from(SHORTEST_RECORD).unwrap_or(u64::MAX));
    if first_block == 0 || end.is_none_or(|end| end > object.length()) {
        return Ok(false);
    }
    object.read_at(at, &mut stored)?;
    let itself = DirectoryRecord::at_the_start_of(&stored);
    Ok(itself.names_itself() && itself.extent().is_said_to_be(block))
}
