use std::ops::Range;

use debar_platform::input::{InputError, ObjectBytes};

use crate::iso_9660::boot_catalog::BootCatalog;
use crate::iso_9660::directory_records::{DirectoryRecord, LONGEST_RECORD_READ, SHORTEST_RECORD};
use crate::iso_9660::reference_reading::{
    ImageTheReferenceReads, STANDARD_IDENTIFIER, root_record_of, sector_bytes_shown_by,
};
use crate::iso_9660::structures_used::{StructureRead, are_zeros};
use crate::iso_9660::volume::{
    BYTES_OF_A_BLOCK_AS_LONG_AS_A_SECTOR, SECTOR_DATA_BYTES, SYSTEM_AREA_SECTORS, Volume,
};
use crate::object::Object;
use crate::stated_twice::StatedTwice;

pub const DESCRIPTOR_BYTES: usize = 2048;
const DESCRIPTOR_AND_THE_NEXT_ONES_MARK_BYTES: u64 = 2454;
const MARK: &[u8] = b"\x01CD001";
const VERSION_AT: usize = 6;
const VERSION: u8 = 1;
const WHAT_IT_IS_BYTES: usize = 7;
const NAME_OF_THE_BOOT_SYSTEM: Range<usize> = 7..39;
const PLACE_OF_THE_BOOT_CATALOG: Range<usize> = 71..75;
const NUMBERS_AND_THE_ROOT: Range<usize> = 80..190;
const LEFT_TO_APPLICATIONS: Range<usize> = 883..1395;
const FIELDS_END_AT: usize = 1395;
const LETTERS_OF_THE_IDENTIFIER_THAT_SUFFICE: usize = 4;
const VOLUME_BLOCKS_AT: usize = 80;
const SHORT_FIELDS_STORED_TWICE_AT: [usize; 3] = [120, 124, 128];
const BLOCK_SIZE_AT: usize = 128;
const PATH_TABLE_SIZE_AT: usize = 132;
const FIELDS_THAT_AGREE_IN_A_DESCRIPTOR: usize = 3;
const MOST_DESCRIPTORS_BEFORE_THE_PRIMARY_ONE: u64 = 15;
const BOOT_RECORD: u8 = 0;
const PRIMARY: u8 = 1;
const TERMINATOR: u8 = 0xff;
const LAST_SECTOR_A_PARTITION_MAY_BE_DESCRIBED_IN: u64 = 100;
const SECTORS_A_SYSTEM_LOOKS_IN: std::ops::RangeInclusive<u64> = 16..=100;
const UDF_IDENTIFIERS: [&[u8]; 3] = [b"BEA01", b"NSR02", b"NSR03"];
const OTHER_RECOGNISED_IDENTIFIERS: [&[u8]; 3] = [b"TEA01", b"BOOT2", b"CDW02"];

pub enum Placement {
    At(Placed),
    NoPlaceHoldsItsRoot,
    ReadForAnEarlierMark,
    NoVolume,
}

#[derive(Debug, Clone)]
pub struct Placed {
    pub volume: Volume,
    pub first_descriptor: u64,
    pub first_session_before: Option<FirstSession>,
    pub another_reading_may_be_meant: bool,
    pub other_places: Vec<Self>,
    pub its_root_is_only_a_directory: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct FirstSession {
    pub first_descriptor: u64,
    pub is_read_for_a_mark_of_its_own: bool,
}

impl Placed {
    const fn alone(volume: Volume) -> Self {
        Self {
            volume,
            first_descriptor: SYSTEM_AREA_SECTORS,
            first_session_before: None,
            another_reading_may_be_meant: false,
            other_places: Vec::new(),
            its_root_is_only_a_directory: false,
        }
    }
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

    fn identifier(&self) -> &[u8] {
        self.0.get(1..6).unwrap_or_default()
    }

    pub fn belongs_to_a_udf_volume(&self) -> bool {
        UDF_IDENTIFIERS.contains(&self.identifier())
    }

    pub fn belongs_to_another_standard(&self) -> bool {
        self.belongs_to_a_udf_volume() || OTHER_RECOGNISED_IDENTIFIERS.contains(&self.identifier())
    }

    pub fn states_another_block_size_than(&self, volume: &Volume) -> bool {
        block_sizes_stated_by(&self.0).any(|size| size != volume.block_bytes)
    }

    pub fn volume_blocks(&self) -> u32 {
        if self.kind() == BOOT_RECORD {
            0
        } else {
            StatedTwice::at(&self.0, VOLUME_BLOCKS_AT).largest()
        }
    }

    pub fn structures_read(&self) -> impl Iterator<Item = StructureRead<'_>> {
        let (up_to_its_last_field, behind_it) = self.0.split_at(FIELDS_END_AT);
        let whole = (!are_zeros(behind_it)).then_some(&self.0[..]);
        std::iter::once(up_to_its_last_field)
            .chain(whole)
            .map(|stored| self.structure_read_in(stored))
    }

    fn structure_read_in<'s>(&self, stored: &'s [u8]) -> StructureRead<'s> {
        let stored = StructureRead::of(stored);
        let names_a_boot_catalog = BootCatalog::block_named_by(self).is_some();
        if names_a_boot_catalog || self.kind() == BOOT_RECORD {
            let mut structure = stored.using(0..WHAT_IT_IS_BYTES);
            if names_a_boot_catalog {
                structure.used(NAME_OF_THE_BOOT_SYSTEM);
                structure.used(PLACE_OF_THE_BOOT_CATALOG);
            }
            return structure;
        }
        if self.kind() == TERMINATOR && !self.leads_to_a_tree() {
            return stored.using(0..WHAT_IT_IS_BYTES);
        }
        stored
            .using(0..WHAT_IT_IS_BYTES)
            .using(NUMBERS_AND_THE_ROOT)
            .holding_a_field(LEFT_TO_APPLICATIONS)
    }

    pub fn leads_to_a_tree(&self) -> bool {
        let root = root_record_of(&self.0);
        root.fields_agree() && root.is_a_directory()
    }

    pub fn is_blank(&self) -> bool {
        self.0.iter().all(|byte| *byte == 0)
    }

    pub fn is_of_the_standard(&self) -> bool {
        self.identifier()
            .iter()
            .zip(STANDARD_IDENTIFIER)
            .filter(|(stored, expected)| stored == expected)
            .count()
            >= LETTERS_OF_THE_IDENTIFIER_THAT_SUFFICE
    }
}

fn descriptor_and_the_next_ones_mark(object: &Object<'_>, at: u64) -> Result<Vec<u8>, InputError> {
    let readable = object
        .length()
        .saturating_sub(at)
        .min(DESCRIPTOR_AND_THE_NEXT_ONES_MARK_BYTES);
    if readable == 0 {
        return Ok(Vec::new());
    }
    let mut stored = vec![0u8; usize::try_from(readable).unwrap_or(0)];
    object.read_at(at, &mut stored)?;
    Ok(stored)
}

pub fn placement_of(object: &Object<'_>, mark_at: u64) -> Result<Placement, InputError> {
    let stored = descriptor_and_the_next_ones_mark(object, mark_at)?;
    let sector_bytes = sector_bytes_shown_by(&stored).unwrap_or(SECTOR_DATA_BYTES);
    let root = root_record_of(&stored);
    let place = Place {
        object,
        mark_at,
        sector_bytes,
        block_sizes: block_sizes_to_try(&stored),
        root: &root,
    };
    let describes_a_volume = describes_a_volume(&stored);
    for evidence in [RootEvidence::StatesItsPlace, RootEvidence::IsADirectory] {
        if let Some(found) = place.volume_with_its_first_descriptor_at(Some(mark_at), evidence)? {
            return place.beside_the_other_places(Placed::at(&found));
        }
        if evidence == RootEvidence::IsADirectory
            && let Some(image) = ImageTheReferenceReads::at_the_mark(object, mark_at)?
            && image.a_record_stands_in_its_root(object)?
        {
            return place.beside_the_other_places(Placed::alone(image.volume));
        }
        if !describes_a_volume {
            continue;
        }
        if let Some(placement) = place.behind_other_descriptors(evidence)? {
            return place.named_where_its_root_is_none(placement);
        }
        let from_a_start = [
            place.where_the_object_starts(evidence)?,
            place.where_a_partition_starts(evidence)?,
        ];
        for placement in &from_a_start {
            if let Placement::At(placed) = placement
                && !placed.another_reading_may_be_meant
                && place.a_root_is_its_own_parent_in(&placed.volume)?
            {
                return place.beside_the_other_places(placed.clone());
            }
        }
        for placement in from_a_start {
            if matches!(placement, Placement::At(_)) {
                return place.named_where_its_root_is_none(placement);
            }
        }
    }
    if let Some(found) =
        place.volume_with_its_first_descriptor_at(Some(mark_at), RootEvidence::IsARecord)?
    {
        return Ok(Placement::At(Placed::at(&found)));
    }
    Ok(
        if describes_a_volume
            || is_followed_by_another_descriptor(&stored)
            || stands_where_a_system_looks(mark_at)
        {
            Placement::NoPlaceHoldsItsRoot
        } else {
            Placement::NoVolume
        },
    )
}

fn stands_where_a_system_looks(mark_at: u64) -> bool {
    mark_at.is_multiple_of(SECTOR_DATA_BYTES)
        && SECTORS_A_SYSTEM_LOOKS_IN.contains(&(mark_at / SECTOR_DATA_BYTES))
}

fn bears_the_mark(descriptor_and_the_next_ones_mark: &[u8]) -> bool {
    descriptor_and_the_next_ones_mark.starts_with(MARK)
        && sector_bytes_shown_by(descriptor_and_the_next_ones_mark).is_some()
}

fn describes_a_volume(descriptor: &[u8]) -> bool {
    let short_ones = SHORT_FIELDS_STORED_TWICE_AT
        .into_iter()
        .map(|at| StatedTwice::short_at(descriptor, at))
        .filter(|field| !field.is_said_to_be(0) && field.agrees());
    let long_ones = [VOLUME_BLOCKS_AT, PATH_TABLE_SIZE_AT]
        .into_iter()
        .map(|at| StatedTwice::at(descriptor, at))
        .filter(|field| !field.is_said_to_be(0) && field.agrees());
    short_ones.count().saturating_add(long_ones.count()) >= FIELDS_THAT_AGREE_IN_A_DESCRIPTOR
}

fn is_followed_by_another_descriptor(stored: &[u8]) -> bool {
    let is_versioned = |descriptor: &[u8]| descriptor.get(VERSION_AT) == Some(&VERSION);
    let next = sector_bytes_shown_by(stored)
        .and_then(|sector_bytes| usize::try_from(sector_bytes).ok())
        .and_then(|next_at| stored.get(next_at..));
    is_versioned(stored) && next.is_some_and(is_versioned)
}

fn block_sizes_stated_by(descriptor: &[u8]) -> impl Iterator<Item = u32> {
    StatedTwice::short_at(descriptor, BLOCK_SIZE_AT)
        .each()
        .filter(|size| *size != 0)
        .map(u32::from)
}

fn block_sizes_to_try(descriptor: &[u8]) -> Vec<u32> {
    let mut sizes: Vec<u32> = block_sizes_stated_by(descriptor).collect();
    if !sizes.contains(&BYTES_OF_A_BLOCK_AS_LONG_AS_A_SECTOR) {
        sizes.push(BYTES_OF_A_BLOCK_AS_LONG_AS_A_SECTOR);
    }
    sizes
}

struct FirstDescriptors {
    lead_to_the_mark: bool,
    bear_a_mark_of_their_own: bool,
}

struct Place<'p, 'o> {
    object: &'p Object<'o>,
    mark_at: u64,
    sector_bytes: u64,
    block_sizes: Vec<u32>,
    root: &'p DirectoryRecord<'p>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RootEvidence {
    IsARecord,
    IsADirectory,
    StatesItsPlace,
}

struct VolumeFound {
    volume: Volume,
    another_block_size_may_be_meant: bool,
}

impl Placed {
    fn at(found: &VolumeFound) -> Self {
        Self {
            another_reading_may_be_meant: found.another_block_size_may_be_meant,
            ..Self::alone(found.volume)
        }
    }
}

impl Place<'_, '_> {
    fn behind_other_descriptors(
        &self,
        evidence: RootEvidence,
    ) -> Result<Option<Placement>, InputError> {
        for before in 1..=MOST_DESCRIPTORS_BEFORE_THE_PRIMARY_ONE {
            let first_at = self.first_descriptor_after(before);
            let Some(found) = self.volume_with_its_first_descriptor_at(first_at, evidence)? else {
                continue;
            };
            return match self.beside_the_first_descriptors_of(&found)? {
                Placement::At(placed) => self.beside_the_other_places(placed),
                Placement::ReadForAnEarlierMark
                | Placement::NoPlaceHoldsItsRoot
                | Placement::NoVolume => self
                    .where_the_object_starts(RootEvidence::IsADirectory)
                    .map(|placement| match placement {
                        Placement::At(placed) => Placement::At(placed),
                        Placement::ReadForAnEarlierMark
                        | Placement::NoPlaceHoldsItsRoot
                        | Placement::NoVolume => Placement::ReadForAnEarlierMark,
                    }),
            }
            .map(Some);
        }
        Ok(None)
    }

    fn volume_with_its_first_descriptor_at(
        &self,
        at: Option<u64>,
        wanted: RootEvidence,
    ) -> Result<Option<VolumeFound>, InputError> {
        let Some(at) = at else {
            return Ok(None);
        };
        let mut best: Option<(RootEvidence, Volume)> = None;
        let mut sizes_that_lead_to_a_root = 0u32;
        for (nth, block_bytes) in self.block_sizes.iter().copied().enumerate() {
            let Some(volume) =
                Volume::starting_before(at, self.sector_bytes, block_bytes, self.object)
            else {
                continue;
            };
            let Some(evidence) = self.evidence_of_a_root_in(&volume)? else {
                continue;
            };
            if evidence > RootEvidence::IsARecord || nth == 0 {
                sizes_that_lead_to_a_root = sizes_that_lead_to_a_root.saturating_add(1);
            }
            if best.is_none_or(|(held, _)| evidence > held) {
                best = Some((evidence, volume));
            }
        }
        Ok(best
            .filter(|(evidence, _)| *evidence >= wanted)
            .map(|(_, volume)| VolumeFound {
                volume,
                another_block_size_may_be_meant: sizes_that_lead_to_a_root > 1,
            }))
    }

    fn evidence_of_a_root_in(&self, volume: &Volume) -> Result<Option<RootEvidence>, InputError> {
        let attribute_blocks = self.root.extended_attribute_blocks();
        let mut strongest = None;
        for block in self.root.extent().each() {
            let evidence = evidence_of_a_directory(self.object, volume, block, attribute_blocks)?;
            strongest = strongest.max(evidence);
        }
        Ok(strongest)
    }

    fn named_where_its_root_is_none(&self, placement: Placement) -> Result<Placement, InputError> {
        let Placement::At(placed) = placement else {
            return Ok(placement);
        };
        let another_reading_may_be_meant = placed.another_reading_may_be_meant
            || !self.a_root_is_its_own_parent_in(&placed.volume)?;
        Ok(Placement::At(Placed {
            another_reading_may_be_meant,
            ..placed
        }))
    }

    fn a_root_is_its_own_parent_in(&self, volume: &Volume) -> Result<bool, InputError> {
        let mut stored = [0u8; 2 * LONGEST_RECORD_READ];
        for block in self.root.extent().each() {
            let first =
                u64::from(block).saturating_add(u64::from(self.root.extended_attribute_blocks()));
            let there =
                volume.read_what_is_there(volume.address_of(first), &mut stored, self.object)?;
            let length = DirectoryRecord::at_the_start_of(there).length();
            let parent = DirectoryRecord::at_the_start_of(there.get(length..).unwrap_or_default());
            if parent.names_its_parent() && parent.extent().is_said_to_be(block) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn first_descriptors_of(&self, volume: &Volume) -> Result<FirstDescriptors, InputError> {
        let mut first = FirstDescriptors {
            lead_to_the_mark: true,
            bear_a_mark_of_their_own: false,
        };
        for sector in SYSTEM_AREA_SECTORS.. {
            let at = volume.sector_at(sector);
            if at >= self.mark_at {
                break;
            }
            let descriptor = Descriptor::read(self.object, volume, sector)?;
            if descriptor
                .as_ref()
                .is_some_and(Descriptor::belongs_to_another_standard)
            {
                continue;
            }
            if !descriptor.is_some_and(|descriptor| descriptor.is_of_the_standard()) {
                first.lead_to_the_mark = false;
                break;
            }
            let stored = descriptor_and_the_next_ones_mark(self.object, at)?;
            first.bear_a_mark_of_their_own |= bears_the_mark(&stored);
        }
        Ok(first)
    }

    fn beside_the_first_descriptors_of(
        &self,
        found: &VolumeFound,
    ) -> Result<Placement, InputError> {
        let volume = found.volume;
        let first = self.first_descriptors_of(&volume)?;
        let mark_sector = self
            .mark_at
            .saturating_sub(volume.starts_at)
            .checked_div(volume.sector_bytes)
            .unwrap_or(SYSTEM_AREA_SECTORS);
        Ok(
            match (first.lead_to_the_mark, first.bear_a_mark_of_their_own) {
                (true, true) => Placement::ReadForAnEarlierMark,
                (true, false) => Placement::At(Placed::at(found)),
                (false, _) => Placement::At(Placed {
                    first_descriptor: mark_sector,
                    first_session_before: Some(FirstSession {
                        first_descriptor: SYSTEM_AREA_SECTORS,
                        is_read_for_a_mark_of_its_own: first.bear_a_mark_of_their_own,
                    }),
                    ..Placed::at(found)
                }),
            },
        )
    }

    fn beside_the_other_places(&self, mut placed: Placed) -> Result<Placement, InputError> {
        if self.mark_at.checked_rem(self.sector_bytes) == Some(0) {
            let evidence = self.evidence_asked_for_where_the_object_starts()?;
            let first_at = self.sector_bytes.checked_mul(SYSTEM_AREA_SECTORS);
            self.add_another_place(&mut placed, first_at, evidence)?;
        }
        for before in 0..=MOST_DESCRIPTORS_BEFORE_THE_PRIMARY_ONE {
            let first_at = self.first_descriptor_after(before);
            self.add_another_place(&mut placed, first_at, RootEvidence::StatesItsPlace)?;
        }
        for first_at in self.descriptors_behind_the_first_ones()? {
            self.add_another_place(&mut placed, Some(first_at), RootEvidence::StatesItsPlace)?;
        }
        let read_last = self.volumes_that_start_before_the_object()?;
        placed.other_places.splice(0..0, read_last);
        Ok(Placement::At(placed))
    }

    fn volumes_that_start_before_the_object(&self) -> Result<Vec<Placed>, InputError> {
        let mut found = Vec::new();
        if self.sector_bytes != SECTOR_DATA_BYTES || !self.mark_at.is_multiple_of(SECTOR_DATA_BYTES)
        {
            return Ok(found);
        }
        let whole = Volume::of_the_whole_object_in_sectors_of_data(self.object);
        let mut set_starts_in = None;
        for sector in 0..SYSTEM_AREA_SECTORS {
            let Some(descriptor) = Descriptor::read(self.object, &whole, sector)?
                .filter(Descriptor::is_of_the_standard)
            else {
                set_starts_in = None;
                continue;
            };
            let first = *set_starts_in.get_or_insert(sector);
            if descriptor.kind() != PRIMARY {
                continue;
            }
            let root = root_record_of(&descriptor.0);
            let of_the_set = Place {
                object: self.object,
                mark_at: whole.sector_at(sector),
                sector_bytes: SECTOR_DATA_BYTES,
                block_sizes: block_sizes_to_try(&descriptor.0),
                root: &root,
            };
            let sectors_before = SYSTEM_AREA_SECTORS.saturating_sub(first);
            let placed = of_the_set.volume_that_starts_before_the_object(sectors_before)?;
            let is_read_already = |placed: &Placed| {
                found
                    .last()
                    .is_some_and(|last: &Placed| last.volume == placed.volume)
            };
            found.extend(placed.filter(|placed| !is_read_already(placed)));
        }
        Ok(found)
    }

    fn volume_that_starts_before_the_object(
        &self,
        sectors: u64,
    ) -> Result<Option<Placed>, InputError> {
        for block_bytes in self.block_sizes.iter().copied() {
            let volume = Volume {
                sectors_before_the_object: sectors,
                block_bytes,
                ..Volume::of_the_whole_object_in_sectors_of_data(self.object)
            };
            if self.evidence_of_a_root_in(&volume)? == Some(RootEvidence::StatesItsPlace) {
                return Ok(Some(Placed::alone(volume)));
            }
        }
        Ok(None)
    }

    fn add_another_place(
        &self,
        placed: &mut Placed,
        first_descriptor_at: Option<u64>,
        evidence: RootEvidence,
    ) -> Result<(), InputError> {
        let is_known = |starts_at: u64| {
            std::iter::once(&*placed)
                .chain(&placed.other_places)
                .any(|known| {
                    known.volume.starts_at == starts_at
                        && known.volume.sectors_before_the_object == 0
                })
        };
        let starts_at = first_descriptor_at
            .and_then(|at| at.checked_sub(self.sector_bytes.checked_mul(SYSTEM_AREA_SECTORS)?));
        if starts_at.is_none_or(is_known) {
            return Ok(());
        }
        if let Some(found) =
            self.volume_with_its_first_descriptor_at(first_descriptor_at, evidence)?
            && let Placement::At(other) = self.beside_the_first_descriptors_of(&found)?
        {
            placed.other_places.push(Placed {
                its_root_is_only_a_directory: !self.a_root_is_its_own_parent_in(&found.volume)?,
                ..other
            });
        }
        Ok(())
    }

    fn first_descriptor_after(&self, others: u64) -> Option<u64> {
        self.mark_at
            .checked_sub(others.saturating_mul(self.sector_bytes))
    }

    fn evidence_asked_for_where_the_object_starts(&self) -> Result<RootEvidence, InputError> {
        let first_at = self.sector_bytes.saturating_mul(SYSTEM_AREA_SECTORS);
        let a_system_reads_an_earlier_one =
            bears_the_mark(&descriptor_and_the_next_ones_mark(self.object, first_at)?);
        Ok(if a_system_reads_an_earlier_one {
            RootEvidence::StatesItsPlace
        } else {
            RootEvidence::IsADirectory
        })
    }

    fn where_the_object_starts(&self, evidence: RootEvidence) -> Result<Placement, InputError> {
        let first_at = self.sector_bytes.checked_mul(SYSTEM_AREA_SECTORS);
        if self.mark_at.checked_rem(self.sector_bytes) != Some(0) {
            return Ok(Placement::NoPlaceHoldsItsRoot);
        }
        self.volume_with_its_first_descriptor_at(first_at, evidence)?
            .map_or(Ok(Placement::NoPlaceHoldsItsRoot), |found| {
                self.beside_the_first_descriptors_of(&found)
            })
    }
}

impl Place<'_, '_> {
    fn where_a_partition_starts(&self, evidence: RootEvidence) -> Result<Placement, InputError> {
        for first_at in self.descriptors_behind_the_first_ones()? {
            if let Some(found) =
                self.volume_with_its_first_descriptor_at(Some(first_at), evidence)?
            {
                return self.beside_the_first_descriptors_of(&found);
            }
        }
        Ok(Placement::NoPlaceHoldsItsRoot)
    }

    fn descriptors_behind_the_first_ones(&self) -> Result<Vec<u64>, InputError> {
        let whole = Volume {
            starts_at: 0,
            sectors_before_the_object: 0,
            sector_bytes: self.sector_bytes,
            block_bytes: BYTES_OF_A_BLOCK_AS_LONG_AS_A_SECTOR,
            object_length: self.object.length(),
        };
        let mut behind = Vec::new();
        let mut the_first_ones_ended = false;
        for sector in SYSTEM_AREA_SECTORS..=LAST_SECTOR_A_PARTITION_MAY_BE_DESCRIBED_IN {
            let at = whole.sector_at(sector);
            let is_before_the_mark =
                at < self.mark_at && self.mark_at.checked_rem(self.sector_bytes) == Some(0);
            let Some(descriptor) =
                Descriptor::read(self.object, &whole, sector)?.filter(|descriptor| {
                    is_before_the_mark
                        && (sector > SYSTEM_AREA_SECTORS || descriptor.is_of_the_standard())
                })
            else {
                break;
            };
            if the_first_ones_ended && descriptor.is_of_the_standard() {
                behind.push(at);
            }
            the_first_ones_ended |=
                descriptor.is_of_the_standard() && descriptor.kind() == TERMINATOR;
        }
        Ok(behind)
    }
}

pub fn a_volume_of_its_own_starts_at(
    object: &Object<'_>,
    volume: &Volume,
    first_descriptor: u64,
    sector: u64,
) -> Result<bool, InputError> {
    let mark_at = volume.sector_at(sector);
    let stored = descriptor_and_the_next_ones_mark(object, mark_at)?;
    if !bears_the_mark(&stored) {
        return Ok(false);
    }
    let root = root_record_of(&stored);
    let place = Place {
        object,
        mark_at,
        sector_bytes: volume.sector_bytes,
        block_sizes: vec![volume.block_bytes],
        root: &root,
    };
    let of_its_own = volume.that_starts_in_its_sector(sector.saturating_sub(first_descriptor));
    Ok(of_its_own != *volume
        && place.evidence_of_a_root_in(&of_its_own)? == Some(RootEvidence::StatesItsPlace)
        && !place.a_root_is_its_own_parent_in(volume)?)
}

pub fn begins_as_a_directory(
    object: &Object<'_>,
    volume: &Volume,
    block: u32,
    extended_attribute_blocks: u8,
) -> Result<bool, InputError> {
    evidence_of_a_directory(object, volume, block, extended_attribute_blocks)
        .map(|evidence| evidence >= Some(RootEvidence::IsADirectory))
}

fn evidence_of_a_directory(
    object: &Object<'_>,
    volume: &Volume,
    block: u32,
    extended_attribute_blocks: u8,
) -> Result<Option<RootEvidence>, InputError> {
    let first_block = u64::from(block).saturating_add(u64::from(extended_attribute_blocks));
    let at = volume.place_of(volume.address_of(first_block));
    let mut stored = [0u8; SHORTEST_RECORD];
    let end = at.checked_add(u64::try_from(SHORTEST_RECORD).unwrap_or(u64::MAX));
    if first_block == 0 || end.is_none_or(|end| end > object.length()) {
        return Ok(None);
    }
    object.read_at(at, &mut stored)?;
    let itself = DirectoryRecord::at_the_start_of(&stored);
    Ok(
        if itself.names_itself() && itself.extent().is_said_to_be(block) {
            Some(RootEvidence::StatesItsPlace)
        } else if itself.names_itself() && itself.is_a_directory() && itself.fields_agree() {
            Some(RootEvidence::IsADirectory)
        } else {
            let has_room_for_its_name = itself.length() >= SHORTEST_RECORD
                && itself.length() >= itself.length_up_to_its_name();
            (has_room_for_its_name && itself.name_length() > 0).then_some(RootEvidence::IsARecord)
        },
    )
}
