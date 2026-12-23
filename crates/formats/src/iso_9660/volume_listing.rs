use std::collections::VecDeque;

use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::iso_9660::boot_catalog::BootCatalog;
use crate::iso_9660::directory_records::{DirectoryRecord, SHORTEST_RECORD};
use crate::iso_9660::files_listed::{FilesListed, Listed};
use crate::iso_9660::path_tables::PathTable;
use crate::iso_9660::placement::{Descriptor, Placed, begins_as_a_directory};
use crate::iso_9660::reference_reading::root_record_of;
use crate::iso_9660::sector_records::{FoundWhere, NextRecord, RecordsInASector, SECTOR_BYTES};
use crate::iso_9660::stretches_read::{NextToRead, StretchesRead};
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, SYSTEM_AREA_SECTORS, Volume};
use crate::object::Object;
use crate::strided_bytes::{BetweenThePieces, Run, RunsInOrder, Strided};
use crate::udf::extents::{Extents, RunsOfExtents};
use crate::udf::recognition::{MarksOfTheStandard, is_marked_as_a_udf_image};
use crate::udf::volume_descriptors::AnchorStanding;
use crate::udf::volume_listing::UdfListing;

const BOOT_RECORD: u8 = 0;
const PRIMARY: u8 = 1;
const SUPPLEMENTARY: u8 = 2;
const UDF_IDENTIFIERS: [&[u8]; 3] = [b"BEA01", b"NSR02", b"NSR03"];
const OTHER_RECOGNISED_IDENTIFIERS: [&[u8]; 3] = [b"TEA01", b"BOOT2", b"CDW02"];
const RECORDS_OF_A_DIRECTORY_ITSELF: u32 = 2;
const UNITS_FOR_A_RECORD: u64 = 40;
const UNITS_FOR_A_SECTOR: u64 = 16;
const UNITS_FOR_A_BYTE_SEARCHED: u64 = 2;

pub struct VolumeListing {
    volume: Volume,
    steps_left: ChargedList<StepLeft>,
    boot_catalogs: ChargedList<u32>,
    directory: Option<DirectoryBeingRead>,
    directories_read: StretchesRead,
    path_tables_read: StretchesRead,
    files: FilesListed,
    found: VecDeque<FileFound>,
    going_on: Option<ChargedList<Strided>>,
    memory: BoundedMemory,
    left: LeftUnread,
    udf: UdfBeside,
}

enum UdfBeside {
    NotLookedFor {
        session_starts_at_sector: u64,
        its_marks_stand: bool,
    },
    NotThere,
    BeingRead(Box<UdfListing>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LeftUnread {
    pub something_was_damaged: bool,
    pub something_is_not_built: bool,
    pub for_want_of_room: bool,
}

impl LeftUnread {
    const fn and(self, other: Self) -> Self {
        Self {
            something_was_damaged: self.something_was_damaged || other.something_was_damaged,
            something_is_not_built: self.something_is_not_built || other.something_is_not_built,
            for_want_of_room: self.for_want_of_room || other.for_want_of_room,
        }
    }
}

pub enum FileFound {
    InOneRun(Strided),
    InRuns(ChargedList<Strided>),
    OfAUdfVolume { extents: Extents, volume: Volume },
}

impl RunsInOrder for FileFound {
    fn each_run(&self, each: &mut dyn FnMut(Run)) {
        match self {
            Self::InOneRun(run) => each(Run::Stored(*run)),
            Self::InRuns(runs) => runs.as_slice().each_run(each),
            Self::OfAUdfVolume { extents, volume } => {
                RunsOfExtents { extents, volume }.each_run(each);
            }
        }
    }
}

enum StepLeft {
    Descriptors { from_sector: u64 },
    PathTable(PathTable),
    Directory(Stretch),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stretch {
    address: u64,
    length: u64,
}

struct DirectoryBeingRead {
    whole: Stretch,
    records_seen: u32,
    stretch: Option<(u64, u64)>,
    sector: Option<RecordsInASector>,
}

#[derive(Debug, Clone, Copy)]
struct Reading {
    block: u32,
    attribute_blocks: u8,
    stretch: Stretch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Missing {
    IsDamage,
    IsExpected,
}

impl VolumeListing {
    pub fn of(
        placed: &Placed,
        files: FilesListed,
        memory: &BoundedMemory,
        object: &Object<'_>,
    ) -> Result<Self, InputError> {
        let mut listing = Self::with_no_steps(placed.volume, files, memory);
        if let Some(from_sector) = placed.first_session_before {
            listing.add(StepLeft::Descriptors { from_sector });
            while listing.next_file(object)?.is_some() {}
            if let UdfBeside::BeingRead(udf) =
                std::mem::replace(&mut listing.udf, UdfBeside::NotThere)
            {
                listing.left.for_want_of_room |= udf.left_unread().for_want_of_room;
                listing.files = udf.files_listed();
            }
            listing.left = LeftUnread {
                for_want_of_room: listing.left.for_want_of_room,
                ..LeftUnread::default()
            };
        }
        listing.add(StepLeft::Descriptors {
            from_sector: placed.first_descriptor,
        });
        Ok(listing)
    }

    pub fn of_what_stands_beside_a_lost_volume(
        files: FilesListed,
        memory: &BoundedMemory,
        object: &Object<'_>,
    ) -> Result<Self, InputError> {
        let volume = Volume {
            starts_at: 0,
            sector_bytes: SECTOR_DATA_BYTES,
            block_bytes: 2048,
            object_length: object.length(),
        };
        let marks = MarksOfTheStandard::in_the_first_structures_of(object)?;
        let mut listing = Self::with_no_steps(volume, files, memory);
        listing.udf = UdfBeside::NotLookedFor {
            session_starts_at_sector: SYSTEM_AREA_SECTORS,
            its_marks_stand: marks == MarksOfTheStandard::Stand,
        };
        listing.look_for_a_udf_volume(object)?;
        listing.left.something_was_damaged = matches!(listing.udf, UdfBeside::BeingRead(_));
        Ok(listing)
    }

    fn with_no_steps(volume: Volume, files: FilesListed, memory: &BoundedMemory) -> Self {
        Self {
            volume,
            steps_left: ChargedList::within(memory),
            boot_catalogs: ChargedList::within(memory),
            directory: None,
            directories_read: StretchesRead::within(memory),
            path_tables_read: StretchesRead::within(memory),
            files,
            found: VecDeque::new(),
            going_on: None,
            memory: memory.clone(),
            left: LeftUnread::default(),
            udf: UdfBeside::NotThere,
        }
    }

    pub fn left_unread(&self) -> LeftUnread {
        match &self.udf {
            UdfBeside::NotLookedFor { .. } | UdfBeside::NotThere => self.left,
            UdfBeside::BeingRead(udf) => self.left.and(udf.left_unread()),
        }
    }

    pub fn next_file(&mut self, object: &Object<'_>) -> Result<Option<FileFound>, InputError> {
        loop {
            if let Some(found) = self.found.pop_front() {
                return Ok(Some(found));
            }
            if self.left.for_want_of_room {
                return Ok(None);
            }
            if self.directory.is_some() {
                self.read_on_in_the_directory(object)?;
                continue;
            }
            match self.steps_left.pop() {
                Some(StepLeft::Descriptors { from_sector }) => {
                    self.read_descriptors(from_sector, object)?;
                }
                Some(StepLeft::PathTable(table)) => self.read_a_path_table(table, object)?,
                Some(StepLeft::Directory(whole)) => {
                    self.directory = Some(DirectoryBeingRead {
                        whole,
                        records_seen: 0,
                        stretch: None,
                        sector: None,
                    });
                }
                None => match self.boot_catalogs.pop() {
                    Some(block) => self.read_a_boot_catalog(block, object)?,
                    None => return self.next_file_of_the_udf_volume(object),
                },
            }
        }
    }

    fn next_file_of_the_udf_volume(
        &mut self,
        object: &Object<'_>,
    ) -> Result<Option<FileFound>, InputError> {
        self.look_for_a_udf_volume(object)?;
        let UdfBeside::BeingRead(udf) = &mut self.udf else {
            return Ok(None);
        };
        Ok(udf
            .next_file(object)?
            .map(|extents| FileFound::OfAUdfVolume {
                extents,
                volume: self.volume,
            }))
    }

    fn look_for_a_udf_volume(&mut self, object: &Object<'_>) -> Result<(), InputError> {
        let UdfBeside::NotLookedFor {
            session_starts_at_sector,
            its_marks_stand,
        } = self.udf
        else {
            return Ok(());
        };
        self.udf = UdfBeside::NotThere;
        if session_starts_at_sector == SYSTEM_AREA_SECTORS
            && self.volume.starts_at == 0
            && is_marked_as_a_udf_image(object)?
        {
            return Ok(());
        }
        let files = std::mem::replace(&mut self.files, FilesListed::within(&self.memory));
        let udf = UdfListing::of(
            self.volume,
            session_starts_at_sector,
            files,
            &self.memory,
            object,
        )?;
        if its_marks_stand || udf.anchor() == AnchorStanding::Sound {
            self.udf = UdfBeside::BeingRead(Box::new(udf));
        } else {
            self.files = udf.files_listed();
        }
        Ok(())
    }

    fn add(&mut self, step: StepLeft) {
        self.left.for_want_of_room |= !self.steps_left.pushed(step);
    }

    fn read_descriptors(
        &mut self,
        from_sector: u64,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let udf_beside = |its_marks_stand| UdfBeside::NotLookedFor {
            session_starts_at_sector: from_sector,
            its_marks_stand,
        };
        self.udf = udf_beside(false);
        for sector in from_sector.. {
            let Some(descriptor) = Descriptor::read(object, &self.volume, sector)? else {
                self.left.something_was_damaged |= sector == from_sector;
                break;
            };
            if !descriptor.is_of_the_standard() {
                if UDF_IDENTIFIERS.contains(&descriptor.identifier()) {
                    self.udf = udf_beside(true);
                } else if !OTHER_RECOGNISED_IDENTIFIERS.contains(&descriptor.identifier()) {
                    break;
                }
                continue;
            }
            if let Some(block) = BootCatalog::block_named_by(&descriptor) {
                self.left.for_want_of_room |= !self.boot_catalogs.pushed(block);
                continue;
            }
            match descriptor.kind() {
                BOOT_RECORD => {}
                PRIMARY | SUPPLEMENTARY => self.read_the_trees_of(&descriptor, object)?,
                3..=u8::MAX => {
                    let root = root_record_of(&descriptor.0);
                    if root.fields_agree() && root.is_a_directory() {
                        self.read_the_trees_of(&descriptor, object)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn read_the_trees_of(
        &mut self,
        descriptor: &Descriptor,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        for table in PathTable::each_named_by(descriptor, &self.volume)
            .into_iter()
            .flatten()
        {
            self.add(StepLeft::PathTable(table));
        }
        let root = root_record_of(&descriptor.0);
        self.note(&root, Missing::IsDamage, object)
    }

    fn read_a_path_table(
        &mut self,
        table: PathTable,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        loop {
            let (start, end) = match self
                .path_tables_read
                .next_in(table.address, table.address.saturating_add(table.length))
            {
                NextToRead::Stretch { start, end } => (start, end),
                NextToRead::Nothing => return Ok(()),
                NextToRead::NoRoomToNoteIt => {
                    self.left.for_want_of_room = true;
                    return Ok(());
                }
            };
            let mut entries = table.entries_between(start, end);
            while let Some(directory) = entries.next(&self.volume, object)? {
                object.work().charge_within_the_budget(UNITS_FOR_A_RECORD)?;
                if begins_as_a_directory(
                    object,
                    &self.volume,
                    directory.block,
                    directory.attribute_blocks,
                )? {
                    let first = u64::from(directory.block)
                        .saturating_add(u64::from(directory.attribute_blocks));
                    let address = self.volume.address_of(first);
                    let length = self.length_a_directory_states(address, object)?;
                    self.read_later(Stretch { address, length });
                }
            }
        }
    }

    fn length_a_directory_states(
        &self,
        address: u64,
        object: &Object<'_>,
    ) -> Result<u64, InputError> {
        let mut stored = [0u8; SHORTEST_RECORD];
        object.read_at(self.volume.place_of(address), &mut stored)?;
        let size = DirectoryRecord::at_the_start_of(&stored).size();
        Ok(u64::from(size.little_endian.max(size.big_endian)))
    }

    fn read_a_boot_catalog(&mut self, block: u32, object: &Object<'_>) -> Result<(), InputError> {
        let Some(catalog) = BootCatalog::read(object, &self.volume, block)? else {
            self.left.something_was_damaged = true;
            return Ok(());
        };
        self.left.something_was_damaged |= catalog.goes_on_past_what_was_read();
        for image in catalog.images() {
            let Some((address, length)) = image.lies_in(&self.volume, &self.files) else {
                continue;
            };
            let missing = if image.is_the_first {
                Missing::IsDamage
            } else {
                Missing::IsExpected
            };
            if !self.volume.holds(address) {
                self.left.something_was_damaged |= missing == Missing::IsDamage;
                continue;
            }
            self.list(self.volume.run_from(address, length));
        }
        Ok(())
    }

    fn read_on_in_the_directory(&mut self, object: &Object<'_>) -> Result<(), InputError> {
        let Some(mut directory) = self.directory.take() else {
            return Ok(());
        };
        let Some(mut sector) = directory.sector.take() else {
            if self.next_sector_of(&mut directory, object)? {
                self.directory = Some(directory);
            } else {
                self.the_last_extent_was_read();
            }
            return Ok(());
        };
        object.work().charge_within_the_budget(UNITS_FOR_A_RECORD)?;
        let more = match sector.next(directory.records_seen) {
            NextRecord::Record { record, found } => {
                let of_the_directory_itself = record.names_itself_or_its_parent()
                    && matches!(found, FoundWhere::InItsPlace { nth } if nth < RECORDS_OF_A_DIRECTORY_ITSELF);
                directory.records_seen = directory.records_seen.saturating_add(1);
                if !of_the_directory_itself {
                    let missing = match found {
                        FoundWhere::InItsPlace { .. } => Missing::IsDamage,
                        FoundWhere::Elsewhere => Missing::IsExpected,
                    };
                    self.note(&record, missing, object)?;
                }
                true
            }
            NextRecord::AboutToSearch { bytes } => {
                object
                    .work()
                    .charge_within_the_budget(units_to_search(bytes))?;
                true
            }
            NextRecord::BrokenPlace => {
                self.left.something_was_damaged = true;
                true
            }
            NextRecord::Ended => false,
        };
        directory.sector = more.then_some(sector);
        self.directory = Some(directory);
        Ok(())
    }

    fn next_sector_of(
        &mut self,
        directory: &mut DirectoryBeingRead,
        object: &Object<'_>,
    ) -> Result<bool, InputError> {
        let Some((start, end)) = directory
            .stretch
            .take()
            .filter(|(start, end)| start < end)
            .or_else(|| self.next_stretch_of(directory.whole))
        else {
            return Ok(false);
        };
        object.work().charge_within_the_budget(UNITS_FOR_A_SECTOR)?;
        let sector_start = start.saturating_sub(start % SECTOR_DATA_BYTES);
        let sector_end = sector_start.saturating_add(SECTOR_DATA_BYTES).min(end);
        let within = |address: u64| {
            usize::try_from(address.saturating_sub(sector_start)).unwrap_or(SECTOR_BYTES)
        };
        let mut bytes = Box::new([0u8; SECTOR_BYTES]);
        let (from, to) = (within(start), within(sector_end));
        let read = bytes.get_mut(from..to).unwrap_or_default();
        if !self.volume.read_at_the_address(start, read, object)? {
            return Ok(false);
        }
        directory.stretch = Some((sector_end, end));
        directory.sector = Some(RecordsInASector::of(
            bytes,
            from,
            to,
            self.volume.block_bytes,
        ));
        Ok(true)
    }

    fn next_stretch_of(&mut self, whole: Stretch) -> Option<(u64, u64)> {
        let rounded_up = whole
            .address
            .saturating_add(whole.length)
            .div_ceil(SECTOR_DATA_BYTES)
            .saturating_mul(SECTOR_DATA_BYTES);
        match self.directories_read.next_in(whole.address, rounded_up) {
            NextToRead::Stretch { start, end } => Some((start, end)),
            NextToRead::Nothing => None,
            NextToRead::NoRoomToNoteIt => {
                self.left.for_want_of_room = true;
                None
            }
        }
    }

    fn read_later(&mut self, directory: Stretch) {
        let ends_unread = directory
            .address
            .saturating_add(directory.length)
            .saturating_sub(1);
        if !self.directories_read.hold(directory.address)
            || !self.directories_read.hold(ends_unread)
        {
            self.add(StepLeft::Directory(directory));
        }
    }

    fn note(
        &mut self,
        record: &DirectoryRecord<'_>,
        missing: Missing,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let mut is_there_whole = false;
        let mut first_run = None;
        for reading in self.readings_of(record).into_iter().flatten() {
            if reading.stretch.length == 0 {
                is_there_whole = true;
                continue;
            }
            if !self.volume.holds(reading.stretch.address) {
                continue;
            }
            let run = self
                .volume
                .run_from(reading.stretch.address, reading.stretch.length);
            let there = run.length_before(self.volume.object_length);
            is_there_whole |= there == run.length;
            let begins_as_one = begins_as_a_directory(
                object,
                &self.volume,
                reading.block,
                reading.attribute_blocks,
            )?;
            if begins_as_one || record.is_a_directory() {
                let length = if begins_as_one && !record.size().agrees() {
                    self.length_a_directory_states(reading.stretch.address, object)?
                } else {
                    there
                };
                self.read_later(Stretch {
                    address: reading.stretch.address,
                    length,
                });
            }
            if !begins_as_one || !record.is_a_directory() {
                self.list(run.cut_to(there));
                self.list_as_interleaved(record, reading);
                first_run.get_or_insert(run.cut_to(there));
            }
        }
        self.left.something_was_damaged |= !is_there_whole && missing == Missing::IsDamage;
        if let Some(run) = first_run {
            self.join(run, record.goes_on_in_the_next_record());
        }
        Ok(())
    }

    fn readings_of(&self, record: &DirectoryRecord<'_>) -> [Option<Reading>; 3] {
        let reading = |block: u32, attribute_blocks: u8, length: u64| Reading {
            block,
            attribute_blocks,
            stretch: Stretch {
                address: self
                    .volume
                    .address_of(u64::from(block).saturating_add(u64::from(attribute_blocks))),
                length,
            },
        };
        let (extent, size) = (record.extent(), record.size());
        let attribute_blocks = record.extended_attribute_blocks();
        let as_stored_low_byte_first = reading(
            extent.little_endian,
            attribute_blocks,
            u64::from(size.little_endian),
        );
        let as_stored_high_byte_first = (!extent.agrees() || !size.agrees())
            .then(|| {
                reading(
                    extent.big_endian,
                    attribute_blocks,
                    u64::from(size.big_endian),
                )
            })
            .filter(|reading| {
                reading.stretch.length > 0
                    && reading.stretch.address
                        >= SYSTEM_AREA_SECTORS.saturating_mul(SECTOR_DATA_BYTES)
            });
        let with_its_attributes = (attribute_blocks != 0).then(|| {
            reading(
                extent.little_endian,
                0,
                u64::from(size.little_endian)
                    .saturating_add(self.volume.address_of(u64::from(attribute_blocks))),
            )
        });
        [
            Some(as_stored_low_byte_first),
            as_stored_high_byte_first,
            with_its_attributes,
        ]
    }

    fn list_as_interleaved(&mut self, record: &DirectoryRecord<'_>, reading: Reading) {
        let Some((unit, gap)) = record.blocks_read_and_skipped_in_turn() else {
            return;
        };
        let Some(first_piece_at) = self.volume.place_of_contiguous(reading.stretch.address) else {
            self.left.something_is_not_built = true;
            return;
        };
        let piece_bytes = self.volume.address_of(u64::from(unit));
        let run = Strided {
            first_piece_at,
            skipped_in_the_first_piece: 0,
            piece_bytes,
            stride: piece_bytes.saturating_add(self.volume.address_of(u64::from(gap))),
            length: reading.stretch.length,
            between_the_pieces: BetweenThePieces::OtherContent,
        };
        let there = run.length_before(self.volume.object_length);
        self.left.something_was_damaged |= there < run.length;
        self.list(run.cut_to(there));
    }

    fn join(&mut self, run: Strided, goes_on: bool) {
        if !goes_on && self.going_on.is_none() {
            return;
        }
        let runs = self
            .going_on
            .get_or_insert_with(|| ChargedList::within(&self.memory));
        self.left.for_want_of_room |= !runs.pushed(run);
        if !goes_on {
            self.the_last_extent_was_read();
        }
    }

    fn the_last_extent_was_read(&mut self) {
        if let Some(runs) = self.going_on.take()
            && runs.len() > 1
        {
            self.list_runs(runs);
        }
    }

    fn list(&mut self, run: Strided) {
        match self.files.list([run].as_slice()) {
            Listed::Now => self.found.push_back(FileFound::InOneRun(run)),
            Listed::Before => {}
            Listed::NotForWantOfRoom => self.left.for_want_of_room = true,
        }
    }

    fn list_runs(&mut self, runs: ChargedList<Strided>) {
        match self.files.list(runs.as_slice()) {
            Listed::Now => self.found.push_back(FileFound::InRuns(runs)),
            Listed::Before => {}
            Listed::NotForWantOfRoom => self.left.for_want_of_room = true,
        }
    }
}

fn units_to_search(bytes: usize) -> u64 {
    u64::try_from(bytes)
        .unwrap_or(u64::MAX)
        .saturating_mul(UNITS_FOR_A_BYTE_SEARCHED)
}
