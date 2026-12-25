use std::collections::VecDeque;

use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::iso_9660::beside_the_files::{DescriptorsRead, second_partition_table_of};
use crate::iso_9660::boot_catalog::{BootCatalog, BootImageThere};
use crate::iso_9660::directory_records::{DirectoryRecord, LONGEST_RECORD_READ, SHORTEST_RECORD};
use crate::iso_9660::files_listed::{FilesListed, Listed};
use crate::iso_9660::path_tables::{PathTable, StoredFirst};
use crate::iso_9660::placement::{
    Descriptor, Placed, a_volume_of_its_own_starts_at, begins_as_a_directory,
};
use crate::iso_9660::reference_reading::{SUPPLEMENTARY, root_record_of};
use crate::iso_9660::rock_ridge::{BytesSkippedInEachRecord, SaidOfAFile};
use crate::iso_9660::sector_records::{FoundWhere, NextRecord, RecordsInASector, SECTOR_BYTES};
use crate::iso_9660::stretches_read::{NextToRead, StretchesRead};
use crate::iso_9660::structures_used::{NextLeft, StructuresUsed};
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, SYSTEM_AREA_SECTORS, Volume};
use crate::iso_9660::zisofs::{PackedAs, packed_as_it_states};
use crate::memory_held::{MemoryHeld, bytes_of};
use crate::object::Object;
use crate::strided_bytes::{BetweenThePieces, Run, RunsInOrder, Strided};
use crate::udf::extents::{Extents, RunsOfExtents};
use crate::udf::recognition::{MarksOfTheStandard, mark_read};
use crate::udf::volume_descriptors::AnchorStanding;
use crate::udf::volume_listing::UdfListing;

const BOOT_RECORD: u8 = 0;
const PRIMARY: u8 = 1;
const TERMINATOR: u8 = 0xff;
const SECTORS_THAT_MAY_HOLD_DESCRIPTORS: u64 = 84;
const RECORDS_OF_A_DIRECTORY_ITSELF: u32 = 2;
const UNITS_FOR_WHAT_LIES_BESIDE: u64 = 1_200;
const UNITS_FOR_A_RECORD: u64 = 48;
const UNITS_FOR_A_BOOT_IMAGE: u64 = 40;
const UNITS_FOR_CONTENT_LEFT: u64 = 16;
const UNITS_FOR_A_SECTOR: u64 = 16;
const UNITS_FOR_A_BYTE_SEARCHED: u64 = 2;

pub struct VolumeListing {
    volume: Volume,
    steps_left: ChargedList<StepLeft>,
    boot_catalogs: ChargedList<u32>,
    descriptors_read: ChargedList<DescriptorsRead>,
    records_seen: u64,
    used: StructuresUsed,
    directory: Option<DirectoryBeingRead>,
    directories_read: StretchesRead,
    path_tables_read: PathTablesRead,
    files: FilesListed,
    found: VecDeque<FileFound>,
    room_for_those_found: MemoryHeld,
    going_on: Option<ChargedList<Strided>>,
    memory: BoundedMemory,
    left: LeftUnread,
    a_file_found_no_room: bool,
    skipped: BytesSkippedInEachRecord,
    places_left: Vec<Placed>,
    left_before_a_place_with_no_root: Option<LeftUnread>,
    udf: UdfBeside,
    session_read_last: Option<u64>,
}

enum UdfBeside {
    NotLookedFor {
        session_starts_at_sector: u64,
        its_marks_stand: bool,
    },
    NotThere,
    BeingRead(Box<UdfListing>),
}

struct PathTablesRead {
    low_byte_first: StretchesRead,
    high_byte_first: StretchesRead,
}

impl PathTablesRead {
    fn within(memory: &BoundedMemory) -> Self {
        Self {
            low_byte_first: StretchesRead::within(memory),
            high_byte_first: StretchesRead::within(memory),
        }
    }

    const fn in_the_order_of(&mut self, stored_first: StoredFirst) -> &mut StretchesRead {
        match stored_first {
            StoredFirst::LowByte => &mut self.low_byte_first,
            StoredFirst::HighByte => &mut self.high_byte_first,
        }
    }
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
    Listed(RunsOfAFile),
    ListedAndStatedToBePacked { run: Strided, packed_as: PackedAs },
    OfAUdfVolume { extents: Extents, volume: Volume },
}

pub enum RunsOfAFile {
    One(Strided),
    Several(ChargedList<Strided>),
}

impl RunsInOrder for FileFound {
    fn each_run(&self, each: &mut dyn FnMut(Run)) {
        match self {
            Self::Listed(runs) => runs.as_slice().each_run(each),
            Self::ListedAndStatedToBePacked { run, .. } => each(Run::Stored(*run)),
            Self::OfAUdfVolume { extents, volume } => {
                RunsOfExtents { extents, volume }.each_run(each);
            }
        }
    }
}

impl RunsOfAFile {
    pub fn as_slice(&self) -> &[Strided] {
        match self {
            Self::One(run) => std::slice::from_ref(run),
            Self::Several(runs) => runs.as_slice(),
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
    read_up_to: Option<u64>,
    sector_at: u64,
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
        used: StructuresUsed,
        object: &Object<'_>,
    ) -> Result<Self, InputError> {
        let mut listing = Self::with_no_steps(placed.volume, files, memory, used);
        listing.read_a_volume(placed, object)?;
        Ok(listing)
    }

    fn read_a_volume(&mut self, placed: &Placed, object: &Object<'_>) -> Result<(), InputError> {
        self.finish_the_udf_volume();
        self.volume = placed.volume;
        self.directories_read = StretchesRead::within(&self.memory);
        self.path_tables_read = PathTablesRead::within(&self.memory);
        self.skipped = BytesSkippedInEachRecord::default();
        self.left.something_was_damaged |= placed.another_reading_may_be_meant;
        match placed.first_session_before {
            Some(first) if first.is_read_for_a_mark_of_its_own => {
                let left_before = self.left;
                self.add(StepLeft::Descriptors {
                    from_sector: first.first_descriptor,
                });
                while self.next_file_of_the_volume(object)?.is_some() {}
                self.finish_the_udf_volume();
                self.name_only_what_was_left_before(left_before);
            }
            Some(first) => self.session_read_last = Some(first.first_descriptor),
            None => {}
        }
        self.add(StepLeft::Descriptors {
            from_sector: placed.first_descriptor,
        });
        self.places_left.extend(placed.other_places.iter().cloned());
        Ok(())
    }

    pub fn of_what_stands_beside_a_lost_volume(
        files: FilesListed,
        memory: &BoundedMemory,
        used: StructuresUsed,
        object: &Object<'_>,
    ) -> Result<Self, InputError> {
        let volume = Volume {
            starts_at: 0,
            sector_bytes: SECTOR_DATA_BYTES,
            block_bytes: 2048,
            object_length: object.length(),
        };
        let marks = MarksOfTheStandard::in_the_first_structures_of(object)?;
        let mut listing = Self::with_no_steps(volume, files, memory, used);
        listing.udf = UdfBeside::NotLookedFor {
            session_starts_at_sector: SYSTEM_AREA_SECTORS,
            its_marks_stand: marks == MarksOfTheStandard::Stand,
        };
        listing.look_for_a_udf_volume(object)?;
        listing.left.something_was_damaged = matches!(listing.udf, UdfBeside::BeingRead(_));
        Ok(listing)
    }

    fn with_no_steps(
        volume: Volume,
        files: FilesListed,
        memory: &BoundedMemory,
        used: StructuresUsed,
    ) -> Self {
        Self {
            volume,
            steps_left: ChargedList::within(memory),
            boot_catalogs: ChargedList::within(memory),
            descriptors_read: ChargedList::within(memory),
            records_seen: 0,
            used,
            directory: None,
            directories_read: StretchesRead::within(memory),
            path_tables_read: PathTablesRead::within(memory),
            files,
            found: VecDeque::new(),
            room_for_those_found: MemoryHeld::within(memory),
            going_on: None,
            memory: memory.clone(),
            left: LeftUnread::default(),
            a_file_found_no_room: false,
            skipped: BytesSkippedInEachRecord::default(),
            places_left: Vec::new(),
            left_before_a_place_with_no_root: None,
            udf: UdfBeside::NotThere,
            session_read_last: None,
        }
    }

    pub fn left_unread(&self) -> LeftUnread {
        match &self.udf {
            UdfBeside::NotLookedFor { .. } | UdfBeside::NotThere => self.left,
            UdfBeside::BeingRead(udf) => self.left.and(udf.left_unread()),
        }
    }

    pub fn a_file_found_no_room(&self) -> bool {
        self.a_file_found_no_room
            || matches!(&self.udf, UdfBeside::BeingRead(udf) if udf.a_file_found_no_room())
    }

    fn name_only_what_was_left_before(&mut self, left_before: LeftUnread) {
        self.left = LeftUnread {
            for_want_of_room: self.left.for_want_of_room,
            ..left_before
        };
    }

    pub fn next_file(&mut self, object: &Object<'_>) -> Result<Option<FileFound>, InputError> {
        loop {
            if let Some(found) = self.next_file_of_the_volume(object)? {
                return Ok(Some(found));
            }
            if let Some(left_before) = self.left_before_a_place_with_no_root.take() {
                self.finish_the_udf_volume();
                self.name_only_what_was_left_before(left_before);
            }
            if self.left.for_want_of_room || self.a_file_found_no_room {
                return Ok(None);
            }
            let Some(placed) = self.places_left.pop() else {
                self.used.join_what_was_left_beside_structures(object)?;
                return self.next_file_of_the_volume(object);
            };
            self.left_before_a_place_with_no_root =
                placed.its_root_is_only_a_directory.then_some(self.left);
            self.read_a_volume(&placed, object)?;
        }
    }

    fn next_file_of_the_volume(
        &mut self,
        object: &Object<'_>,
    ) -> Result<Option<FileFound>, InputError> {
        loop {
            if self.found.is_empty() && !self.the_udf_volume_lists_the_content_left() {
                self.list_the_next_content_left_by_readers(object)?;
            }
            self.left.for_want_of_room |= !self
                .room_for_those_found
                .is_now(bytes_of::<FileFound>(self.found.capacity()));
            if let Some(found) = self.found.pop_front() {
                return Ok(Some(found));
            }
            if self.left.for_want_of_room || self.a_file_found_no_room {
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
                        read_up_to: None,
                        sector_at: 0,
                        sector: None,
                    });
                }
                None => {
                    if let Some(block) = self.boot_catalogs.pop() {
                        self.read_a_boot_catalog(block, object)?;
                        continue;
                    }
                    if let Some(file) = self.next_file_of_the_udf_volume(object)? {
                        return Ok(Some(file));
                    }
                    self.finish_the_udf_volume();
                    if let Some(from_sector) = self.session_read_last.take() {
                        self.add(StepLeft::Descriptors { from_sector });
                    } else if let Some(descriptors) = self.descriptors_read.pop() {
                        self.list_what_writers_leave_beside(&descriptors, object)?;
                    } else {
                        return Ok(None);
                    }
                }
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

    fn the_udf_volume_lists_the_content_left(&self) -> bool {
        matches!(&self.udf, UdfBeside::BeingRead(udf) if udf.is_listing_content_left())
    }

    fn finish_the_udf_volume(&mut self) {
        if let UdfBeside::BeingRead(udf) = std::mem::replace(&mut self.udf, UdfBeside::NotThere) {
            self.left = self.left.and(udf.left_unread());
            self.a_file_found_no_room |= udf.a_file_found_no_room();
            self.files = udf.files_listed();
        }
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
        let files = std::mem::replace(&mut self.files, FilesListed::within(&self.memory));
        let udf = UdfListing::of(
            self.volume,
            session_starts_at_sector,
            files,
            &self.memory,
            self.used.clone(),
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
        self.finish_the_udf_volume();
        self.udf = udf_beside(false);
        let mut ended = false;
        let mut ended_at = from_sector;
        for sector in from_sector.. {
            ended_at = sector;
            let Some(descriptor) = Descriptor::read(object, &self.volume, sector)? else {
                self.left.something_was_damaged |= sector == from_sector;
                break;
            };
            if !descriptor.is_of_the_standard() {
                if descriptor.belongs_to_a_udf_volume() {
                    self.udf = udf_beside(true);
                } else if !descriptor.belongs_to_another_standard()
                    && ((ended && !descriptor.is_blank())
                        || sector >= from_sector.saturating_add(SECTORS_THAT_MAY_HOLD_DESCRIPTORS))
                {
                    break;
                }
                if descriptor.belongs_to_a_udf_volume() {
                    self.used.read(
                        mark_read(&descriptor.0),
                        address_of_sector(sector),
                        &self.volume,
                        object,
                    )?;
                }
                continue;
            }
            self.used
                .volume_is_judged(&self.volume, descriptor.volume_blocks(), object)?;
            if let Some(block) = BootCatalog::block_named_by(&descriptor) {
                self.used_a_descriptor(&descriptor, sector, object)?;
                self.left.for_want_of_room |= !self.boot_catalogs.pushed(block);
                continue;
            }
            if ended && a_volume_of_its_own_starts_at(object, &self.volume, from_sector, sector)? {
                break;
            }
            ended |= descriptor.kind() == TERMINATOR;
            match descriptor.kind() {
                BOOT_RECORD => self.used_a_descriptor(&descriptor, sector, object)?,
                PRIMARY | SUPPLEMENTARY => {
                    self.used_a_descriptor(&descriptor, sector, object)?;
                    self.read_the_trees_of(&descriptor, object)?;
                }
                3..=u8::MAX => {
                    let leads_to_a_tree = descriptor.leads_to_a_tree();
                    if leads_to_a_tree || descriptor.kind() == TERMINATOR {
                        self.used_a_descriptor(&descriptor, sector, object)?;
                    }
                    if leads_to_a_tree {
                        self.read_the_trees_of(&descriptor, object)?;
                    }
                }
            }
        }
        let read = DescriptorsRead {
            volume: self.volume,
            from_sector,
            ended_at,
        };
        self.left.for_want_of_room |= !self.descriptors_read.pushed(read);
        Ok(())
    }

    fn used_a_descriptor(
        &self,
        descriptor: &Descriptor,
        sector: u64,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        self.used.read(
            descriptor.structure_read(),
            address_of_sector(sector),
            &self.volume,
            object,
        )
    }

    fn list_what_writers_leave_beside(
        &mut self,
        descriptors: &DescriptorsRead,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        object
            .work()
            .charge_within_the_budget(UNITS_FOR_WHAT_LIES_BESIDE)?;
        let beside =
            descriptors.what_writers_leave_beside_them(&self.files, self.records_seen, object)?;
        for run in beside.into_iter().chain(second_partition_table_of(object)?) {
            self.list(run, object)?;
        }
        Ok(())
    }

    fn read_the_trees_of(
        &mut self,
        descriptor: &Descriptor,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        self.left.something_was_damaged |= descriptor.states_another_block_size_than(&self.volume);
        for table in PathTable::each_named_by(descriptor, self.volume) {
            self.add(StepLeft::PathTable(table));
        }
        let root = root_record_of(&descriptor.0);
        self.learn_what_each_record_skips(&root, object)?;
        self.note(&root, Missing::IsDamage, object)
    }

    fn learn_what_each_record_skips(
        &mut self,
        root: &DirectoryRecord<'_>,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let mut stored = [0u8; LONGEST_RECORD_READ];
        let address = self
            .volume
            .address_of(u64::from(root.as_the_reference_reads_it().block));
        let there = self
            .volume
            .read_what_is_there(address, &mut stored, object)?;
        self.skipped.learn_from_the_root_itself(
            &DirectoryRecord::at_the_start_of(there),
            &self.volume,
            &self.used,
            object,
        )
    }

    fn name_what_its_own_record_contradicts(
        &mut self,
        itself: &DirectoryRecord<'_>,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let said = SaidOfAFile::in_the_system_use_of(
            itself,
            &self.skipped,
            &self.volume,
            &self.used,
            object,
        )?;
        self.left.something_was_damaged |=
            said.was_damaged || itself.a_mix_of_what_it_states_may_be_meant();
        Ok(())
    }

    fn read_a_path_table(
        &mut self,
        table: PathTable,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        loop {
            let (start, end) = match self
                .path_tables_read
                .in_the_order_of(table.stored_first)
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
                    self.used.read(
                        directory.structure_read(),
                        directory.entry_at,
                        &self.volume,
                        object,
                    )?;
                    let first = u64::from(directory.block)
                        .saturating_add(u64::from(directory.attribute_blocks));
                    let address = self.volume.address_of(first);
                    let length = self.length_a_directory_states(address, object)?;
                    self.read_later(Stretch { address, length });
                } else {
                    self.name_a_directory_that_does_not_name_itself(directory.block, object)?;
                }
            }
        }
    }

    fn name_a_directory_that_does_not_name_itself(
        &mut self,
        block: u32,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let mut stored = [0u8; LONGEST_RECORD_READ];
        let address = self.volume.address_of(u64::from(block));
        let there = self
            .volume
            .read_what_is_there(address, &mut stored, object)?;
        let first = DirectoryRecord::at_the_start_of(there);
        self.left.something_was_damaged |= first.fields_agree() && first.length_fits();
        Ok(())
    }

    fn length_a_directory_states(
        &self,
        address: u64,
        object: &Object<'_>,
    ) -> Result<u64, InputError> {
        let mut stored = [0u8; SHORTEST_RECORD];
        object.read_at(self.volume.place_of(address), &mut stored)?;
        Ok(u64::from(
            DirectoryRecord::at_the_start_of(&stored).size().largest(),
        ))
    }

    fn read_a_boot_catalog(&mut self, block: u32, object: &Object<'_>) -> Result<(), InputError> {
        let mut a_catalog_was_read = false;
        for counted_in in self.volume.in_sectors_and_in_blocks() {
            let Some(catalog) = BootCatalog::read(object, &counted_in, block)? else {
                continue;
            };
            a_catalog_was_read = true;
            self.used.read(
                catalog.structure_read(),
                counted_in.address_of(u64::from(block)),
                &counted_in,
                object,
            )?;
            self.left.something_was_damaged |= catalog.goes_on_past_what_was_read();
            for image in catalog.images() {
                object
                    .work()
                    .charge_within_the_budget(UNITS_FOR_A_BOOT_IMAGE)?;
                match image.lies_in(&counted_in, &self.files, object)? {
                    BootImageThere::AsAFile => {}
                    BootImageThere::Beside { run, is_cut_short } => {
                        self.left.something_was_damaged |= is_cut_short && image.is_stated;
                        self.list(run, object)?;
                    }
                }
            }
        }
        self.left.something_was_damaged |= !a_catalog_was_read;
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
                self.a_file_that_goes_on_ends_here();
            }
            return Ok(());
        };
        object.work().charge_within_the_budget(UNITS_FOR_A_RECORD)?;
        let more = match sector.next(directory.records_seen) {
            NextRecord::Record { at, record, found } => {
                self.records_seen = self.records_seen.saturating_add(1);
                let of_the_directory_itself = record.names_itself_or_its_parent()
                    && matches!(found, FoundWhere::InItsPlace { nth } if nth < RECORDS_OF_A_DIRECTORY_ITSELF);
                directory.records_seen = directory.records_seen.saturating_add(1);
                let record = record.lying_at(directory.sector_at.saturating_add(as_u64(at)));
                if !of_the_directory_itself {
                    let missing = match found {
                        FoundWhere::InItsPlace { .. } => Missing::IsDamage,
                        FoundWhere::BehindAnotherOnesName | FoundWhere::Elsewhere => {
                            Missing::IsExpected
                        }
                    };
                    let run = self.note_apart(&record, missing, object)?;
                    if found != FoundWhere::BehindAnotherOnesName {
                        self.join(run, &record);
                    }
                } else if record.names_itself() {
                    self.read_on_where_it_says_it_lies(&record);
                    self.name_what_its_own_record_contradicts(&record, object)?;
                } else {
                    self.read_the_parent_named_by(&record, object)?;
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
            .or_else(|| {
                let next = self.next_stretch_of(directory);
                if next.is_none_or(|(start, _)| directory.read_up_to != Some(start)) {
                    self.a_file_that_goes_on_ends_here();
                }
                next
            })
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
        directory.read_up_to = Some(sector_end);
        directory.sector_at = sector_start;
        directory.stretch = Some((sector_end, end));
        directory.sector = Some(RecordsInASector::of(
            bytes,
            from,
            to,
            self.volume.block_bytes,
        ));
        Ok(true)
    }

    fn next_stretch_of(&mut self, directory: &mut DirectoryBeingRead) -> Option<(u64, u64)> {
        let end = self.end_of_what_is_there_of(directory.whole);
        loop {
            let start = directory.whole.address;
            if start >= end {
                return None;
            }
            let whole_sectors_end = end.saturating_sub(end % SECTOR_DATA_BYTES);
            let starts_a_sector = start.is_multiple_of(SECTOR_DATA_BYTES);
            let next = if starts_a_sector && start < whole_sectors_end {
                self.directories_read.next_in(start, whole_sectors_end)
            } else {
                let sector_end = start
                    .saturating_sub(start % SECTOR_DATA_BYTES)
                    .saturating_add(SECTOR_DATA_BYTES);
                let part_end = sector_end.min(end);
                if starts_a_sector && self.directories_read.hold_all_of(start, part_end) {
                    return None;
                }
                match self.directories_read.next_part_of_a_sector(start, part_end) {
                    NextToRead::Nothing => {
                        directory.whole = Stretch {
                            address: part_end,
                            length: end.saturating_sub(part_end),
                        };
                        continue;
                    }
                    next @ (NextToRead::Stretch { .. } | NextToRead::NoRoomToNoteIt) => next,
                }
            };
            let read_up_to = match next {
                NextToRead::Stretch { end, .. } => end,
                NextToRead::Nothing => whole_sectors_end,
                NextToRead::NoRoomToNoteIt => {
                    self.left.for_want_of_room = true;
                    return None;
                }
            };
            directory.whole = Stretch {
                address: read_up_to,
                length: end.saturating_sub(read_up_to),
            };
            if let NextToRead::Stretch { start, end } = next {
                return Some((start, end));
            }
        }
    }

    fn end_of_what_is_there_of(&mut self, directory: Stretch) -> u64 {
        let there = |length: u64| {
            self.volume
                .run_from(directory.address, length)
                .length_before(self.volume.object_length)
        };
        let stated_is_there = there(directory.length) == directory.length;
        let block = u64::from(self.volume.block_bytes).clamp(1, SECTOR_DATA_BYTES);
        let blocks_end = directory
            .address
            .saturating_add(directory.length)
            .div_ceil(block)
            .saturating_mul(block);
        let end = directory
            .address
            .saturating_add(there(blocks_end.saturating_sub(directory.address)));
        self.left.something_was_damaged |= !stated_is_there;
        end
    }

    fn read_later(&mut self, directory: Stretch) {
        let end = directory.address.saturating_add(directory.length);
        let was_read_from_its_first_record = directory.address.is_multiple_of(SECTOR_DATA_BYTES)
            && self.directories_read.hold_all_of(directory.address, end);
        if !was_read_from_its_first_record {
            self.add(StepLeft::Directory(directory));
        }
    }

    fn read_on_where_it_says_it_lies(&mut self, itself: &DirectoryRecord<'_>) {
        for reading in self.readings_of(itself) {
            let Stretch { address, length } = reading.stretch;
            if self.volume.holds(address) {
                let there = self
                    .volume
                    .run_from(address, length)
                    .length_before(self.volume.object_length);
                self.left.something_was_damaged |= there < length;
                self.read_later(Stretch {
                    address,
                    length: there,
                });
            }
        }
    }

    fn read_the_parent_named_by(
        &mut self,
        record: &DirectoryRecord<'_>,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let said = SaidOfAFile::in_the_system_use_of(
            record,
            &self.skipped,
            &self.volume,
            &self.used,
            object,
        )?;
        self.left.something_was_damaged |= said.was_damaged;
        let attribute_blocks = u32::from(record.extended_attribute_blocks());
        let moved_from = said
            .directory_moved_from
            .iter()
            .flat_map(|from| from.each());
        let stated = record
            .extent()
            .each()
            .map(|block| block.saturating_add(attribute_blocks));
        for block in stated.chain(moved_from) {
            self.read_a_directory_at(block, object)?;
        }
        Ok(())
    }

    fn read_a_directory_at(&mut self, block: u32, object: &Object<'_>) -> Result<bool, InputError> {
        if !begins_as_a_directory(object, &self.volume, block, 0)? {
            return Ok(false);
        }
        let address = self.volume.address_of(u64::from(block));
        let length = self.length_a_directory_states(address, object)?;
        self.read_later(Stretch { address, length });
        Ok(true)
    }

    fn note(
        &mut self,
        record: &DirectoryRecord<'_>,
        missing: Missing,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let run = self.note_apart(record, missing, object)?;
        self.join(run, record);
        Ok(())
    }

    fn note_apart(
        &mut self,
        record: &DirectoryRecord<'_>,
        missing: Missing,
        object: &Object<'_>,
    ) -> Result<Option<Strided>, InputError> {
        let said = SaidOfAFile::in_the_system_use_of(
            record,
            &self.skipped,
            &self.volume,
            &self.used,
            object,
        )?;
        let is_contradicted = said.was_damaged || record.a_mix_of_what_it_states_may_be_meant();
        self.left.something_was_damaged |= is_contradicted && missing == Missing::IsDamage;
        for block in said.directory_moved_to.iter().flat_map(|to| to.each()) {
            self.left.something_was_damaged |=
                !self.read_a_directory_at(block, object)? && missing == Missing::IsDamage;
        }
        let holds_nothing = record.size().largest() == 0;
        let mut is_there_whole = holds_nothing;
        let mut is_a_directory_of_none = record.is_a_directory();
        let mut first_run = None;
        let mut directories = Vec::new();
        for reading in self.readings_of(record) {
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
            is_a_directory_of_none &= !begins_as_one;
            if begins_as_one || record.is_a_directory() || said.is_a_directory {
                self.left.something_was_damaged |=
                    there < run.length && missing == Missing::IsDamage;
                directories.push(Stretch {
                    address: reading.stretch.address,
                    length: there,
                });
            }
            if !begins_as_one || !record.is_a_directory() {
                self.list(run.cut_to(there), object)?;
                let as_interleaved = self.list_as_interleaved(record, reading, object)?;
                first_run.get_or_insert(as_interleaved.unwrap_or_else(|| run.cut_to(there)));
            }
        }
        directories.sort_by_key(|directory| directory.length);
        for directory in directories {
            self.read_later(directory);
        }
        self.left.something_was_damaged |=
            (!is_there_whole || is_a_directory_of_none) && missing == Missing::IsDamage;
        self.note_how_a_file_is_packed(said.packed_as, first_run, object)?;
        Ok(first_run)
    }

    fn readings_of(&self, record: &DirectoryRecord<'_>) -> impl Iterator<Item = Reading> + use<> {
        let volume = self.volume;
        let reading = move |block: u32, attribute_blocks: u8, length: u64| Reading {
            block,
            attribute_blocks,
            stretch: Stretch {
                address: volume
                    .address_of(u64::from(block).saturating_add(u64::from(attribute_blocks))),
                length,
            },
        };
        let attribute_blocks = record.extended_attribute_blocks();
        record
            .each_extent_stated()
            .flat_map(move |(block, length)| {
                let length = u64::from(length);
                let with_its_attributes = (attribute_blocks != 0).then(|| {
                    let of_the_attributes = volume.address_of(u64::from(attribute_blocks));
                    reading(block, 0, length.saturating_add(of_the_attributes))
                });
                [
                    Some(reading(block, attribute_blocks, length)),
                    with_its_attributes,
                ]
            })
            .flatten()
            .filter(|reading| reading.stretch.length > 0)
    }

    fn note_how_a_file_is_packed(
        &mut self,
        packed_as: Option<PackedAs>,
        run: Option<Strided>,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let (Some(run), Some(packed_as)) = (run, packed_as) else {
            return Ok(());
        };
        if packed_as_it_states(object, run)? != Some(packed_as) {
            self.found
                .push_back(FileFound::ListedAndStatedToBePacked { run, packed_as });
        }
        Ok(())
    }

    fn list_as_interleaved(
        &mut self,
        record: &DirectoryRecord<'_>,
        reading: Reading,
        object: &Object<'_>,
    ) -> Result<Option<Strided>, InputError> {
        let Some((unit, gap)) = record.blocks_read_and_skipped_in_turn() else {
            return Ok(None);
        };
        let Some(first_piece_at) = self.volume.place_of_contiguous(reading.stretch.address) else {
            self.left.something_is_not_built = true;
            return Ok(None);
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
        self.list(run.cut_to(there), object)?;
        Ok(Some(run.cut_to(there)))
    }

    fn a_file_that_goes_on_ends_here(&mut self) {
        self.left.something_was_damaged |= self.going_on.is_some();
        self.the_last_extent_was_read();
    }

    fn join(&mut self, run: Option<Strided>, record: &DirectoryRecord<'_>) {
        let goes_on = record.goes_on_in_the_next_record();
        if !goes_on && self.going_on.is_none() {
            return;
        }
        self.left.something_was_damaged |= record.each_extent_stated().count() > 1;
        let runs = self
            .going_on
            .get_or_insert_with(|| ChargedList::within(&self.memory));
        self.left.for_want_of_room |= run.is_some_and(|run| !runs.pushed(run));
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

    fn list(&mut self, run: Strided, object: &Object<'_>) -> Result<(), InputError> {
        if let Some(address) = self.volume.address_in_the_data_at(run.end()) {
            self.used.read_behind_a_file(
                address,
                u64::from(self.volume.block_bytes),
                &self.volume,
                object,
            )?;
        }
        self.list_only(run);
        Ok(())
    }

    fn list_the_next_content_left_by_readers(
        &mut self,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        while self.found.is_empty() {
            match self.used.next_left() {
                NextLeft::Content(left) => {
                    object
                        .work()
                        .charge_within_the_budget(UNITS_FOR_CONTENT_LEFT)?;
                    self.list_only(left);
                }
                NextLeft::Nothing => return Ok(()),
                NextLeft::MoreThanThereWasRoomFor => {
                    self.left.for_want_of_room = true;
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn list_only(&mut self, run: Strided) {
        match self.files.list([run].as_slice()) {
            Listed::Now => self
                .found
                .push_back(FileFound::Listed(RunsOfAFile::One(run))),
            Listed::Before => {}
            Listed::NotForWantOfRoom => self.a_file_found_no_room = true,
        }
    }

    fn list_runs(&mut self, runs: ChargedList<Strided>) {
        match self.files.list(runs.as_slice()) {
            Listed::Now => self
                .found
                .push_back(FileFound::Listed(RunsOfAFile::Several(runs))),
            Listed::Before => {}
            Listed::NotForWantOfRoom => self.a_file_found_no_room = true,
        }
    }
}

const fn address_of_sector(sector: u64) -> u64 {
    sector.saturating_mul(SECTOR_DATA_BYTES)
}

fn as_u64(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

fn units_to_search(bytes: usize) -> u64 {
    u64::try_from(bytes)
        .unwrap_or(u64::MAX)
        .saturating_mul(UNITS_FOR_A_BYTE_SEARCHED)
}
