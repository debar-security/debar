use std::collections::{BTreeSet, VecDeque};

use debar_platform::input::InputError;

use crate::charged_list::ChargedList;
use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::iso_9660::beside_the_files::{DescriptorsRead, second_partition_table_of};
use crate::iso_9660::files_listed::{FilesListed, Listed};
use crate::iso_9660::stretches_read::{NextToRead, StretchesRead};
use crate::iso_9660::structures_used::{NextLeft, StructureRead, StructuresUsed};
use crate::iso_9660::volume::{SYSTEM_AREA_SECTORS, Volume};
use crate::iso_9660::volume_listing::LeftUnread;
use crate::memory_held::{MemoryHeld, bytes_of};
use crate::object::Object;
use crate::udf::descriptor_tags::{
    FILE_SET, INDIRECT_ENTRY, Standing, TAG_BYTES, TERMINAL_ENTRY, TERMINATING, Tag, is_unrecorded,
    units_to_check,
};
use crate::udf::directory_listing::{DirectoryListing, FileIdentifier};
use crate::udf::entry_contents::{ContentOf, contents_of_an_entry};
use crate::udf::extents::{Content, Extent, Extents, FilledPart, ReadHere, RunsOfExtents};
use crate::udf::file_entries::{
    AllocationDescriptor, FileEntry, Form, LONG_DESCRIPTOR_BYTES, Place,
};
use crate::udf::partition_maps::{KeptBeside, MapsRead, TableWanted, VolumeDigest};
use crate::udf::partitions::{Partitions, Placed, Replaced, StretchOfBlocks};
use crate::udf::readings::{NthReading, Reading};
use crate::udf::recognition::note_each_mark_from;
use crate::udf::space_kept::{BitmapBeingRead, FreeSpace, SpaceAround, SpaceStated};
use crate::udf::volume_descriptors::{
    AnchorStanding, Sequence, SequenceStanding, SequencesFound, SpaceTableStated,
    StatedByASequence, StoredSequence, VolumeDescribed,
};

const ROOT_AT: usize = 400;
const NEXT_FILE_SETS_AT: usize = 448;
const SYSTEM_STREAMS_AT: usize = 464;
const NEXT_ENTRY_AT: usize = 36;
const HELD_FOR_A_VOLUME_BYTES: u64 = 80;
const FILE_SET_BYTES: usize = 512;
const UNITS_FOR_A_PARTITION_PASSED: u64 = 1;
const TERMINAL_ENTRY_BYTES: usize = 36;
const INDIRECT_ENTRY_BYTES: usize = 52;
const UNITS_FOR_A_BLOCK: u64 = 24;
const UNITS_FOR_CONTENT_LEFT: u64 = 16;

pub struct UdfListing {
    volume: Volume,
    sequences_left: ChargedList<StoredSequence>,
    sequence: Option<Sequence>,
    stated_first: Option<StatedByASequence>,
    volumes_left: ChargedList<VolumeToRead>,
    volumes_read: BTreeSet<VolumeDigest>,
    room_for_volumes_read: GrowingRoom,
    volume_read: Option<VolumeBeingRead>,
    files: FilesListed,
    found: VecDeque<Extents>,
    room_for_those_found: MemoryHeld,
    memory: BoundedMemory,
    left: LeftUnread,
    a_file_found_no_room: bool,
    anchor: AnchorStanding,
    used: StructuresUsed,
    lists_what_stands_before_it: bool,
    is_listing_content_left: bool,
}

#[derive(Clone, Copy)]
struct VolumeToRead {
    described: VolumeDescribed,
    reading: NthReading,
    table: TableWanted,
}

struct VolumeBeingRead {
    partitions: Partitions,
    file_sets_read: StretchesRead,
    entries_read: StretchesRead,
    directories_among_them: StretchesRead,
    file_sets: ChargedList<EntryToRead>,
    entries: ChargedList<EntryToRead>,
    directory: Option<DirectoryListing>,
    directories_listed: FilesListed,
    earlier: Option<VolumeToRead>,
    space_tables: ChargedList<SpaceTableStated>,
    bitmaps: ChargedList<BitmapBeingRead>,
    free: Option<FreeSpace>,
    next_replaced: (usize, usize),
}

#[derive(Debug, Clone, Copy)]
struct EntryToRead {
    at: AllocationDescriptor,
    missing: Missing,
    said_to_be: SaidToBe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SaidToBe {
    ADirectory,
    NoDirectory,
    Anything,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Missing {
    Damage,
    Expected,
    HidesNoFile,
    TheEnd,
}

impl UdfListing {
    pub fn of(
        volume: Volume,
        session_starts_at_sector: u64,
        files: FilesListed,
        memory: &BoundedMemory,
        used: StructuresUsed,
        object: &Object<'_>,
    ) -> Result<Self, InputError> {
        let found = SequencesFound::of(&volume, session_starts_at_sector, memory, &used, object)?;
        note_each_mark_from(session_starts_at_sector, &volume, &used, object)?;
        let names_no_sequence = found.sequences.as_slice().is_empty();
        Ok(Self {
            volume,
            sequences_left: found.sequences,
            sequence: None,
            stated_first: None,
            volumes_left: ChargedList::within(memory),
            volumes_read: BTreeSet::new(),
            room_for_volumes_read: memory.growing_room(),
            volume_read: None,
            files,
            found: VecDeque::new(),
            room_for_those_found: MemoryHeld::within(memory),
            memory: memory.clone(),
            left: LeftUnread {
                something_was_damaged: found.standing != AnchorStanding::Sound
                    || found.one_belongs_elsewhere
                    || names_no_sequence,
                something_is_not_built: false,
                for_want_of_room: !found.had_room,
            },
            a_file_found_no_room: false,
            anchor: found.standing,
            used,
            lists_what_stands_before_it: false,
            is_listing_content_left: false,
        })
    }

    pub fn lists_what_stands_before_it_too(&mut self) {
        self.lists_what_stands_before_it = true;
    }

    pub const fn is_listing_content_left(&self) -> bool {
        self.is_listing_content_left
    }

    pub const fn left_unread(&self) -> LeftUnread {
        self.left
    }

    pub const fn a_file_found_no_room(&self) -> bool {
        self.a_file_found_no_room
    }

    pub fn next_file_or_what_lies_across_structures(
        &mut self,
        object: &Object<'_>,
    ) -> Result<Option<Extents>, InputError> {
        if let Some(found) = self.next_file(object)? {
            return Ok(Some(found));
        }
        self.used.join_what_was_left_beside_structures(object)?;
        self.next_file(object)
    }

    pub fn next_file(&mut self, object: &Object<'_>) -> Result<Option<Extents>, InputError> {
        loop {
            if self.found.is_empty() {
                self.list_the_next_content_left_by_readers(object)?;
            }
            self.left.for_want_of_room |= !self
                .room_for_those_found
                .is_now(bytes_of::<Extents>(self.found.capacity()));
            if let Some(found) = self.found.pop_front() {
                self.is_listing_content_left = self.used.hold_content_left();
                return Ok(Some(found));
            }
            if self.left.for_want_of_room || self.a_file_found_no_room {
                return Ok(None);
            }
            if let Some(mut read) = self.volume_read.take() {
                if self.read_on_in(&mut read, object)? {
                    self.volume_read = Some(read);
                } else {
                    self.left.for_want_of_room |= read
                        .earlier
                        .is_some_and(|earlier| !self.volumes_left.pushed(earlier));
                }
                continue;
            }
            if let Some(next) = self.volumes_left.pop() {
                self.volume_read = self.volume_opened(next, object)?;
                continue;
            }
            let Some(stored) = self.sequences_left.pop() else {
                if std::mem::take(&mut self.lists_what_stands_before_it) {
                    self.list_what_writers_leave(object)?;
                    continue;
                }
                return Ok(None);
            };
            self.open_a_sequence(stored, object)?;
        }
    }

    fn open_a_sequence(
        &mut self,
        stored: StoredSequence,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let sequence = Sequence::read(stored, &self.volume, &self.memory, &self.used, object)?;
        match sequence.standing {
            SequenceStanding::Read => {}
            SequenceStanding::SomethingWasDamaged => self.left.something_was_damaged = true,
            SequenceStanding::NoRoom => self.left.for_want_of_room = true,
        }
        self.left.something_was_damaged |= sequence.volumes.as_slice().is_empty();
        let stated = sequence.stated(object)?;
        let first = *self.stated_first.get_or_insert(stated);
        self.left.something_was_damaged |= stated.states_two_things_otherwise_than(&first);
        for described in sequence.volumes.as_slice() {
            self.left.for_want_of_room |= !self.volumes_left.pushed(VolumeToRead {
                described: *described,
                reading: NthReading::default(),
                table: TableWanted::TheLastOne,
            });
        }
        self.sequence = Some(sequence);
        Ok(())
    }

    fn volume_opened(
        &mut self,
        next: VolumeToRead,
        object: &Object<'_>,
    ) -> Result<Option<VolumeBeingRead>, InputError> {
        let Some(sequence) = &self.sequence else {
            return Ok(None);
        };
        let mapped = MapsRead {
            sequence,
            described: &next.described,
            reading: Reading::of(next.reading),
            volume: &self.volume,
            object,
            memory: &self.memory,
            left: &mut self.left,
            used: &self.used,
            kept_beside: ChargedList::within(&self.memory),
        }
        .mapped(next.table)?;
        let Some(mapped) = mapped else {
            return Ok(None);
        };
        if let Some(reading) = mapped.left_to_another_reading
            && next.table == TableWanted::TheLastOne
        {
            self.left.for_want_of_room |=
                !self.volumes_left.pushed(VolumeToRead { reading, ..next });
        }
        if self.volumes_read.contains(&mapped.told_apart) {
            return Ok(None);
        }
        if !self.room_for_volumes_read.grown_by(HELD_FOR_A_VOLUME_BYTES) {
            self.left.for_want_of_room = true;
            return Ok(None);
        }
        self.volumes_read.insert(mapped.told_apart);
        let mut space_tables = ChargedList::within(&self.memory);
        for table in sequence.space_tables.as_slice() {
            self.left.for_want_of_room |= !space_tables.pushed(*table);
        }
        let mut bitmaps = ChargedList::within(&self.memory);
        for kept in mapped.kept_beside.into_items() {
            match kept {
                KeptBeside::ATable(table) => self.list_beside(table),
                KeptBeside::ABitmapOf { partition, bitmap } => {
                    let around = SpaceAround {
                        partitions: &mapped.partitions,
                        volume: &self.volume,
                        used: &self.used,
                        memory: &self.memory,
                        object,
                    };
                    if let Some(bitmap) = BitmapBeingRead::of(partition, bitmap, &around)? {
                        self.left.for_want_of_room |= !bitmaps.pushed(bitmap);
                    }
                }
            }
        }
        let mut read = VolumeBeingRead {
            partitions: mapped.partitions,
            file_sets_read: StretchesRead::within(&self.memory),
            entries_read: StretchesRead::within(&self.memory),
            directories_among_them: StretchesRead::within(&self.memory),
            file_sets: ChargedList::within(&self.memory),
            entries: ChargedList::within(&self.memory),
            directory: None,
            directories_listed: FilesListed::within(&self.memory),
            earlier: mapped.table_before.map(|table| VolumeToRead {
                table: TableWanted::At(table),
                ..next
            }),
            space_tables,
            bitmaps,
            free: None,
            next_replaced: (0, 0),
        };
        self.left.for_want_of_room |= !read.file_sets.pushed(EntryToRead {
            at: next.described.file_sets,
            missing: Missing::Damage,
            said_to_be: SaidToBe::Anything,
        });
        Ok(Some(read))
    }

    fn read_on_in(
        &mut self,
        read: &mut VolumeBeingRead,
        object: &Object<'_>,
    ) -> Result<bool, InputError> {
        if let Some(mut directory) = read.directory.take() {
            if let Some(identifier) =
                directory.next(&self.volume, &self.used, object, &mut self.left)?
            {
                if identifier.is_the_parent {
                    if identifier.entry.length > 0 {
                        self.add(read, EntryToRead::named_as_a_parent(&identifier));
                    }
                } else {
                    self.add(read, EntryToRead::named_by(&identifier));
                }
                read.directory = Some(directory);
            }
            return Ok(true);
        }
        if let Some(entry) = read.entries.pop() {
            self.read_an_entry(entry, read, object)?;
            return Ok(true);
        }
        if let Some(file_set) = read.file_sets.pop() {
            self.read_a_file_set(file_set, read, object)?;
            return Ok(true);
        }
        self.read_on_in_the_free_space(read, object)
    }

    fn read_on_in_the_free_space(
        &mut self,
        read: &mut VolumeBeingRead,
        object: &Object<'_>,
    ) -> Result<bool, InputError> {
        let around = SpaceAround {
            partitions: &read.partitions,
            volume: &self.volume,
            used: &self.used,
            memory: &self.memory,
            object,
        };
        if let Some(mut free) = read.free.take() {
            let Some(blocks) = free.next(&around)? else {
                return Ok(true);
            };
            read.free = Some(free);
            let block_bytes = read.partitions.block_bytes();
            let mut left_there = Extents::within(&self.memory);
            let Ok(block) = u32::try_from(blocks.first) else {
                return Ok(true);
            };
            let placed = read.partitions.place(
                blocks.partition,
                StretchOfBlocks {
                    block,
                    length: blocks.count.saturating_mul(block_bytes),
                },
                &self.volume,
                object,
                &mut left_there,
            )?;
            self.left.for_want_of_room |= placed == Placed::NoRoom;
            if let Some(filled) = left_there.narrowed_to_what_is_filled(&self.volume, object)? {
                self.list_beside(filled);
            }
            return Ok(true);
        }
        let next = if let Some(bitmap) = read.bitmaps.pop() {
            Some(FreeSpace::InABitmap(bitmap))
        } else if let Some(table) = read.space_tables.pop() {
            let starts_at = self.sequence.as_ref().map_or(0, |sequence| {
                u64::from(table.of_the_partition_at_sector).saturating_mul(sequence.sector_bytes)
            });
            object.work().charge_within_the_budget(
                UNITS_FOR_A_PARTITION_PASSED.saturating_mul(read.partitions.count()),
            )?;
            match read.partitions.nth_that_starts_at(starts_at) {
                Some(partition) => {
                    let place = Place {
                        block: table.block,
                        partition,
                    };
                    match FreeSpace::stated_at(place, table.length, &around)? {
                        SpaceStated::Free(free) => Some(free),
                        SpaceStated::Nowhere => None,
                        SpaceStated::NoRoom => {
                            self.left.for_want_of_room = true;
                            None
                        }
                    }
                }
                None => None,
            }
        } else {
            return self.read_the_next_replaced_packet(read, object);
        };
        if let Some(free) = &next {
            match free.what_it_holds_itself(&around)? {
                FilledPart::Nothing => {}
                FilledPart::Filled(held) => self.list_beside(held),
                FilledPart::NoRoom => self.left.for_want_of_room = true,
            }
        }
        read.free = next;
        Ok(true)
    }

    fn read_the_next_replaced_packet(
        &mut self,
        read: &mut VolumeBeingRead,
        object: &Object<'_>,
    ) -> Result<bool, InputError> {
        object
            .work()
            .charge_within_the_budget(UNITS_FOR_A_PARTITION_PASSED)?;
        let (partition, nth) = read.next_replaced;
        let packet = match read.partitions.replaced_packet(partition, nth) {
            Replaced::At(packet) => packet,
            Replaced::NoMoreInThePartition => {
                read.next_replaced = (partition.saturating_add(1), 0);
                return Ok(true);
            }
            Replaced::NoSuchPartition => return Ok(false),
        };
        read.next_replaced = (partition, nth.saturating_add(1));
        let mut old = Extents::within(&self.memory);
        self.left.for_want_of_room |= !old.read_on_in(packet);
        if let Some(filled) = old.narrowed_to_what_is_filled(&self.volume, object)? {
            self.list_beside(filled);
        }
        Ok(true)
    }

    fn list_beside(&mut self, extents: Extents) {
        let runs = RunsOfExtents {
            extents: &extents,
            volume: &self.volume,
        };
        match self.files.list(&runs) {
            Listed::Now => self.found.push_back(extents),
            Listed::Before => {}
            Listed::NotForWantOfRoom => self.a_file_found_no_room = true,
        }
    }

    fn list_what_writers_leave(&mut self, object: &Object<'_>) -> Result<(), InputError> {
        let before = DescriptorsRead {
            volume: self.volume,
            from_sector: SYSTEM_AREA_SECTORS,
            ended_at: SYSTEM_AREA_SECTORS,
        }
        .system_area(object)?;
        for left in before.into_iter().chain(second_partition_table_of(object)?) {
            let mut extents = Extents::within(&self.memory);
            self.left.for_want_of_room |= !extents.read_on_in(Extent {
                content: Content::StoredAt(left.starts_at()),
                length: left.length,
            });
            self.list_beside(extents);
        }
        Ok(())
    }

    fn add(&mut self, read: &mut VolumeBeingRead, entry: EntryToRead) {
        if entry.at.length > 0 {
            self.left.for_want_of_room |= !read.entries.pushed(entry);
        } else if entry.missing == Missing::Damage {
            self.left.something_was_damaged = true;
        }
    }

    fn add_if_named(
        &mut self,
        read: &mut VolumeBeingRead,
        at: Option<AllocationDescriptor>,
        said_to_be: SaidToBe,
    ) {
        if let Some(at) = at.filter(|at| at.length > 0) {
            self.add(
                read,
                EntryToRead {
                    at,
                    missing: Missing::Damage,
                    said_to_be,
                },
            );
        }
    }

    fn block_of(
        &mut self,
        wanted: EntryToRead,
        read: &VolumeBeingRead,
        object: &Object<'_>,
    ) -> Result<Option<Vec<u8>>, InputError> {
        let length = usize::try_from(read.partitions.block_bytes()).unwrap_or(0);
        object.work().charge_within_the_budget(UNITS_FOR_A_BLOCK)?;
        let mut stored = vec![0u8; length];
        let there =
            read.partitions
                .read_a_block(wanted.at.place, &mut stored, &self.volume, object)?;
        if there == ReadHere::Whole {
            object
                .work()
                .charge_within_the_budget(units_to_check(length))?;
            return Ok(Some(stored));
        }
        self.left.something_was_damaged |= match wanted.missing {
            Missing::Damage => true,
            Missing::Expected => {
                read.partitions
                    .a_table_says_where_it_lies(wanted.at.place, &self.volume, object)?
            }
            Missing::HidesNoFile | Missing::TheEnd => false,
        };
        Ok(None)
    }

    fn note_what_stands_instead(
        &mut self,
        wanted: EntryToRead,
        stored: &[u8],
        read: &VolumeBeingRead,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let tag = Tag::of(stored);
        if tag.is(TERMINATING) {
            self.structure_read_at(wanted.at.place, tag_read(stored, TAG_BYTES), read, object)?;
        } else if tag.is(TERMINAL_ENTRY) {
            self.structure_read_at(
                wanted.at.place,
                tag_read(stored, TERMINAL_ENTRY_BYTES),
                read,
                object,
            )?;
        }
        let is_a_damaged_tag = tag.standing == Standing::NoTag && !is_unrecorded(stored);
        self.left.something_was_damaged |= match wanted.missing {
            Missing::Damage => true,
            Missing::Expected => {
                (is_a_damaged_tag && tag.location == wanted.at.place.block)
                    || read.partitions.a_table_says_where_it_lies(
                        wanted.at.place,
                        &self.volume,
                        object,
                    )?
            }
            Missing::HidesNoFile => is_a_damaged_tag && tag.location == wanted.at.place.block,
            Missing::TheEnd => is_a_damaged_tag,
        };
        Ok(())
    }

    fn note_the_one_that_stands_there(
        &mut self,
        wanted: EntryToRead,
        tag: Tag,
        already_read: &mut StretchesRead,
    ) {
        let key = wanted.at.place.key();
        self.left.for_want_of_room |=
            already_read.next_in(key, key.saturating_add(1)) == NextToRead::NoRoomToNoteIt;
        self.left.something_was_damaged |= !tag.belongs_at(u64::from(wanted.at.place.block));
    }

    fn structure_read_at(
        &self,
        place: Place,
        structure: StructureRead<'_>,
        read: &VolumeBeingRead,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        read.partitions
            .read(structure, place, &self.volume, &self.used, object)
    }

    fn read_a_file_set(
        &mut self,
        wanted: EntryToRead,
        read: &mut VolumeBeingRead,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let block_bytes = read.partitions.block_bytes();
        let Some(wanted) = wanted.past_those_read(&read.file_sets_read, block_bytes) else {
            return Ok(());
        };
        let Some(stored) = self.block_of(wanted, read, object)? else {
            return Ok(());
        };
        let tag = Tag::of(&stored);
        if tag.identifier != FILE_SET {
            return self.note_what_stands_instead(wanted, &stored, read, object);
        }
        self.note_the_one_that_stands_there(wanted, tag, &mut read.file_sets_read);
        let places = [ROOT_AT, NEXT_FILE_SETS_AT, SYSTEM_STREAMS_AT];
        let structure = places
            .into_iter()
            .fold(tag_read(&stored, FILE_SET_BYTES), |structure, at| {
                structure.using(at..at.saturating_add(LONG_DESCRIPTOR_BYTES))
            });
        self.structure_read_at(wanted.at.place, structure, read, object)?;
        self.add(
            read,
            EntryToRead {
                at: AllocationDescriptor::long_at(&stored, ROOT_AT),
                missing: Missing::Damage,
                said_to_be: SaidToBe::ADirectory,
            },
        );
        self.add_if_named(
            read,
            Some(AllocationDescriptor::long_at(&stored, SYSTEM_STREAMS_AT)),
            SaidToBe::ADirectory,
        );
        let more = AllocationDescriptor::long_at(&stored, NEXT_FILE_SETS_AT);
        for next in [
            (more.length > 0).then_some(EntryToRead {
                at: more,
                missing: Missing::Damage,
                said_to_be: SaidToBe::Anything,
            }),
            wanted.after_blocks(1, block_bytes),
        ]
        .into_iter()
        .flatten()
        {
            self.left.for_want_of_room |= !read.file_sets.pushed(next);
        }
        Ok(())
    }

    fn read_an_entry(
        &mut self,
        wanted: EntryToRead,
        read: &mut VolumeBeingRead,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let block_bytes = read.partitions.block_bytes();
        let key = wanted.at.place.key();
        if read.entries_read.end_of_the_one_holding(key).is_some() {
            let is_a_directory = read
                .directories_among_them
                .end_of_the_one_holding(key)
                .is_some();
            self.left.something_was_damaged |= wanted.said_to_be.contradicts(is_a_directory);
        }
        let Some(wanted) = wanted.past_those_read(&read.entries_read, block_bytes) else {
            return Ok(());
        };
        let Some(stored) = self.block_of(wanted, read, object)? else {
            return Ok(());
        };
        let tag = Tag::of(&stored);
        let mut wanted = wanted;
        if let Some(entry) = FileEntry::of(tag.identifier, &stored) {
            self.note_the_one_that_stands_there(wanted, tag, &mut read.entries_read);
            self.left.something_was_damaged |=
                wanted.said_to_be.contradicts(entry.is_a_directory());
            if entry.is_a_directory() {
                let key = wanted.at.place.key();
                self.left.for_want_of_room |= read
                    .directories_among_them
                    .next_in(key, key.saturating_add(1))
                    == NextToRead::NoRoomToNoteIt;
            }
            self.read_what_an_entry_leads_to(&entry, &stored, wanted.at.place, read, object)?;
            if entry.is_followed_by_a_later_one {
                wanted = wanted.with_the_block_after_it(block_bytes);
            }
        } else if tag.is(INDIRECT_ENTRY) {
            let structure =
                tag_read(&stored, INDIRECT_ENTRY_BYTES).using(NEXT_ENTRY_AT..INDIRECT_ENTRY_BYTES);
            self.structure_read_at(wanted.at.place, structure, read, object)?;
            self.note_the_one_that_stands_there(wanted, tag, &mut read.entries_read);
            self.add(
                read,
                EntryToRead {
                    at: AllocationDescriptor::long_at(&stored, NEXT_ENTRY_AT),
                    missing: Missing::Damage,
                    said_to_be: SaidToBe::Anything,
                },
            );
        } else {
            return self.note_what_stands_instead(wanted, &stored, read, object);
        }
        if let Some(next) = wanted.after_blocks(1, block_bytes) {
            self.left.for_want_of_room |= !read.entries.pushed(next);
        }
        Ok(())
    }

    fn read_what_an_entry_leads_to(
        &mut self,
        entry: &FileEntry,
        stored: &[u8],
        lies_in: Place,
        read: &mut VolumeBeingRead,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        self.add_if_named(read, Some(entry.attributes), SaidToBe::Anything);
        self.add_if_named(read, entry.streams, SaidToBe::ADirectory);
        let mut structure = entry.structure_read(stored);
        let contents = contents_of_an_entry(
            &ContentOf {
                entry,
                stored,
                lies_in,
                every_partition_is: None,
                used: &self.used,
            },
            &mut structure,
            &read.partitions,
            &self.volume,
            object,
            &self.memory,
            &mut self.left,
        )?;
        self.structure_read_at(lies_in, structure, read, object)?;
        let Some(contents) = contents else {
            return Ok(());
        };
        if let Some(end) = contents.ends_as_its_extents_say_at {
            match contents.whole.as_far_as(end, &self.memory) {
                Some(shorter) => self.note_what_an_entry_holds(entry, shorter, read, object)?,
                None => self.left.for_want_of_room = true,
            }
        }
        self.note_what_an_entry_holds(entry, contents.whole.without_a_missing_end(), read, object)
    }

    fn note_what_an_entry_holds(
        &mut self,
        entry: &FileEntry,
        contents: Extents,
        read: &mut VolumeBeingRead,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let runs = RunsOfExtents {
            extents: &contents,
            volume: &self.volume,
        };
        let listed_among = if entry.is_a_directory() {
            &mut read.directories_listed
        } else {
            if entry.form != Form::ContentItself
                && let Some(end) = contents.stored_end()
            {
                self.used.read_behind_a_file(
                    end,
                    read.partitions.block_bytes(),
                    &self.volume,
                    object,
                )?;
            }
            &mut self.files
        };
        match listed_among.list(&runs) {
            Listed::Now if entry.is_a_directory() => {
                read.directory = DirectoryListing::of(contents, &self.memory);
                self.left.for_want_of_room |= read.directory.is_none();
            }
            Listed::Now => self.found.push_back(contents),
            Listed::Before => {}
            Listed::NotForWantOfRoom if entry.is_a_directory() => {
                self.left.for_want_of_room = true;
            }
            Listed::NotForWantOfRoom => self.a_file_found_no_room = true,
        }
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
                    let Some(address) = self.volume.address_in_the_data_at(left.starts_at()) else {
                        self.left.something_was_damaged = true;
                        continue;
                    };
                    let mut extents = Extents::within(&self.memory);
                    self.left.for_want_of_room |= !extents.read_on_in(Extent {
                        content: Content::StoredAt(address),
                        length: left.length,
                    });
                    self.list_beside(extents);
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

    pub fn files_listed(self) -> FilesListed {
        self.files
    }

    pub const fn volume(&self) -> &Volume {
        &self.volume
    }

    pub const fn anchor(&self) -> AnchorStanding {
        self.anchor
    }
}

fn tag_read(stored: &[u8], length: usize) -> StructureRead<'_> {
    StructureRead::of(stored.get(..length).unwrap_or_default()).using(0..TAG_BYTES)
}

impl SaidToBe {
    const fn contradicts(self, is_a_directory: bool) -> bool {
        match self {
            Self::ADirectory => !is_a_directory,
            Self::NoDirectory => is_a_directory,
            Self::Anything => false,
        }
    }
}

impl EntryToRead {
    const fn named_as_a_parent(identifier: &FileIdentifier) -> Self {
        Self {
            at: identifier.entry,
            missing: Missing::HidesNoFile,
            said_to_be: SaidToBe::Anything,
        }
    }

    const fn named_by(identifier: &FileIdentifier) -> Self {
        if identifier.was_deleted {
            return Self {
                at: identifier.entry,
                missing: Missing::Expected,
                said_to_be: SaidToBe::Anything,
            };
        }
        Self {
            at: identifier.entry,
            missing: Missing::Damage,
            said_to_be: if identifier.is_a_directory {
                SaidToBe::ADirectory
            } else {
                SaidToBe::NoDirectory
            },
        }
    }

    fn with_the_block_after_it(self, block_bytes: u64) -> Self {
        let two_blocks = u32::try_from(block_bytes.saturating_mul(2)).unwrap_or(u32::MAX);
        Self {
            at: AllocationDescriptor {
                length: self.at.length.max(two_blocks),
                ..self.at
            },
            ..self
        }
    }

    fn past_those_read(self, already_read: &StretchesRead, block_bytes: u64) -> Option<Self> {
        let key = self.at.place.key();
        let Some(end) = already_read.end_of_the_one_holding(key) else {
            return Some(self);
        };
        self.after_blocks(end.saturating_sub(key), block_bytes)
    }

    fn after_blocks(self, blocks: u64, block_bytes: u64) -> Option<Self> {
        let passed = u32::try_from(blocks.checked_mul(block_bytes)?).ok()?;
        let length = self.at.length.checked_sub(passed)?;
        (length > 0).then_some(Self {
            at: AllocationDescriptor {
                length,
                place: Place {
                    block: self
                        .at
                        .place
                        .block
                        .checked_add(u32::try_from(blocks).ok()?)?,
                    ..self.at.place
                },
                ..self.at
            },
            missing: Missing::TheEnd,
            said_to_be: SaidToBe::Anything,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    const SECTOR_BYTES: usize = 2_048;

    fn listed_after_a_reader_left(
        left: &[u8],
        room_to_note_it: &BoundedMemory,
    ) -> (u64, bool, LeftUnread) {
        let object = Object::held(vec![0; 40 * SECTOR_BYTES], WorkMeter::unlimited());
        let volume = Volume {
            starts_at: 0,
            sectors_before_the_object: 0,
            sector_bytes: 2_048,
            block_bytes: 2_048,
            object_length: 40 * 2_048,
        };
        let memory = BoundedMemory::bounded_by(None);
        let used = StructuresUsed::told_to(None, room_to_note_it);
        let files = FilesListed::within(&memory);
        let mut listing = UdfListing::of(volume, 0, files, &memory, used.clone(), &object).unwrap();
        assert!(!listing.left_unread().for_want_of_room);
        used.read(StructureRead::of(left), 0, &volume, &object)
            .unwrap();
        let spent_before = object.work().spent();
        let is_handed_on = listing.next_file(&object).unwrap().is_some();
        let spent = object.work().spent().saturating_sub(spent_before);
        (spent, is_handed_on, listing.left_unread())
    }

    #[test]
    fn content_a_reader_left_is_handed_on_and_charged_or_the_room_for_it_is_named() {
        let content: Vec<u8> = (0..100).collect();
        let room = BoundedMemory::bounded_by(None);
        let no_room = BoundedMemory::bounded_by(Some(50));

        let (spent_on_nothing, nothing, _) = listed_after_a_reader_left(&[0; 100], &room);
        assert!(!nothing);

        let (spent, is_handed_on, left) = listed_after_a_reader_left(&content, &room);
        assert!(is_handed_on);
        assert!(!left.for_want_of_room);
        assert!(spent >= spent_on_nothing.saturating_add(UNITS_FOR_CONTENT_LEFT.max(16)));

        let (_, is_handed_on, left) = listed_after_a_reader_left(&content, &no_room);
        assert!(!is_handed_on);
        assert!(left.for_want_of_room);
    }

    #[test]
    fn what_two_structures_left_side_by_side_is_handed_on_as_one_file() {
        let object = Object::held(vec![1; 40 * SECTOR_BYTES], WorkMeter::unlimited());
        let volume = Volume {
            starts_at: 0,
            sectors_before_the_object: 0,
            sector_bytes: 2_048,
            block_bytes: 2_048,
            object_length: 40 * 2_048,
        };
        let memory = BoundedMemory::bounded_by(None);
        let used = StructuresUsed::told_to(None, &memory);
        let files = FilesListed::within(&memory);
        let mut listing = UdfListing::of(volume, 0, files, &memory, used.clone(), &object).unwrap();
        let left: Vec<u8> = (1..=60).collect();
        for address in [4_000, 4_060] {
            used.read(StructureRead::of(&left), address, &volume, &object)
                .unwrap();
        }

        assert!(listing.next_file(&object).unwrap().is_none());
        let across = listing
            .next_file_or_what_lies_across_structures(&object)
            .unwrap();
        assert_eq!(across.map(|extents| extents.length()), Some(120));
    }
}
