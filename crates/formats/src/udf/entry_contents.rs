use debar_platform::input::InputError;

use crate::held_bytes::BoundedMemory;
use crate::iso_9660::stretches_read::{NextToRead, StretchesRead};
use crate::iso_9660::structures_used::{StructureRead, StructuresUsed};
use crate::iso_9660::volume::Volume;
use crate::iso_9660::volume_listing::LeftUnread;
use crate::little_endian::Fields;
use crate::object::Object;
use crate::udf::descriptor_tags::{ALLOCATION_EXTENT, Tag, units_to_check};
use crate::udf::extents::{Content, Extent, Extents, ReadHere};
use crate::udf::file_entries::{AllocationDescriptor, FileEntry, Form, Place, Recorded};
use crate::udf::partitions::{Partitions, Placed, StretchOfBlocks};

const LIST_LENGTH_AT: usize = 20;
const LIST_AT: usize = 24;
const UNITS_FOR_A_DESCRIPTOR: u64 = 8;

pub struct ContentOf<'e> {
    pub entry: &'e FileEntry,
    pub stored: &'e [u8],
    pub lies_in: Place,
    pub every_partition_is: Option<u16>,
    pub used: &'e StructuresUsed,
}

pub struct ContentsStated {
    pub whole: Extents,
    pub ends_as_its_extents_say_at: Option<u64>,
}

enum AfterAList {
    Ended,
    GoesOnAt(AllocationDescriptor),
}

struct Gathered<'g, 'o> {
    of: &'g ContentOf<'g>,
    partitions: &'g Partitions,
    volume: &'g Volume,
    object: &'g Object<'o>,
    left: &'g mut LeftUnread,
    contents: Extents,
    ends_as_its_extents_say_at: Option<u64>,
}

pub fn contents_of_an_entry(
    of: &ContentOf<'_>,
    its_structure: &mut StructureRead<'_>,
    partitions: &Partitions,
    volume: &Volume,
    object: &Object<'_>,
    memory: &BoundedMemory,
    left: &mut LeftUnread,
) -> Result<Option<ContentsStated>, InputError> {
    let Some(descriptors) = of.entry.descriptors_in(of.stored) else {
        left.something_was_damaged = true;
        return Ok(None);
    };
    let mut gathered = Gathered {
        of,
        partitions,
        volume,
        object,
        left,
        contents: Extents::within(memory),
        ends_as_its_extents_say_at: None,
    };
    match of.entry.form {
        Form::ContentItself => gathered.add_what_the_entry_holds(memory)?,
        Form::Short | Form::Long | Form::Extended => {
            gathered.add_the_lists(descriptors, its_structure, memory)?;
        }
        Form::Unknown => {
            gathered.left.something_was_damaged = true;
            return Ok(None);
        }
    }
    let Gathered {
        mut contents,
        left,
        ends_as_its_extents_say_at,
        ..
    } = gathered;
    left.something_was_damaged |= contents.length() < of.entry.content_length;
    contents.cut_to(of.entry.content_length);
    Ok(Some(ContentsStated {
        whole: contents,
        ends_as_its_extents_say_at,
    }))
}

impl Gathered<'_, '_> {
    fn add(&mut self, place: Place, length: u64) -> Result<(), InputError> {
        let partition = self.of.every_partition_is.unwrap_or(place.partition);
        let placed = self.partitions.place(
            partition,
            StretchOfBlocks {
                block: place.block,
                length,
            },
            self.volume,
            self.object,
            &mut self.contents,
        )?;
        match placed {
            Placed::Whole => {}
            Placed::SomeIsMissing => self.left.something_was_damaged = true,
            Placed::NoRoom => self.left.for_want_of_room = true,
        }
        Ok(())
    }

    fn add_what_the_entry_holds(&mut self, memory: &BoundedMemory) -> Result<(), InputError> {
        let entry = self.of.entry;
        self.left.something_was_damaged |=
            entry.content_length < u64::try_from(entry.descriptors_length).unwrap_or(u64::MAX);
        let mut entry_itself = Extents::within(memory);
        let end = entry
            .descriptors_at
            .saturating_add(entry.descriptors_length);
        let placed = self.partitions.place(
            self.of.lies_in.partition,
            StretchOfBlocks {
                block: self.of.lies_in.block,
                length: u64::try_from(end).unwrap_or(u64::MAX),
            },
            self.volume,
            self.object,
            &mut entry_itself,
        )?;
        self.left.for_want_of_room |= placed == Placed::NoRoom;
        let mut position = u64::try_from(entry.descriptors_at).unwrap_or(u64::MAX);
        while let Some(extent) = entry_itself.extent_at(position) {
            self.left.for_want_of_room |= !self.contents.read_on_in(extent);
            position = position.saturating_add(extent.length);
        }
        Ok(())
    }

    fn add_the_lists(
        &mut self,
        descriptors: &[u8],
        its_structure: &mut StructureRead<'_>,
        memory: &BoundedMemory,
    ) -> Result<(), InputError> {
        let starts_at = self.of.entry.descriptors_at;
        let mut next = match self.add_a_list(descriptors, starts_at, its_structure)? {
            AfterAList::Ended => return Ok(()),
            AfterAList::GoesOnAt(next) => next,
        };
        let mut lists_read = StretchesRead::within(memory);
        let mut block = vec![0u8; self.of.stored.len()];
        loop {
            let place = Place {
                partition: self.of.every_partition_is.unwrap_or(next.place.partition),
                ..next.place
            };
            let key = place.key();
            match lists_read.next_in(key, key.saturating_add(1)) {
                NextToRead::Stretch { .. } => {}
                NextToRead::Nothing => {
                    self.left.something_was_damaged = true;
                    return Ok(());
                }
                NextToRead::NoRoomToNoteIt => {
                    self.left.for_want_of_room = true;
                    return Ok(());
                }
            }
            self.object
                .work()
                .charge_within_the_budget(units_to_check(block.len()))?;
            let is_there =
                self.partitions
                    .read_a_block(place, &mut block, self.volume, self.object)?
                    == ReadHere::Whole;
            let tag = Tag::of(&block);
            if !is_there || tag.identifier != ALLOCATION_EXTENT {
                self.left.something_was_damaged = true;
                return Ok(());
            }
            let length =
                usize::try_from(Fields::of(&block).u32_at(LIST_LENGTH_AT)).unwrap_or(usize::MAX);
            let list = LIST_AT
                .checked_add(length)
                .and_then(|end| block.get(LIST_AT..end));
            self.left.something_was_damaged |=
                !tag.is_sound() || list.is_none() || tag.location != place.block;
            let list = list.unwrap_or_default();
            let end = LIST_AT.saturating_add(list.len());
            let mut structure =
                StructureRead::of(block.get(..end).unwrap_or_default()).using(0..LIST_AT);
            let after = self.add_a_list(list, LIST_AT, &mut structure)?;
            self.partitions
                .read(structure, place, self.volume, self.of.used, self.object)?;
            next = match after {
                AfterAList::Ended => return Ok(()),
                AfterAList::GoesOnAt(next) => next,
            };
        }
    }

    fn name_what_follows_the_last(&mut self, rest: Option<&[u8]>) -> Result<(), InputError> {
        let rest = rest.unwrap_or_default();
        self.object
            .work()
            .charge_within_the_budget(units_to_check(rest.len()))?;
        self.left.something_was_damaged |= rest.iter().any(|byte| *byte != 0);
        Ok(())
    }

    fn add_a_list(
        &mut self,
        descriptors: &[u8],
        starts_at: usize,
        structure: &mut StructureRead<'_>,
    ) -> Result<AfterAList, InputError> {
        let form = self.of.entry.form;
        let Some(bytes) = form.descriptor_bytes() else {
            return Ok(AfterAList::Ended);
        };
        for (stored, end) in descriptors
            .chunks_exact(bytes)
            .zip((bytes..).step_by(bytes))
        {
            self.object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_DESCRIPTOR)?;
            let descriptor = form.descriptor_of(stored, self.of.lies_in.partition);
            let lies_in = starts_at.saturating_add(end.saturating_sub(bytes));
            let its_bytes = lies_in..lies_in.saturating_add(bytes);
            if descriptor.length == 0 {
                structure.used(its_bytes);
                self.name_what_follows_the_last(descriptors.get(end..))?;
                return Ok(AfterAList::Ended);
            }
            let wanted = self
                .of
                .entry
                .content_length
                .saturating_sub(self.contents.length());
            let block_bytes = self.partitions.block_bytes();
            let stated = u64::from(descriptor.length);
            self.left.something_was_damaged |= descriptor.recorded == Recorded::AsStored
                && stated > wanted
                && (wanted == 0 || stated != wanted.next_multiple_of(block_bytes));
            self.left.something_was_damaged |= wanted > 0
                && descriptor.recorded != Recorded::MoreDescriptors
                && self.contents.length().checked_rem(block_bytes) != Some(0);
            match descriptor.recorded {
                Recorded::MoreDescriptors => {
                    structure.used(its_bytes);
                    self.name_what_follows_the_last(descriptors.get(end..))?;
                    return Ok(AfterAList::GoesOnAt(descriptor));
                }
                Recorded::AsStored if wanted > 0 => {
                    structure.used(its_bytes);
                    let another_follows = descriptors.get(end..).is_some_and(|rest| {
                        form.descriptor_of(rest, self.of.lies_in.partition).length > 0
                    });
                    let goes_on_in_its_last_block = !another_follows
                        && stated < wanted
                        && wanted <= stated.next_multiple_of(block_bytes);
                    if goes_on_in_its_last_block {
                        self.ends_as_its_extents_say_at =
                            Some(self.contents.length().saturating_add(stated));
                        self.add(descriptor.place, wanted)?;
                    } else {
                        self.add(descriptor.place, stated.min(wanted))?;
                    }
                }
                Recorded::NotWritten if wanted > 0 => {
                    self.left.for_want_of_room |= !self.contents.read_on_in(Extent {
                        content: Content::Unwritten,
                        length: u64::from(descriptor.length).min(wanted),
                    });
                }
                Recorded::AsStored | Recorded::NotWritten => return Ok(AfterAList::Ended),
            }
            if self.left.for_want_of_room {
                return Ok(AfterAList::Ended);
            }
        }
        Ok(AfterAList::Ended)
    }
}
