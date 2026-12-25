use debar_platform::input::InputError;

use crate::held_bytes::{BoundedMemory, ChargedRoom};
use crate::iso_9660::structures_used::{StructureRead, StructuresUsed};
use crate::iso_9660::volume::Volume;
use crate::iso_9660::volume_listing::LeftUnread;
use crate::little_endian::Fields;
use crate::object::Object;
use crate::udf::descriptor_tags::{FILE_IDENTIFIER, Standing, Tag, units_to_check};
use crate::udf::extents::Extents;
use crate::udf::file_entries::AllocationDescriptor;

const WINDOW_BYTES: usize = 32 * 1024;
const FIXED_BYTES: usize = 38;
const CHARACTERISTICS_AT: usize = 18;
const NAME_LENGTH_AT: usize = 19;
const ENTRY_AT: usize = 20;
const WRITER_USE_LENGTH_AT: usize = 36;
const ALIGNED_TO: usize = 4;
const DIRECTORY: u8 = 2;
const DELETED: u8 = 4;
const PARENT: u8 = 8;
const UNITS_FOR_AN_IDENTIFIER: u64 = 16;
const UNITS_FOR_A_PLACE_SEARCHED: u64 = 4;

pub struct DirectoryListing {
    contents: Extents,
    window: Vec<u8>,
    window_starts_at: u64,
    at: u64,
    _room: ChargedRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentifier {
    pub entry: AllocationDescriptor,
    pub was_deleted: bool,
    pub is_the_parent: bool,
    pub is_a_directory: bool,
}

impl DirectoryListing {
    pub fn of(contents: Extents, memory: &BoundedMemory) -> Option<Self> {
        let window_bytes = usize::try_from(contents.length())
            .unwrap_or(usize::MAX)
            .min(WINDOW_BYTES);
        let room = memory.room_for(u64::try_from(window_bytes).unwrap_or(u64::MAX))?;
        Some(Self {
            contents,
            window: Vec::with_capacity(window_bytes),
            window_starts_at: 0,
            at: 0,
            _room: room,
        })
    }

    pub fn next(
        &mut self,
        volume: &Volume,
        used: &StructuresUsed,
        object: &Object<'_>,
        left: &mut LeftUnread,
    ) -> Result<Option<FileIdentifier>, InputError> {
        let mut standing_in_its_place = true;
        loop {
            let place = self.at;
            let Some(head) = self.bytes_at(place, FIXED_BYTES, volume, object)? else {
                left.something_was_damaged |= standing_in_its_place && self.is_unfinished();
                return Ok(None);
            };
            if standing_in_its_place {
                object
                    .work()
                    .charge_within_the_budget(UNITS_FOR_AN_IDENTIFIER)?;
            } else {
                object
                    .work()
                    .charge_within_the_budget(UNITS_FOR_A_PLACE_SEARCHED)?;
            }
            let tag = Tag::of(head);
            if tag.identifier == FILE_IDENTIFIER
                && (tag.standing != Standing::NoTag || standing_in_its_place)
            {
                let length = length_of(head);
                object
                    .work()
                    .charge_within_the_budget(units_to_check(length))?;
                if let Some(whole) = self.bytes_at(place, length, volume, object)? {
                    let is_sound = Tag::of(whole).is_sound();
                    let identifier = identifier_in(whole);
                    left.something_was_damaged |= !is_sound;
                    let next = if tag.standing == Standing::NoTag {
                        ALIGNED_TO
                    } else {
                        length
                    };
                    self.at = place.saturating_add(u64::try_from(next).unwrap_or(u64::MAX));
                    let from =
                        usize::try_from(place.saturating_sub(self.window_starts_at)).unwrap_or(0);
                    let whole = self
                        .window
                        .get(from..from.saturating_add(length))
                        .unwrap_or_default();
                    self.contents.structure_read_in(
                        structure_of(whole),
                        place,
                        volume,
                        used,
                        object,
                    )?;
                    return Ok(Some(identifier));
                }
            }
            if standing_in_its_place {
                left.something_was_damaged = true;
                standing_in_its_place = false;
            }
            self.at = place.saturating_add(4);
        }
    }

    fn is_unfinished(&self) -> bool {
        self.at < self.contents.length()
    }

    fn bytes_at(
        &mut self,
        at: u64,
        length: usize,
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<Option<&[u8]>, InputError> {
        let wanted = u64::try_from(length).unwrap_or(u64::MAX);
        let is_there = at
            .checked_add(wanted)
            .is_some_and(|end| end <= self.contents.length());
        if !is_there || length > WINDOW_BYTES {
            return Ok(None);
        }
        let window_ends_at = self
            .window_starts_at
            .saturating_add(u64::try_from(self.window.len()).unwrap_or(u64::MAX));
        if at < self.window_starts_at || at.saturating_add(wanted) > window_ends_at {
            let here = self.contents.length().saturating_sub(at);
            self.window.resize(
                usize::try_from(here)
                    .unwrap_or(usize::MAX)
                    .min(WINDOW_BYTES),
                0,
            );
            self.window_starts_at = at;
            let read = self
                .contents
                .read_up_to(at, &mut self.window, volume, object)?;
            self.window.truncate(read);
        }
        let from = usize::try_from(at.saturating_sub(self.window_starts_at)).unwrap_or(usize::MAX);
        Ok(from
            .checked_add(length)
            .and_then(|end| self.window.get(from..end)))
    }
}

fn length_of(head: &[u8]) -> usize {
    let name = head.get(NAME_LENGTH_AT).copied().unwrap_or(0);
    let writer_use = Fields::of(head).u16_at(WRITER_USE_LENGTH_AT);
    FIXED_BYTES
        .saturating_add(usize::from(writer_use))
        .saturating_add(usize::from(name))
        .next_multiple_of(ALIGNED_TO)
}

fn structure_of(whole: &[u8]) -> StructureRead<'_> {
    let writer_use = usize::from(Fields::of(whole).u16_at(WRITER_USE_LENGTH_AT));
    StructureRead::of(whole)
        .using(0..FIXED_BYTES)
        .using(FIXED_BYTES.saturating_add(writer_use)..whole.len())
}

fn identifier_in(whole: &[u8]) -> FileIdentifier {
    let characteristics = whole.get(CHARACTERISTICS_AT).copied().unwrap_or(0);
    FileIdentifier {
        entry: AllocationDescriptor::long_at(whole, ENTRY_AT),
        was_deleted: characteristics & DELETED != 0,
        is_the_parent: characteristics & PARENT != 0,
        is_a_directory: characteristics & DIRECTORY != 0,
    }
}
