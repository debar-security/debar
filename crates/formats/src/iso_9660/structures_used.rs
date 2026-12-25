use std::borrow::Cow;
use std::cell::RefCell;
use std::ops::Range;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes as _};

use crate::accounts::{Accounts, JudgedWhole, RawSectors};
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::iso_9660::placement::Descriptor;
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, SYSTEM_AREA_SECTORS, Volume};
use crate::object::Object;
use crate::strided_bytes::Strided;
use crate::udf::extents::is_one_byte_repeated;

pub const LONGEST_LEFT_IN_A_STRUCTURE: usize = 72;
const LONGEST_HEADER_OF_A_FIELD: usize = 4;
const LONGEST_PADDING_OF_A_FIELD: usize = 1;
const UNITS_FOR_A_STRUCTURE: u64 = 12;
const BYTES_JUDGED_FOR_A_UNIT: u64 = 16;
const ZEROS: [u8; 32] = [0; 32];
const UNITS_TO_READ_BEHIND_A_FILE: u64 = 12;
const BYTES_READ_BEHIND_A_FILE_FOR_A_UNIT: u64 = 32;

pub struct StructureRead<'b> {
    stored: Cow<'b, [u8]>,
    used: Vec<Range<usize>>,
    fields: Vec<Range<usize>>,
}

impl<'b> StructureRead<'b> {
    pub const fn of(stored: &'b [u8]) -> Self {
        Self {
            stored: Cow::Borrowed(stored),
            used: Vec::new(),
            fields: Vec::new(),
        }
    }

    pub fn used(&mut self, bytes: Range<usize>) {
        if bytes.is_empty() {
            return;
        }
        if let Some(last) = self.used.last_mut()
            && last.end == bytes.start
        {
            last.end = bytes.end;
        } else {
            self.used.push(bytes);
        }
    }

    #[must_use]
    pub fn using(mut self, bytes: Range<usize>) -> Self {
        self.used(bytes);
        self
    }

    pub fn holds_a_field(&mut self, content: Range<usize>) {
        if self.is_content(&content) {
            self.fields.push(content);
        }
    }

    #[must_use]
    pub fn holding_a_field(mut self, content: Range<usize>) -> Self {
        self.holds_a_field(content);
        self
    }

    fn is_content(&self, bytes: &Range<usize>) -> bool {
        self.stored.get(bytes.clone()).is_some_and(holds_content)
    }

    pub fn kept(self) -> StructureRead<'static> {
        StructureRead {
            stored: Cow::Owned(self.stored.into_owned()),
            used: self.used,
            fields: self.fields,
        }
    }

    fn units_to_judge(&self) -> u64 {
        let used: usize = self.used.iter().map(ExactSizeIterator::len).sum();
        let left = self.stored.len().saturating_sub(used);
        as_u64(left)
            .div_ceil(BYTES_JUDGED_FOR_A_UNIT)
            .saturating_add(UNITS_FOR_A_STRUCTURE)
    }

    fn content_nobody_used(&mut self) -> Vec<Range<usize>> {
        self.used.sort_unstable_by_key(|used| used.start);
        let its_end = self.stored.len()..self.stored.len();
        let mut from = 0usize;
        let mut content = Vec::new();
        for used in self.used.iter().chain([&its_end]) {
            let between = from..used.start;
            if self.is_content(&between) {
                self.add_the_content_between(between, &mut content);
            }
            from = from.max(used.end);
        }
        content
    }

    fn add_the_content_between(&self, between: Range<usize>, content: &mut Vec<Range<usize>>) {
        let fields = || {
            self.fields
                .iter()
                .filter(|field| between.start <= field.start && field.end <= between.end)
                .cloned()
        };
        let is_one_field_and_its_header = fields().any(|field| {
            field.start <= between.start.saturating_add(LONGEST_HEADER_OF_A_FIELD)
                && between.end <= field.end.saturating_add(LONGEST_PADDING_OF_A_FIELD)
        });
        content.extend(fields());
        if !is_one_field_and_its_header {
            content.push(between);
        }
    }
}

fn holds_content(left: &[u8]) -> bool {
    left.len() > LONGEST_LEFT_IN_A_STRUCTURE
        && without_the_zeros_around_it(left).len() > LONGEST_LEFT_IN_A_STRUCTURE
        && !is_one_byte_repeated(left)
}

fn without_the_zeros_around_it(mut left: &[u8]) -> &[u8] {
    while let Some((&ZEROS, rest)) = left.split_first_chunk() {
        left = rest;
    }
    while let Some((rest, &ZEROS)) = left.split_last_chunk() {
        left = rest;
    }
    let is_written = |byte: &u8| *byte != 0;
    let from = left.iter().position(is_written).unwrap_or(left.len());
    let written = left.get(from..).unwrap_or_default();
    let end = written
        .iter()
        .rposition(is_written)
        .map_or(0, |last| last.saturating_add(1));
    written.get(..end).unwrap_or_default()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentLeft {
    pub address: u64,
    pub run: Strided,
}

#[derive(Debug, PartialEq, Eq)]
pub enum NextLeft {
    Content(ContentLeft),
    Nothing,
    MoreThanThereWasRoomFor,
}

struct ContentLeftByReaders {
    in_order: ChargedList<ContentLeft>,
    had_room: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PieceThere {
    address: u64,
    length: u64,
}

#[derive(Clone)]
pub struct StructuresUsed {
    accounts: Option<Accounts>,
    left: Rc<RefCell<ContentLeftByReaders>>,
}

impl StructuresUsed {
    pub fn told_to(accounts: Option<&Accounts>, memory: &BoundedMemory) -> Self {
        Self {
            accounts: accounts.cloned(),
            left: Rc::new(RefCell::new(ContentLeftByReaders {
                in_order: ChargedList::within(memory),
                had_room: true,
            })),
        }
    }

    pub fn read(
        &self,
        structure: StructureRead<'_>,
        address: u64,
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        self.read_in_pieces(structure, volume, object, |at, wanted| {
            Ok(Some((address.saturating_add(at), wanted)))
        })
    }

    pub fn read_in_pieces(
        &self,
        mut structure: StructureRead<'_>,
        volume: &Volume,
        object: &Object<'_>,
        piece_at: impl Fn(u64, u64) -> Result<Option<(u64, u64)>, InputError>,
    ) -> Result<(), InputError> {
        object
            .work()
            .charge_within_the_budget(structure.units_to_judge())?;
        let each_piece = |bytes: Range<usize>, note: &dyn Fn(PieceThere)| {
            let (mut at, end) = (as_u64(bytes.start), as_u64(bytes.end));
            while at < end {
                let Some((address, there)) = piece_at(at, end.saturating_sub(at))? else {
                    return Ok(());
                };
                let length = there.min(end.saturating_sub(at));
                if length == 0 {
                    return Ok(());
                }
                note(PieceThere { address, length });
                at = at.saturating_add(length);
            }
            Ok(())
        };
        let mut content = structure.content_nobody_used();
        for left in &content {
            each_piece(left.clone(), &|piece| self.was_left(piece, volume))?;
        }
        content.sort_unstable_by_key(|left| left.start);
        content.push(structure.stored.len()..structure.stored.len());
        let mut from = 0usize;
        for left in content {
            each_piece(from..left.start, &|piece| self.was_used(piece, volume))?;
            from = from.max(left.end);
        }
        Ok(())
    }

    fn was_used(&self, piece: PieceThere, volume: &Volume) {
        if let Some(accounts) = &self.accounts {
            volume
                .run_from(piece.address, piece.length)
                .each_window(&mut |window| {
                    accounts.read_as_structure(window);
                    true
                });
        }
    }

    fn was_left(&self, piece: PieceThere, volume: &Volume) {
        let mut left = self.left.borrow_mut();
        let there_was_room = left.in_order.pushed(ContentLeft {
            address: piece.address,
            run: volume.run_from(piece.address, piece.length),
        });
        left.had_room &= there_was_room;
    }

    pub fn next_left(&self) -> NextLeft {
        let mut left = self.left.borrow_mut();
        match left.in_order.pop() {
            Some(content) => NextLeft::Content(content),
            None if left.had_room => NextLeft::Nothing,
            None => NextLeft::MoreThanThereWasRoomFor,
        }
    }

    pub fn read_behind_a_file(
        &self,
        address: u64,
        block_bytes: u64,
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let rest = address
            .next_multiple_of(block_bytes.max(1))
            .saturating_sub(address);
        if rest == 0 {
            return Ok(());
        }
        object.work().charge_within_the_budget(
            UNITS_TO_READ_BEHIND_A_FILE
                .saturating_add(rest.div_ceil(BYTES_READ_BEHIND_A_FILE_FOR_A_UNIT)),
        )?;
        let mut stored = vec![0u8; usize::try_from(rest).unwrap_or(0)];
        let there = volume.read_what_is_there(address, &mut stored, object)?;
        self.read(StructureRead::of(there), address, volume, object)
    }

    pub fn the_whole_object_is_judged(&self, object: &Object<'_>) {
        if let Some(accounts) = &self.accounts {
            accounts.is_to_be_judged_whole(JudgedWhole {
                from: 0,
                end: object.length(),
                sectors: Some(RawSectors::OF_AN_IMAGE_OF_DATA_ALONE),
            });
        }
    }

    pub fn volume_is_judged(
        &self,
        volume: &Volume,
        stated_blocks: u32,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let Some(accounts) = &self.accounts else {
            return Ok(());
        };
        let sectors = RawSectors {
            data_starts_at: volume.starts_at,
            data_bytes: SECTOR_DATA_BYTES,
            sector_bytes: volume.sector_bytes,
        };
        let judged = if the_object_begins_an_image(volume, object)? {
            JudgedWhole {
                from: 0,
                end: object.length(),
                sectors: Some(sectors),
            }
        } else {
            JudgedWhole {
                from: volume.starts_at,
                end: volume.place_of(volume.address_of(u64::from(stated_blocks))),
                sectors: Some(sectors),
            }
        };
        accounts.is_to_be_judged_whole(judged);
        Ok(())
    }
}

fn as_u64(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

fn the_object_begins_an_image(volume: &Volume, object: &Object<'_>) -> Result<bool, InputError> {
    let in_sectors_of = |sector_bytes: u64| Volume {
        starts_at: volume
            .starts_at
            .checked_rem(volume.sector_bytes)
            .filter(|_| sector_bytes == volume.sector_bytes)
            .unwrap_or(0),
        sector_bytes,
        ..*volume
    };
    for from_its_start in [volume.sector_bytes, SECTOR_DATA_BYTES].map(in_sectors_of) {
        if from_its_start.starts_at == volume.starts_at {
            return Ok(true);
        }
        let first = Descriptor::read(object, &from_its_start, SYSTEM_AREA_SECTORS)?;
        if first
            .is_some_and(|first| first.is_of_the_standard() || first.belongs_to_another_standard())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VOLUME: Volume = Volume {
        starts_at: 0,
        sector_bytes: 2_352,
        block_bytes: 2_048,
        object_length: 100_000,
    };

    fn piece_at(address: u64) -> PieceThere {
        PieceThere {
            address,
            length: 100,
        }
    }

    #[test]
    fn what_a_reader_left_is_told_or_that_there_was_no_room_to_note_it() {
        let there_is_room = StructuresUsed::told_to(None, &BoundedMemory::bounded_by(None));
        there_is_room.was_left(piece_at(2_000), &VOLUME);

        assert_eq!(
            there_is_room.next_left(),
            NextLeft::Content(ContentLeft {
                address: 2_000,
                run: VOLUME.run_from(2_000, 100),
            })
        );
        assert_eq!(there_is_room.next_left(), NextLeft::Nothing);

        let there_is_none = StructuresUsed::told_to(None, &BoundedMemory::bounded_by(Some(50)));
        there_is_none.was_left(piece_at(0), &VOLUME);

        assert_eq!(there_is_none.next_left(), NextLeft::MoreThanThereWasRoomFor);
    }

    #[test]
    fn content_left_is_what_no_field_used_and_neighbours_are_one_stretch() {
        let stored: Vec<u8> = (0..=255).collect();
        let left_of = |used: &[Range<usize>]| {
            let each = used.iter().cloned();
            each.fold(StructureRead::of(&stored), StructureRead::using)
                .content_nobody_used()
        };

        assert_eq!(left_of(&[]), vec![0..256]);
        assert_eq!(left_of(&[0..100, 172..200]).len(), 0);
        assert_eq!(left_of(&[0..100, 173..200]), vec![100..173]);
        assert_eq!(left_of(&[200..256, 0..4, 2..10, 90..90]), vec![10..200]);
    }

    #[test]
    fn zeros_around_a_stretch_and_one_byte_repeated_are_no_content() {
        let mut stored = [0u8; 200];
        stored[60..132].fill(b'k');
        stored[60] = b'j';
        assert!(!holds_content(&stored));

        stored[132] = b'k';
        assert!(holds_content(&stored));
        assert!(!holds_content(&[b' '; 200]));
    }
}
