use std::borrow::Cow;
use std::cell::RefCell;
use std::ops::Range;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes as _};

use crate::accounts::{Accounts, JudgedWhole, RawSectors};
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::iso_9660::left_beside_structures::LeftBesideStructures;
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

    fn stretches_nobody_used(&mut self) -> Vec<Range<usize>> {
        self.used.sort_unstable_by_key(|used| used.start);
        let its_end = self.stored.len()..self.stored.len();
        let mut from = 0usize;
        let mut stretches: Vec<Range<usize>> = Vec::new();
        for used in self.used.iter().chain([&its_end]) {
            if from < used.start {
                match stretches.last_mut() {
                    Some(last) if self.only_zeros_lie_in(last.end..from) => last.end = used.start,
                    _ => stretches.push(from..used.start),
                }
            }
            from = from.max(used.end);
        }
        stretches
    }

    fn only_zeros_lie_in(&self, bytes: Range<usize>) -> bool {
        bytes.len() <= LONGEST_LEFT_IN_A_STRUCTURE && self.stored.get(bytes).is_some_and(are_zeros)
    }

    fn is_blank(&self, stretch: &Range<usize>) -> bool {
        self.stored
            .get(stretch.clone())
            .is_none_or(|stored| written_in(stored).is_empty())
    }

    fn reaches_an_edge(&self, stretch: &Range<usize>) -> bool {
        self.only_zeros_lie_in(0..stretch.start)
            || self.only_zeros_lie_in(stretch.end..self.stored.len())
    }

    fn content_among(&self, stretches: &[Range<usize>]) -> Vec<Range<usize>> {
        let mut content = Vec::new();
        for between in stretches.iter().filter(|between| self.is_content(between)) {
            self.add_the_content_between(between.clone(), &mut content);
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

pub fn are_zeros(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

fn holds_content(left: &[u8]) -> bool {
    left.len() > LONGEST_LEFT_IN_A_STRUCTURE
        && written_in(left).len() > LONGEST_LEFT_IN_A_STRUCTURE
        && !is_one_byte_repeated(left)
}

pub fn written_in(stored: &[u8]) -> Range<usize> {
    let mut left = stored;
    while let Some((&ZEROS, rest)) = left.split_first_chunk() {
        left = rest;
    }
    let blank_before = stored.len().saturating_sub(left.len());
    while let Some((rest, &ZEROS)) = left.split_last_chunk() {
        left = rest;
    }
    let is_written = |byte: &u8| *byte != 0;
    let first = left.iter().position(is_written);
    let end = left
        .iter()
        .rposition(is_written)
        .map_or(0, |last| last.saturating_add(1));
    let within = |at: usize| blank_before.saturating_add(at);
    within(first.unwrap_or(end))..within(end)
}

#[derive(Debug, PartialEq, Eq)]
pub enum NextLeft {
    Content(Strided),
    Nothing,
    MoreThanThereWasRoomFor,
}

struct ContentLeftByReaders {
    in_order: ChargedList<Strided>,
    had_room: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PieceThere {
    at: usize,
    address: u64,
    length: u64,
}

#[derive(Clone)]
pub struct StructuresUsed {
    accounts: Option<Accounts>,
    left: Rc<RefCell<ContentLeftByReaders>>,
    beside_structures: Rc<RefCell<LeftBesideStructures>>,
}

impl StructuresUsed {
    pub fn told_to(accounts: Option<&Accounts>, memory: &BoundedMemory) -> Self {
        Self {
            accounts: accounts.cloned(),
            left: Rc::new(RefCell::new(ContentLeftByReaders {
                in_order: ChargedList::within(memory),
                had_room: true,
            })),
            beside_structures: accounts.map_or_else(
                || Rc::new(RefCell::new(LeftBesideStructures::within(memory))),
                Accounts::left_beside_structures,
            ),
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
                note(PieceThere {
                    at: usize::try_from(at).unwrap_or(usize::MAX),
                    address,
                    length,
                });
                at = at.saturating_add(length);
            }
            Ok(())
        };
        let mut stretches = structure.stretches_nobody_used();
        stretches.retain(|stretch| !structure.is_blank(stretch));
        let mut content = structure.content_among(&stretches);
        for left in &content {
            each_piece(left.clone(), &|piece| self.was_left(piece, volume))?;
        }
        for stretch in stretches {
            if structure.reaches_an_edge(&stretch) {
                let is_handed_on = structure.is_content(&stretch);
                each_piece(stretch, &|piece| {
                    let end = piece
                        .at
                        .saturating_add(usize::try_from(piece.length).unwrap_or(0));
                    let bytes = structure.stored.get(piece.at..end).unwrap_or_default();
                    self.beside_structures.borrow_mut().note(
                        bytes,
                        piece.address,
                        volume,
                        is_handed_on,
                    );
                })?;
            }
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
        let there_was_room = left
            .in_order
            .pushed(volume.run_from(piece.address, piece.length));
        left.had_room &= there_was_room;
    }

    pub fn hold_content_left(&self) -> bool {
        !self.left.borrow().in_order.is_empty()
    }

    pub fn next_left(&self) -> NextLeft {
        let mut left = self.left.borrow_mut();
        match left.in_order.pop() {
            Some(content) => NextLeft::Content(content),
            None if left.had_room => NextLeft::Nothing,
            None => NextLeft::MoreThanThereWasRoomFor,
        }
    }

    pub fn join_what_was_left_beside_structures(
        &self,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let mut left = self.left.borrow_mut();
        let mut beside = self.beside_structures.borrow_mut();
        beside.join_neighbours(object, &mut |run| {
            let there_was_room = left.in_order.pushed(run);
            left.had_room &= there_was_room;
        })?;
        left.had_room &= beside.had_room();
        Ok(())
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
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    const VOLUME: Volume = Volume {
        starts_at: 0,
        sectors_before_the_object: 0,
        sector_bytes: 2_352,
        block_bytes: 2_048,
        object_length: 100_000,
    };

    fn piece_at(address: u64) -> PieceThere {
        PieceThere {
            at: 0,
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
            NextLeft::Content(VOLUME.run_from(2_000, 100))
        );
        assert_eq!(there_is_room.next_left(), NextLeft::Nothing);

        let there_is_none = StructuresUsed::told_to(None, &BoundedMemory::bounded_by(Some(50)));
        there_is_none.was_left(piece_at(0), &VOLUME);

        assert_eq!(there_is_none.next_left(), NextLeft::MoreThanThereWasRoomFor);
    }

    #[test]
    fn a_short_stretch_there_was_no_room_to_note_is_told() {
        let object = Object::held(vec![0; 4_096], WorkMeter::unlimited());
        let readers = StructuresUsed::told_to(None, &BoundedMemory::bounded_by(Some(50)));
        let short = StructureRead::of(b"left");
        readers.read(short, 0, &VOLUME, &object).unwrap();
        assert_eq!(readers.next_left(), NextLeft::Nothing);

        readers
            .join_what_was_left_beside_structures(&object)
            .unwrap();

        assert_eq!(readers.next_left(), NextLeft::MoreThanThereWasRoomFor);
    }

    #[test]
    fn what_a_reader_left_is_charged_by_its_length() {
        let spent_on = |used: Range<usize>| {
            let object = Object::held(vec![0; 4_096], WorkMeter::unlimited());
            let readers = StructuresUsed::told_to(None, &BoundedMemory::bounded_by(None));
            let structure = StructureRead::of(&[0; 4_096]).using(used);
            readers.read(structure, 0, &VOLUME, &object).unwrap();
            object.work().spent()
        };

        assert!(spent_on(0..4_096) >= UNITS_FOR_A_STRUCTURE);
        assert_eq!(
            spent_on(0..0) - spent_on(0..4_096),
            4_096 / BYTES_JUDGED_FOR_A_UNIT
        );
    }

    #[test]
    fn content_left_is_what_no_field_used_and_neighbours_are_one_stretch() {
        let stored: Vec<u8> = (0..=255).collect();
        let left_of = |used: &[Range<usize>]| {
            let each = used.iter().cloned();
            let mut structure = each.fold(StructureRead::of(&stored), StructureRead::using);
            let stretches = structure.stretches_nobody_used();
            structure.content_among(&stretches)
        };

        assert_eq!(left_of(&[]), vec![0..256]);
        assert_eq!(left_of(&[0..100, 172..200]).len(), 0);
        assert_eq!(left_of(&[0..100, 173..200]), vec![100..173]);
        assert_eq!(left_of(&[200..256, 0..4, 2..10, 90..90]), vec![10..200]);
    }

    #[test]
    fn a_field_of_zeros_does_not_part_what_lies_on_either_side_of_it() {
        let mut stored: Vec<u8> = (0..200).collect();
        stored[60..64].fill(0);
        let left_beside = |used: Range<usize>| {
            let mut structure = StructureRead::of(&stored).using(used).using(120..200);
            let stretches = structure.stretches_nobody_used();
            structure.content_among(&stretches)
        };

        assert_eq!(left_beside(60..64), vec![0..120]);
        assert_eq!(left_beside(60..65).len(), 0);
    }

    #[test]
    fn a_stretch_reaches_an_edge_where_only_zeros_lie_before_or_behind_it() {
        let stored = [0, 1, 2, 3, 4, 0];
        let structure = StructureRead::of(&stored);

        assert!(structure.reaches_an_edge(&(0..2)));
        assert!(structure.reaches_an_edge(&(1..2)));
        assert!(structure.reaches_an_edge(&(3..5)));
        assert!(!structure.reaches_an_edge(&(2..4)));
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
