use std::ops::Range;

use debar_platform::input::InputError;

use crate::iso_9660::directory_records::DirectoryRecord;
use crate::iso_9660::kept_for_the_writer::is_long_enough_to_hold_content;
use crate::iso_9660::structures_used::StructuresUsed;
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, Volume};
use crate::iso_9660::zisofs::PackedAs;
use crate::object::Object;
use crate::stated_twice::StatedTwice;

const HEADER_BYTES: usize = 4;
const SHORTEST_FIELD: usize = 3;
const SHARING_IS_USED: [u8; 2] = *b"SP";
const SHARING_IS_USED_CHECK: [u8; 2] = [0xbe, 0xef];
const GOES_ON_ELSEWHERE: [u8; 2] = *b"CE";
const PACKED_FILE: [u8; 2] = *b"ZF";
const CHILD_LINK: [u8; 2] = *b"CL";
const PARENT_LINK: [u8; 2] = *b"PL";
const POSIX_ATTRIBUTES: [u8; 2] = *b"PX";
const NAME: [u8; 2] = *b"NM";
const NAMES_OF_A_LINKS_TARGET: [u8; 2] = *b"SL";
const KIND_OF_FILE: u32 = 0o170_000;
const DIRECTORY: u32 = 0o040_000;
const AREA_BYTES: usize = 2048;
const AREAS_A_SYSTEM_FOLLOWS: usize = 32;
const UNITS_FOR_AN_AREA: u64 = 240;
const UNITS_FOR_A_FIELD: u64 = 1;
const SKIPPED_WHERE_NONE_IS_STATED: [u8; 2] = [0, 14];

#[derive(Debug, Clone, Default)]
pub struct BytesSkippedInEachRecord {
    stated: Vec<u8>,
}

impl BytesSkippedInEachRecord {
    pub fn learn_from_the_root_itself(
        &mut self,
        root_itself: &DirectoryRecord<'_>,
        volume: &Volume,
        used: &StructuresUsed,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let said =
            SaidOfAFile::in_the_system_use_of(root_itself, &Self::default(), volume, used, object)?;
        if let Some(skipped) = said.skipped_in_each_record
            && !self.stated.contains(&skipped)
        {
            self.stated.push(skipped);
        }
        Ok(())
    }

    fn each(&self) -> &[u8] {
        if self.stated.is_empty() {
            &SKIPPED_WHERE_NONE_IS_STATED
        } else {
            &self.stated
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SaidOfAFile {
    pub packed_as: Option<PackedAs>,
    pub directory_moved_to: Option<StatedTwice>,
    pub directory_moved_from: Option<StatedTwice>,
    pub is_a_directory: bool,
    pub skipped_in_each_record: Option<u8>,
    pub was_damaged: bool,
    pub kept_for_the_writer: Vec<KeptAt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptAt {
    pub address: u64,
    pub length: u64,
}

struct AreaElsewhere {
    address: u64,
    length: usize,
}

struct FieldsRead {
    end: usize,
    kept: Vec<Range<usize>>,
    going_on: Option<AreaElsewhere>,
}

impl FieldsRead {
    fn note_what_was_used(&self, area_at: u64, volume: &Volume, used: &StructuresUsed) {
        let after_the_last = self.end..self.end;
        let mut from = 0usize;
        for kept in self.kept.iter().chain([&after_the_last]) {
            let length = as_u64(kept.start.saturating_sub(from));
            used.used(volume, area_at.saturating_add(as_u64(from)), length);
            from = kept.end;
        }
    }
}

impl SaidOfAFile {
    pub fn in_the_system_use_of(
        record: &DirectoryRecord<'_>,
        skipped: &BytesSkippedInEachRecord,
        volume: &Volume,
        used: &StructuresUsed,
        object: &Object<'_>,
    ) -> Result<Self, InputError> {
        let mut said = Self::default();
        for bytes in skipped.each() {
            let Some(fields) = record
                .system_use()
                .get(usize::from(*bytes)..)
                .filter(|fields| fields.len() >= SHORTEST_FIELD)
            else {
                continue;
            };
            let read = said.read_on_in(fields, volume, object)?;
            let not_read = read.end..fields.len();
            let is_kept = fields
                .get(not_read.clone())
                .is_some_and(is_long_enough_to_hold_content);
            if let Some(system_use_at) = record.system_use_lies_at() {
                let kept = read.kept.iter().chain(is_kept.then_some(&not_read));
                said.keep(system_use_at.saturating_add(u64::from(*bytes)), kept);
            }
            said.read_on_through_every_area(read.going_on, volume, used, object)?;
        }
        said.was_damaged |= said
            .skipped_in_each_record
            .is_some_and(|stated| !skipped.each().contains(&stated));
        Ok(said)
    }

    fn read_on_through_every_area(
        &mut self,
        mut elsewhere: Option<AreaElsewhere>,
        volume: &Volume,
        used: &StructuresUsed,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let mut area = [0u8; AREA_BYTES];
        for _ in 0..AREAS_A_SYSTEM_FOLLOWS {
            let Some(next) = elsewhere.take() else {
                return Ok(());
            };
            object.work().charge_within_the_budget(UNITS_FOR_AN_AREA)?;
            let bytes = area.get_mut(..next.length).unwrap_or_default();
            if !volume.read_at_the_address(next.address, bytes, object)? {
                self.was_damaged = true;
                return Ok(());
            }
            let read = self.read_on_in(bytes, volume, object)?;
            read.note_what_was_used(next.address, volume, used);
            self.keep(next.address, read.kept.iter());
            elsewhere = read.going_on;
        }
        self.was_damaged |= elsewhere.is_some();
        Ok(())
    }

    fn keep<'k>(&mut self, area_at: u64, kept: impl Iterator<Item = &'k Range<usize>>) {
        self.kept_for_the_writer.extend(kept.map(|bytes| KeptAt {
            address: area_at.saturating_add(as_u64(bytes.start)),
            length: as_u64(bytes.len()),
        }));
    }

    fn read_on_in(
        &mut self,
        area: &[u8],
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<FieldsRead, InputError> {
        let mut kept = Vec::new();
        let mut elsewhere = None;
        let mut left = area;
        let mut a_field_was_read = false;
        let mut fields_read = 0u64;
        while let [first, second, length, ..] = *left {
            let Some((entry, rest)) = left
                .split_at_checked(usize::from(length))
                .filter(|(entry, _)| entry.len() >= SHORTEST_FIELD)
            else {
                self.was_damaged |= a_field_was_read && left.iter().any(|byte| *byte != 0);
                break;
            };
            fields_read = fields_read.saturating_add(1);
            let body = entry.get(HEADER_BYTES..).unwrap_or_default();
            match [first, second] {
                SHARING_IS_USED => {
                    if let [check, again, skipped, ..] = *body
                        && [check, again] == SHARING_IS_USED_CHECK
                    {
                        self.was_damaged |=
                            another_was_stated(&mut self.skipped_in_each_record, skipped);
                    }
                }
                PACKED_FILE => {
                    if let Some(packed_as) = PackedAs::stated_by_a_name(body, &mut self.was_damaged)
                    {
                        self.was_damaged |= self
                            .packed_as
                            .replace(packed_as)
                            .is_some_and(|before| before != packed_as);
                    }
                }
                CHILD_LINK => {
                    self.was_damaged |=
                        another_was_stated(&mut self.directory_moved_to, StatedTwice::at(body, 0));
                }
                PARENT_LINK => {
                    self.was_damaged |= another_was_stated(
                        &mut self.directory_moved_from,
                        StatedTwice::at(body, 0),
                    );
                }
                POSIX_ATTRIBUTES => {
                    self.is_a_directory |= StatedTwice::at(body, 0)
                        .each()
                        .any(|mode| mode & KIND_OF_FILE == DIRECTORY);
                }
                GOES_ON_ELSEWHERE => {
                    let [block, offset, length] = [0, 8, 16].map(|at| {
                        StatedTwice::at(body, at).one_naming_a_contradiction(&mut self.was_damaged)
                    });
                    self.was_damaged |= elsewhere.is_some();
                    elsewhere = Some(AreaElsewhere {
                        address: volume
                            .address_of(u64::from(block))
                            .saturating_add(u64::from(offset) % SECTOR_DATA_BYTES),
                        length: usize::try_from(length)
                            .unwrap_or(usize::MAX)
                            .min(AREA_BYTES),
                    });
                }
                _ => {}
            }
            let is_a_name = matches!([first, second], NAME | NAMES_OF_A_LINKS_TARGET);
            if !is_a_name && is_long_enough_to_hold_content(entry) {
                let end = area.len().saturating_sub(rest.len());
                kept.push(end.saturating_sub(body.len())..end);
            }
            a_field_was_read |= first.is_ascii_uppercase() && second.is_ascii_uppercase();
            left = rest;
        }
        object
            .work()
            .charge_within_the_budget(fields_read.saturating_mul(UNITS_FOR_A_FIELD))?;
        Ok(FieldsRead {
            end: area.len().saturating_sub(left.len()),
            kept,
            going_on: elsewhere,
        })
    }
}

fn as_u64(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

fn another_was_stated<Stated: Copy + PartialEq>(
    first: &mut Option<Stated>,
    stated: Stated,
) -> bool {
    *first.get_or_insert(stated) != stated
}
