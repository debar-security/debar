use std::ops::Range;

use debar_platform::input::InputError;

use crate::iso_9660::directory_records::DirectoryRecord;
use crate::iso_9660::structures_used::{
    LONGEST_LEFT_IN_A_STRUCTURE, StructureRead, StructuresUsed,
};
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
const VERSION_AT: usize = 3;
const VERSION: u8 = 1;
const TIMES: [u8; 2] = *b"TF";
const TIMES_ARE_LONG: u8 = 0x80;
const SHORT_TIME_BYTES: usize = 7;
const LONG_TIME_BYTES: usize = 17;
const DIGITS_OF_A_LONG_TIME: usize = 16;
const NUMBER_STATED_TWICE_BYTES: usize = 8;
const SHARING_BYTES: usize = 7;
const PACKED_BYTES: usize = 16;
const LINK_BYTES: usize = 12;
const GOES_ON_BYTES: usize = 28;
const LONGEST_NAME: usize = 255;
const LONGEST_TARGET: usize = 1024;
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
}

struct AreaElsewhere {
    address: u64,
    length: usize,
}

#[derive(Default)]
struct FieldsRead {
    end: usize,
    used: Vec<Range<usize>>,
    bodies: Vec<Range<usize>>,
    going_on: Option<AreaElsewhere>,
}

impl FieldsRead {
    fn note(&mut self, field: &[u8], starts_at: usize, used_of_it: usize) {
        let used = starts_at..starts_at.saturating_add(used_of_it);
        match self.used.last_mut() {
            _ if used.is_empty() => {}
            Some(last) if last.end == used.start => last.end = used.end,
            _ => self.used.push(used),
        }
        let body = field.get(HEADER_BYTES..).unwrap_or_default();
        if used_of_it <= HEADER_BYTES
            && field.get(VERSION_AT) == Some(&VERSION)
            && body.len() > LONGEST_LEFT_IN_A_STRUCTURE
        {
            let end = starts_at.saturating_add(field.len());
            self.bodies.push(end.saturating_sub(body.len())..end);
        }
    }
}

struct LeftOfNames {
    of_the_file: usize,
    of_a_links_target: usize,
}

impl LeftOfNames {
    const fn before_any() -> Self {
        Self {
            of_the_file: LONGEST_NAME,
            of_a_links_target: LONGEST_TARGET,
        }
    }

    fn taken_by(&mut self, field: [u8; 2], body: usize) -> usize {
        let left = if field == NAME {
            &mut self.of_the_file
        } else {
            &mut self.of_a_links_target
        };
        let taken = body.min(*left);
        *left = left.saturating_sub(taken);
        taken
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
        let mut structure = record.structure_read();
        for bytes in skipped.each() {
            let Some(fields) = record
                .system_use()
                .get(usize::from(*bytes)..)
                .filter(|fields| fields.len() >= SHORTEST_FIELD)
            else {
                continue;
            };
            let mut names = LeftOfNames::before_any();
            let read = said.read_on_in(fields, &mut names, volume, object)?;
            let from = record
                .length_up_to_its_name()
                .saturating_add(usize::from(*bytes));
            let in_the_record = |bytes: Range<usize>| {
                from.saturating_add(bytes.start)..from.saturating_add(bytes.end)
            };
            for used in read.used {
                structure.used(in_the_record(used));
            }
            for body in read.bodies {
                structure.holds_a_field(in_the_record(body));
            }
            said.read_on_through_every_area(read.going_on, &mut names, volume, used, object)?;
        }
        if let Some(address) = record.lies_at() {
            used.read(structure, address, volume, object)?;
        }
        said.was_damaged |= said
            .skipped_in_each_record
            .is_some_and(|stated| !skipped.each().contains(&stated));
        Ok(said)
    }

    fn read_on_through_every_area(
        &mut self,
        mut elsewhere: Option<AreaElsewhere>,
        names: &mut LeftOfNames,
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
            let read = self.read_on_in(bytes, names, volume, object)?;
            let mut structure = StructureRead::of(bytes.get(..read.end).unwrap_or_default());
            for used in read.used {
                structure.used(used);
            }
            for body in read.bodies {
                structure.holds_a_field(body);
            }
            used.read(structure, next.address, volume, object)?;
            elsewhere = read.going_on;
        }
        self.was_damaged |= elsewhere.is_some();
        Ok(())
    }

    fn read_on_in(
        &mut self,
        area: &[u8],
        names: &mut LeftOfNames,
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<FieldsRead, InputError> {
        let mut read = FieldsRead::default();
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
            let field = [first, second];
            let used_of_it = match field {
                SHARING_IS_USED => {
                    if let [check, again, skipped, ..] = *body
                        && [check, again] == SHARING_IS_USED_CHECK
                    {
                        self.was_damaged |=
                            another_was_stated(&mut self.skipped_in_each_record, skipped);
                        SHARING_BYTES
                    } else {
                        0
                    }
                }
                PACKED_FILE => {
                    if let Some(packed_as) = PackedAs::stated_by_a_name(body, &mut self.was_damaged)
                    {
                        self.was_damaged |= self
                            .packed_as
                            .replace(packed_as)
                            .is_some_and(|before| before != packed_as);
                        PACKED_BYTES
                    } else {
                        0
                    }
                }
                CHILD_LINK => {
                    self.was_damaged |=
                        another_was_stated(&mut self.directory_moved_to, StatedTwice::at(body, 0));
                    LINK_BYTES
                }
                PARENT_LINK => {
                    self.was_damaged |= another_was_stated(
                        &mut self.directory_moved_from,
                        StatedTwice::at(body, 0),
                    );
                    LINK_BYTES
                }
                POSIX_ATTRIBUTES => {
                    self.is_a_directory |= StatedTwice::at(body, 0)
                        .each()
                        .any(|mode| mode & KIND_OF_FILE == DIRECTORY);
                    match numbers_stated_twice_alike(body) {
                        0 => 0,
                        numbers => HEADER_BYTES.saturating_add(numbers),
                    }
                }
                GOES_ON_ELSEWHERE => {
                    let [block, offset, length] = [0, 8, 16].map(|at| {
                        StatedTwice::at(body, at).one_naming_a_contradiction(&mut self.was_damaged)
                    });
                    self.was_damaged |= read.going_on.is_some();
                    read.going_on = Some(AreaElsewhere {
                        address: volume
                            .address_of(u64::from(block))
                            .saturating_add(u64::from(offset) % SECTOR_DATA_BYTES),
                        length: usize::try_from(length)
                            .unwrap_or(usize::MAX)
                            .min(AREA_BYTES),
                    });
                    GOES_ON_BYTES
                }
                TIMES => times_stated(body).map_or(0, |times| times.saturating_add(HEADER_BYTES)),
                NAME | NAMES_OF_A_LINKS_TARGET => {
                    HEADER_BYTES.saturating_add(names.taken_by(field, body.len()))
                }
                _ => 0,
            };
            let starts_at = area.len().saturating_sub(left.len());
            read.note(entry, starts_at, used_of_it.min(entry.len()));
            a_field_was_read |= first.is_ascii_uppercase() && second.is_ascii_uppercase();
            left = rest;
        }
        object
            .work()
            .charge_within_the_budget(fields_read.saturating_mul(UNITS_FOR_A_FIELD))?;
        read.end = area.len().saturating_sub(left.len());
        Ok(read)
    }
}

fn numbers_stated_twice_alike(body: &[u8]) -> usize {
    (0..body.len())
        .step_by(NUMBER_STATED_TWICE_BYTES)
        .take_while(|at| {
            at.saturating_add(NUMBER_STATED_TWICE_BYTES) <= body.len()
                && StatedTwice::at(body, *at).agrees()
        })
        .count()
        .saturating_mul(NUMBER_STATED_TWICE_BYTES)
}

fn times_stated(body: &[u8]) -> Option<usize> {
    let (flags, stored) = body.split_first()?;
    let are_long = flags & TIMES_ARE_LONG != 0;
    let bytes = if are_long {
        LONG_TIME_BYTES
    } else {
        SHORT_TIME_BYTES
    };
    let count = usize::try_from((flags & !TIMES_ARE_LONG).count_ones()).ok()?;
    let length = count.checked_mul(bytes)?;
    let times = stored.get(..length)?;
    times
        .chunks_exact(bytes)
        .all(|time| {
            if are_long {
                is_a_long_time(time)
            } else {
                is_a_short_time(time)
            }
        })
        .then(|| length.saturating_add(1))
}

fn is_a_short_time(time: &[u8]) -> bool {
    let [_, month, day, hour, minute, second, zone] = *time else {
        return false;
    };
    let is_unset = [month, day, hour, minute, second] == [0; 5];
    is_unset
        || (1..=12).contains(&month)
            && (1..=31).contains(&day)
            && hour < 24
            && minute < 60
            && second < 60
            && (-48..=52).contains(&i8::from_le_bytes([zone]))
}

fn is_a_long_time(time: &[u8]) -> bool {
    let digits = time.get(..DIGITS_OF_A_LONG_TIME).unwrap_or_default();
    digits.iter().all(u8::is_ascii_digit) || digits.iter().all(|byte| *byte == 0)
}

fn another_was_stated<Stated: Copy + PartialEq>(
    first: &mut Option<Stated>,
    stated: Stated,
) -> bool {
    *first.get_or_insert(stated) != stated
}
