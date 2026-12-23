use debar_platform::input::InputError;

use crate::iso_9660::directory_records::DirectoryRecord;
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, Volume};
use crate::iso_9660::zisofs::PackedAs;
use crate::little_endian::Fields;
use crate::object::Object;

const HEADER_BYTES: usize = 4;
const SHORTEST_FIELD: usize = 3;
const SHARING_IS_USED: [u8; 2] = *b"SP";
const SHARING_IS_USED_CHECK: [u8; 2] = [0xbe, 0xef];
const GOES_ON_ELSEWHERE: [u8; 2] = *b"CE";
const PACKED_FILE: [u8; 2] = *b"ZF";
const CHILD_LINK: [u8; 2] = *b"CL";
const POSIX_ATTRIBUTES: [u8; 2] = *b"PX";
const KIND_OF_FILE: u32 = 0o170_000;
const DIRECTORY: u32 = 0o040_000;
const AREA_BYTES: usize = 2048;
const AREAS_A_SYSTEM_FOLLOWS: usize = 32;
const UNITS_FOR_AN_AREA: u64 = 320;
const BYTES_OF_FIELDS_READ_FOR_A_UNIT: u64 = 4;
const SKIPPED_WHERE_NONE_IS_STATED: [u8; 2] = [0, 14];
const MOST_COUNTS_OF_BYTES_SKIPPED: usize = 4;

#[derive(Debug, Clone, Default)]
pub struct BytesSkippedInEachRecord {
    stated: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Learned {
    All,
    MoreThanAreRead,
}

impl BytesSkippedInEachRecord {
    pub fn learn_from_the_root_itself(
        &mut self,
        root_itself: &DirectoryRecord<'_>,
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<Learned, InputError> {
        let said =
            SaidOfAFile::in_the_system_use_of(root_itself, &Self::default(), volume, object)?;
        let Some(skipped) = said
            .skipped_in_each_record
            .filter(|skipped| !self.stated.contains(skipped))
        else {
            return Ok(Learned::All);
        };
        if self.stated.len() >= MOST_COUNTS_OF_BYTES_SKIPPED {
            return Ok(Learned::MoreThanAreRead);
        }
        self.stated.push(skipped);
        Ok(Learned::All)
    }

    fn each(&self) -> &[u8] {
        if self.stated.is_empty() {
            &SKIPPED_WHERE_NONE_IS_STATED
        } else {
            &self.stated
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SaidOfAFile {
    pub packed_as: Option<PackedAs>,
    pub directory_moved_to: Option<u32>,
    pub is_a_directory: bool,
    pub skipped_in_each_record: Option<u8>,
    pub was_damaged: bool,
}

struct AreaElsewhere {
    address: u64,
    length: usize,
}

impl SaidOfAFile {
    pub fn in_the_system_use_of(
        record: &DirectoryRecord<'_>,
        skipped: &BytesSkippedInEachRecord,
        volume: &Volume,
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
            said.read_on_through_every_area(fields, volume, object)?;
        }
        said.was_damaged |= said
            .skipped_in_each_record
            .is_some_and(|stated| !skipped.each().contains(&stated));
        Ok(said)
    }

    fn read_on_through_every_area(
        &mut self,
        fields: &[u8],
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        object.work().charge_within_the_budget(
            u64::try_from(fields.len()).unwrap_or(u64::MAX) / BYTES_OF_FIELDS_READ_FOR_A_UNIT,
        )?;
        let mut elsewhere = self.read_on_in(fields, volume);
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
            elsewhere = self.read_on_in(bytes, volume);
        }
        self.was_damaged |= elsewhere.is_some();
        Ok(())
    }

    fn read_on_in(&mut self, area: &[u8], volume: &Volume) -> Option<AreaElsewhere> {
        let mut elsewhere = None;
        let mut left = area;
        let mut a_field_was_read = false;
        while let [first, second, length, ..] = *left {
            let Some((entry, rest)) = left
                .split_at_checked(usize::from(length))
                .filter(|(entry, _)| entry.len() >= SHORTEST_FIELD)
            else {
                self.was_damaged |= a_field_was_read && left.iter().any(|byte| *byte != 0);
                break;
            };
            let body = entry.get(HEADER_BYTES..).unwrap_or_default();
            let fields = Fields::of(body);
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
                    if let Some(packed_as) = PackedAs::stated_by_a_name(body) {
                        self.was_damaged |= self
                            .packed_as
                            .replace(packed_as)
                            .is_some_and(|before| before != packed_as);
                    }
                }
                CHILD_LINK => {
                    self.was_damaged |=
                        another_was_stated(&mut self.directory_moved_to, fields.u32_at(0));
                }
                POSIX_ATTRIBUTES => {
                    self.is_a_directory |= fields.u32_at(0) & KIND_OF_FILE == DIRECTORY;
                }
                GOES_ON_ELSEWHERE => {
                    let offset = u64::from(fields.u32_at(8)) % SECTOR_DATA_BYTES;
                    self.was_damaged |= elsewhere.is_some();
                    elsewhere = Some(AreaElsewhere {
                        address: volume
                            .address_of(u64::from(fields.u32_at(0)))
                            .saturating_add(offset),
                        length: usize::try_from(fields.u32_at(16))
                            .unwrap_or(usize::MAX)
                            .min(AREA_BYTES),
                    });
                }
                _ => {}
            }
            a_field_was_read |= first.is_ascii_uppercase() && second.is_ascii_uppercase();
            left = rest;
        }
        elsewhere
    }
}

fn another_was_stated<Stated: Copy + PartialEq>(
    first: &mut Option<Stated>,
    stated: Stated,
) -> bool {
    *first.get_or_insert(stated) != stated
}
