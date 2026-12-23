use debar_platform::input::InputError;

use crate::iso_9660::directory_records::DirectoryRecord;
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, Volume};
use crate::iso_9660::zisofs::PackedAs;
use crate::little_endian::Fields;
use crate::object::Object;

const HEADER_BYTES: usize = 4;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SaidOfAFile {
    pub packed_as: Option<PackedAs>,
    pub directory_moved_to: Option<u32>,
    pub is_a_directory: bool,
    pub was_damaged: bool,
}

struct AreaElsewhere {
    address: u64,
    length: usize,
}

pub fn bytes_skipped_in_each_record(root_itself: &DirectoryRecord<'_>) -> Option<usize> {
    let [first, second, _, _, check, again, skipped, ..] = *root_itself.system_use() else {
        return None;
    };
    ([first, second] == SHARING_IS_USED && [check, again] == SHARING_IS_USED_CHECK)
        .then_some(usize::from(skipped))
}

impl SaidOfAFile {
    pub fn in_the_system_use_of(
        record: &DirectoryRecord<'_>,
        skipped: usize,
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<Self, InputError> {
        let mut said = Self::default();
        let within = record.system_use().get(skipped..).unwrap_or_default();
        let mut elsewhere = said.read_on_in(within, volume);
        let mut area = [0u8; AREA_BYTES];
        for _ in 0..AREAS_A_SYSTEM_FOLLOWS {
            let Some(next) = elsewhere.take() else {
                return Ok(said);
            };
            object.work().charge_within_the_budget(UNITS_FOR_AN_AREA)?;
            let bytes = area.get_mut(..next.length).unwrap_or_default();
            if !volume.read_at_the_address(next.address, bytes, object)? {
                said.was_damaged = true;
                return Ok(said);
            }
            elsewhere = said.read_on_in(bytes, volume);
        }
        said.was_damaged |= elsewhere.is_some();
        Ok(said)
    }

    fn read_on_in(&mut self, area: &[u8], volume: &Volume) -> Option<AreaElsewhere> {
        let mut elsewhere = None;
        let mut left = area;
        while let [first, second, length, _, ..] = *left {
            let Some((entry, rest)) = left
                .split_at_checked(usize::from(length))
                .filter(|(entry, _)| entry.len() >= HEADER_BYTES)
            else {
                break;
            };
            let body = entry.get(HEADER_BYTES..).unwrap_or_default();
            let fields = Fields::of(body);
            match [first, second] {
                PACKED_FILE => {
                    self.packed_as = PackedAs::stated_by_a_name(body).or(self.packed_as);
                }
                CHILD_LINK => self.directory_moved_to = Some(fields.u32_at(0)),
                POSIX_ATTRIBUTES => {
                    self.is_a_directory = fields.u32_at(0) & KIND_OF_FILE == DIRECTORY;
                }
                GOES_ON_ELSEWHERE => {
                    let offset = u64::from(fields.u32_at(8)) % SECTOR_DATA_BYTES;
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
            left = rest;
        }
        elsewhere
    }
}
