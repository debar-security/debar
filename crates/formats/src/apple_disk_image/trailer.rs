use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;

pub const TRAILER_BYTES: usize = 512;
const MARK: [u8; 4] = *b"koly";
const DATA_FORK_AT: usize = 24;
const RESOURCE_FORK_AT: usize = 40;
const SEGMENT_COUNT_AT: usize = 60;
const PROPERTY_LIST_AT: usize = 216;
const CHECKSUM_OF_TABLES_AT: usize = 352;
const SECTORS_OF_THE_DISK_AT: usize = 492;
const CRC32: u32 = 2;
const BITS_OF_A_CRC32: u32 = 32;
const LONGEST_PROPERTY_LIST: u64 = 0x7fff_ffff;

pub struct Trailer {
    pub starts_at: u64,
    pub data_fork: ObjectWindow,
    pub resource_fork: ObjectWindow,
    pub property_list: ObjectWindow,
    pub segments: u32,
    pub sectors_of_the_disk: u64,
    pub checksum_of_tables: Option<u32>,
}

impl Trailer {
    pub fn of(image: &Object<'_>) -> Result<Option<Self>, InputError> {
        let mut bytes = [0u8; TRAILER_BYTES];
        let Some(starts_at) = image.length().checked_sub(bytes.length()) else {
            return Ok(None);
        };
        image.read_at(starts_at, &mut bytes)?;
        if !bytes.starts_with(&MARK) || starts_at == 0 {
            return Ok(None);
        }
        Ok(Some(Self {
            starts_at,
            data_fork: window_at(&bytes, DATA_FORK_AT),
            resource_fork: window_at(&bytes, RESOURCE_FORK_AT),
            property_list: window_at(&bytes, PROPERTY_LIST_AT),
            segments: big_endian_u32(&bytes, SEGMENT_COUNT_AT),
            sectors_of_the_disk: big_endian_u64(&bytes, SECTORS_OF_THE_DISK_AT),
            checksum_of_tables: crc32_at(&bytes, CHECKSUM_OF_TABLES_AT),
        }))
    }

    pub fn property_list_within(&self, image: &Object<'_>) -> Option<ObjectWindow> {
        let list = self.property_list;
        (list.length <= LONGEST_PROPERTY_LIST && lies_within(list, image.length())).then_some(list)
    }

    pub fn data_fork_within(&self) -> Option<ObjectWindow> {
        lies_within(self.data_fork, self.starts_at).then_some(self.data_fork)
    }

    pub fn resource_fork_within(&self) -> Option<ObjectWindow> {
        lies_within(self.resource_fork, self.starts_at).then_some(self.resource_fork)
    }
}

pub fn lies_within(window: ObjectWindow, length: u64) -> bool {
    window.length > 0
        && window
            .offset
            .checked_add(window.length)
            .is_some_and(|end| end <= length)
}

fn window_at(bytes: &[u8], at: usize) -> ObjectWindow {
    ObjectWindow {
        offset: big_endian_u64(bytes, at),
        length: big_endian_u64(bytes, at.saturating_add(8)),
    }
}

pub fn crc32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let is_a_crc32 = big_endian_u32(bytes, at) == CRC32
        && big_endian_u32(bytes, at.saturating_add(4)) == BITS_OF_A_CRC32;
    is_a_crc32.then(|| big_endian_u32(bytes, at.saturating_add(8)))
}

pub fn big_endian_u32(bytes: &[u8], at: usize) -> u32 {
    let mut field = [0u8; 4];
    if let Some(found) = at.checked_add(4).and_then(|end| bytes.get(at..end)) {
        field.copy_from_slice(found);
    }
    u32::from_be_bytes(field)
}

pub fn big_endian_u64(bytes: &[u8], at: usize) -> u64 {
    let mut field = [0u8; 8];
    if let Some(found) = at.checked_add(8).and_then(|end| bytes.get(at..end)) {
        field.copy_from_slice(found);
    }
    u64::from_be_bytes(field)
}
