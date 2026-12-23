use debar_platform::input::InputError;

use crate::iso_9660::directory_records::StoredTwice;
use crate::iso_9660::placement::Descriptor;
use crate::iso_9660::volume::Volume;
use crate::object::Object;

const SIZE_AT: usize = 132;
const LITTLE_ENDIAN_TABLE_AT: usize = 140;
const BIG_ENDIAN_TABLE_AT: usize = 148;
const ENTRY_BYTES_BEFORE_ITS_NAME: usize = 8;
const SMALLEST_ENTRY: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredFirst {
    LowByte,
    HighByte,
}

#[derive(Debug, Clone, Copy)]
pub struct PathTable {
    pub address: u64,
    pub length: u64,
    stored_first: StoredFirst,
}

#[derive(Debug, Clone, Copy)]
pub struct DirectoryNamed {
    pub block: u32,
    pub attribute_blocks: u8,
}

pub struct EntriesOfAPathTable {
    at: u64,
    end: u64,
    stored_first: StoredFirst,
}

impl PathTable {
    pub fn each_named_by(descriptor: &Descriptor, volume: &Volume) -> [Option<Self>; 2] {
        [StoredFirst::LowByte, StoredFirst::HighByte].map(|stored_first| {
            let size = StoredTwice::at(&descriptor.0, SIZE_AT);
            let block = match stored_first {
                StoredFirst::LowByte => {
                    StoredTwice::at(&descriptor.0, LITTLE_ENDIAN_TABLE_AT).little_endian
                }
                StoredFirst::HighByte => {
                    StoredTwice::at(&descriptor.0, BIG_ENDIAN_TABLE_AT.saturating_sub(4)).big_endian
                }
            };
            let address = volume.address_of(u64::from(block));
            (block != 0 && volume.holds(address)).then_some(Self {
                address,
                length: u64::from(size.little_endian.min(size.big_endian)),
                stored_first,
            })
        })
    }

    pub const fn entries_between(&self, start: u64, end: u64) -> EntriesOfAPathTable {
        EntriesOfAPathTable {
            at: start,
            end,
            stored_first: self.stored_first,
        }
    }
}

impl EntriesOfAPathTable {
    pub fn next(
        &mut self,
        volume: &Volume,
        object: &Object<'_>,
    ) -> Result<Option<DirectoryNamed>, InputError> {
        if self.at.saturating_add(SMALLEST_ENTRY) > self.end {
            return Ok(None);
        }
        let mut stored = [0u8; ENTRY_BYTES_BEFORE_ITS_NAME];
        if !volume.read_at_the_address(self.at, &mut stored, object)? {
            return Ok(None);
        }
        let [
            name_length,
            attribute_blocks,
            first,
            second,
            third,
            fourth,
            _,
            _,
        ] = stored;
        if name_length == 0 {
            return Ok(None);
        }
        let entry = u64::from(name_length)
            .saturating_add(u64::from(name_length % 2))
            .saturating_add(u64::try_from(ENTRY_BYTES_BEFORE_ITS_NAME).unwrap_or(u64::MAX));
        self.at = self.at.saturating_add(entry);
        let block = [first, second, third, fourth];
        Ok(Some(DirectoryNamed {
            block: match self.stored_first {
                StoredFirst::LowByte => u32::from_le_bytes(block),
                StoredFirst::HighByte => u32::from_be_bytes(block),
            },
            attribute_blocks,
        }))
    }
}
