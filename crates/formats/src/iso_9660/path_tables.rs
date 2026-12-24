use debar_platform::input::InputError;

use crate::iso_9660::placement::Descriptor;
use crate::iso_9660::volume::Volume;
use crate::little_endian::Fields;
use crate::object::Object;
use crate::stated_twice::StatedTwice;

const SIZE_AT: usize = 132;
const TABLES_AT: [(StoredFirst, usize); 4] = [
    (StoredFirst::LowByte, 140),
    (StoredFirst::LowByte, 144),
    (StoredFirst::HighByte, 148),
    (StoredFirst::HighByte, 152),
];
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
    pub stored_first: StoredFirst,
}

#[derive(Debug, Clone, Copy)]
pub struct DirectoryNamed {
    pub entry_at: u64,
    pub entry_bytes: u64,
    pub block: u32,
    pub attribute_blocks: u8,
}

pub struct EntriesOfAPathTable {
    at: u64,
    end: u64,
    stored_first: StoredFirst,
}

impl PathTable {
    pub fn each_named_by(
        descriptor: &Descriptor,
        volume: Volume,
    ) -> impl Iterator<Item = Self> + use<> {
        let length = u64::from(StatedTwice::at(&descriptor.0, SIZE_AT).largest());
        let fields = Fields::of(&descriptor.0);
        let stored = TABLES_AT.map(|(stored_first, at)| (stored_first, fields.u32_at(at)));
        stored
            .into_iter()
            .filter_map(move |(stored_first, stored)| {
                let block = match stored_first {
                    StoredFirst::LowByte => stored,
                    StoredFirst::HighByte => stored.swap_bytes(),
                };
                let address = volume.address_of(u64::from(block));
                (block != 0 && volume.holds(address)).then_some(Self {
                    address,
                    length,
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
        let entry_at = self.at;
        self.at = entry_at.saturating_add(entry);
        let block = [first, second, third, fourth];
        Ok(Some(DirectoryNamed {
            entry_at,
            entry_bytes: entry,
            block: match self.stored_first {
                StoredFirst::LowByte => u32::from_le_bytes(block),
                StoredFirst::HighByte => u32::from_be_bytes(block),
            },
            attribute_blocks,
        }))
    }
}
