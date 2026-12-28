use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::strided_bytes::{BetweenThePieces, Strided};

pub const SECTOR_DATA_BYTES: u64 = 2048;
pub const SYSTEM_AREA_SECTORS: u64 = 16;
pub const BYTES_OF_A_BLOCK_AS_LONG_AS_A_SECTOR: u32 = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Volume {
    pub starts_at: u64,
    pub sectors_before_the_object: u64,
    pub sector_bytes: u64,
    pub block_bytes: u32,
    pub object_length: u64,
}

impl Volume {
    pub fn starting_before(
        first_descriptor_at: u64,
        sector_bytes: u64,
        block_bytes: u32,
        object: &Object<'_>,
    ) -> Option<Self> {
        Some(Self {
            starts_at: first_descriptor_at
                .checked_sub(sector_bytes.checked_mul(SYSTEM_AREA_SECTORS)?)?,
            sectors_before_the_object: 0,
            sector_bytes,
            block_bytes,
            object_length: object.length(),
        })
    }

    pub fn of_the_whole_object_in_sectors_of_data(object: &Object<'_>) -> Self {
        Self {
            starts_at: 0,
            sectors_before_the_object: 0,
            sector_bytes: SECTOR_DATA_BYTES,
            block_bytes: BYTES_OF_A_BLOCK_AS_LONG_AS_A_SECTOR,
            object_length: object.length(),
        }
    }

    pub const fn that_starts_in_its_sector(self, first: u64) -> Self {
        Self {
            starts_at: self.starts_at.saturating_add(
                first
                    .saturating_sub(self.sectors_before_the_object)
                    .saturating_mul(self.sector_bytes),
            ),
            sectors_before_the_object: self.sectors_before_the_object.saturating_sub(first),
            ..self
        }
    }

    pub fn in_sectors_and_in_blocks(self) -> impl Iterator<Item = Self> {
        let in_sectors = Self {
            block_bytes: BYTES_OF_A_BLOCK_AS_LONG_AS_A_SECTOR,
            ..self
        };
        std::iter::once(in_sectors).chain((self != in_sectors).then_some(self))
    }

    pub const fn sector_at(&self, sector: u64) -> u64 {
        match sector.checked_sub(self.sectors_before_the_object) {
            Some(sector) => self
                .starts_at
                .saturating_add(sector.saturating_mul(self.sector_bytes)),
            None => u64::MAX,
        }
    }

    pub fn address_of(&self, block: u64) -> u64 {
        block.saturating_mul(u64::from(self.block_bytes))
    }

    pub fn place_of(&self, address: u64) -> u64 {
        self.sector_at(address / SECTOR_DATA_BYTES)
            .saturating_add(address % SECTOR_DATA_BYTES)
    }

    pub fn address_in_the_data_at(&self, place: u64) -> Option<u64> {
        let from_the_start = place.checked_sub(self.starts_at)?;
        let into_the_sector = from_the_start.checked_rem(self.sector_bytes)?;
        let sector = from_the_start.checked_div(self.sector_bytes)?;
        (into_the_sector < SECTOR_DATA_BYTES).then(|| {
            sector
                .saturating_add(self.sectors_before_the_object)
                .saturating_mul(SECTOR_DATA_BYTES)
                .saturating_add(into_the_sector)
        })
    }

    pub fn place_of_contiguous(&self, address: u64) -> Option<u64> {
        (self.sector_bytes == SECTOR_DATA_BYTES).then(|| self.place_of(address))
    }

    pub fn addresses_in_the_object(&self) -> u64 {
        let length = self.object_length.saturating_sub(self.starts_at);
        let before = self
            .sectors_before_the_object
            .saturating_mul(SECTOR_DATA_BYTES);
        if self.sector_bytes == SECTOR_DATA_BYTES {
            return length.saturating_add(before);
        }
        length
            .checked_div(self.sector_bytes)
            .unwrap_or(0)
            .saturating_mul(SECTOR_DATA_BYTES)
            .saturating_add(before)
    }

    pub fn holds(&self, address: u64) -> bool {
        self.place_of(address) < self.object_length
    }

    pub fn read_at_the_address(
        &self,
        address: u64,
        into: &mut [u8],
        object: &Object<'_>,
    ) -> Result<bool, InputError> {
        let mut at = address;
        let mut left = into;
        while !left.is_empty() {
            let in_the_sector = SECTOR_DATA_BYTES.saturating_sub(at % SECTOR_DATA_BYTES);
            let now = usize::try_from(in_the_sector)
                .unwrap_or(usize::MAX)
                .min(left.len());
            let length = u64::try_from(now).unwrap_or(u64::MAX);
            let place = self.place_of(at);
            if place
                .checked_add(length)
                .is_none_or(|end| end > self.object_length)
            {
                return Ok(false);
            }
            let (fresh, rest) = left.split_at_mut(now);
            object.read_at(place, fresh)?;
            at = at.saturating_add(length);
            left = rest;
        }
        Ok(true)
    }

    pub fn read_what_is_there<'b>(
        &self,
        address: u64,
        into: &'b mut [u8],
        object: &Object<'_>,
    ) -> Result<&'b [u8], InputError> {
        let wanted = u64::try_from(into.len()).unwrap_or(u64::MAX);
        let there = self
            .run_from(address, wanted)
            .length_before(self.object_length);
        let read = into
            .get_mut(..usize::try_from(there).unwrap_or(usize::MAX))
            .unwrap_or_default();
        Ok(if self.read_at_the_address(address, read, object)? {
            read
        } else {
            &[]
        })
    }

    pub fn run_from(&self, address: u64, length: u64) -> Strided {
        if self.sector_bytes == SECTOR_DATA_BYTES {
            return Strided::contiguous(ObjectWindow {
                offset: self.place_of(address),
                length,
            });
        }
        Strided {
            first_piece_at: self.sector_at(address / SECTOR_DATA_BYTES),
            skipped_in_the_first_piece: address % SECTOR_DATA_BYTES,
            piece_bytes: SECTOR_DATA_BYTES,
            stride: self.sector_bytes,
            length,
            between_the_pieces: BetweenThePieces::NothingOfAFile,
        }
    }

    pub fn place_of_a_block_the_reference_reads(&self, block: u64) -> Option<u64> {
        let blocks_in_a_sector = SECTOR_DATA_BYTES.checked_div(u64::from(self.block_bytes))?;
        let sectors = self
            .object_length
            .saturating_sub(self.starts_at)
            .checked_div(self.sector_bytes)?
            .saturating_add(self.sectors_before_the_object);
        if block > sectors.saturating_mul(blocks_in_a_sector) {
            return None;
        }
        let place = self.place_of(self.address_of(block));
        (place.checked_add(u64::from(self.block_bytes))? <= self.object_length).then_some(place)
    }

    pub fn the_reference_reads_all_of(&self, first_block: u32, length: u32) -> bool {
        length
            .div_ceil(self.block_bytes)
            .checked_sub(1)
            .is_none_or(|more| {
                self.place_of_a_block_the_reference_reads(
                    u64::from(first_block).saturating_add(u64::from(more)),
                )
                .is_some()
            })
    }
}
