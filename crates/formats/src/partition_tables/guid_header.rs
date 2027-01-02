use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes as _};
use flate2::Crc;

use crate::little_endian::{Fields, read_within};
use crate::module::ObjectWindow;
use crate::object::Object;

pub const MARK: &[u8] = b"EFI PART";
pub const MARK_THE_OTHER_WAY_ROUND: &[u8] = b"TRAP IFE";
pub const SECTOR_SIZES_THE_REFERENCE_READS: [u64; 4] = [512, 1024, 2048, 4096];
pub const SECTOR_SIZES: [u64; 5] = [512, 1024, 2048, 4096, 8192];
pub const HEADER_BYTES: u64 = 92;
pub const ENTRY_BYTES: u64 = 128;
const HEADER_SIZE_AT: usize = 12;
const HEADER_CHECKSUM_AT: usize = 16;
const RESERVED_AT: usize = 20;
const OWN_PLACE_AT: usize = 24;
const OTHER_PLACE_AT: usize = 32;
const FIRST_USABLE_AT: usize = 40;
const LAST_USABLE_AT: usize = 48;
const TABLE_STARTS_AT: usize = 72;
const ENTRIES_AT: usize = 80;
const ENTRY_SIZE_AT: usize = 84;
const TABLE_CHECKSUM_AT: usize = 88;
const KIND_BYTES: usize = 16;
const FIRST_SECTOR_AT: usize = 32;
const LAST_SECTOR_AT: usize = 40;
const BYTES_CHECKED_AT_ONCE: u64 = 4096;
const UNITS_FOR_A_HEADER: u64 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuidHeader {
    pub size: u64,
    pub checksum: u32,
    pub reserved: u32,
    pub own_place: u64,
    pub other_place: u64,
    pub first_usable: u64,
    pub last_usable: u64,
    pub table_starts_at: u64,
    pub entries: u32,
    pub entry_size: u32,
    pub table_checksum: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuidEntry {
    pub holds_nothing: bool,
    pub first: u64,
    pub last: u64,
}

pub fn is_marked_at(disk: &Object<'_>, at: u64) -> Result<bool, InputError> {
    Ok(read_within(disk, at, 8)?.is_some_and(|mark| mark == MARK))
}

impl GuidHeader {
    pub fn at(disk: &Object<'_>, at: u64) -> Result<Option<Self>, InputError> {
        disk.work().charge_within_the_budget(UNITS_FOR_A_HEADER)?;
        let Some(bytes) =
            read_within(disk, at, HEADER_BYTES)?.filter(|bytes| bytes.starts_with(MARK))
        else {
            return Ok(None);
        };
        let fields = Fields::of(&bytes);
        Ok(Some(Self {
            size: u64::from(fields.u32_at(HEADER_SIZE_AT)),
            checksum: fields.u32_at(HEADER_CHECKSUM_AT),
            reserved: fields.u32_at(RESERVED_AT),
            own_place: fields.u64_at(OWN_PLACE_AT),
            other_place: fields.u64_at(OTHER_PLACE_AT),
            first_usable: fields.u64_at(FIRST_USABLE_AT),
            last_usable: fields.u64_at(LAST_USABLE_AT),
            table_starts_at: fields.u64_at(TABLE_STARTS_AT),
            entries: fields.u32_at(ENTRIES_AT),
            entry_size: fields.u32_at(ENTRY_SIZE_AT),
            table_checksum: fields.u32_at(TABLE_CHECKSUM_AT),
        }))
    }

    pub fn is_whole(
        &self,
        disk: &Object<'_>,
        at: u64,
        sector_size: u64,
    ) -> Result<bool, InputError> {
        if !(HEADER_BYTES..=sector_size).contains(&self.size) {
            return Ok(false);
        }
        let Some(mut bytes) = read_within(disk, at, self.size)? else {
            return Ok(false);
        };
        if let Some(field) = bytes.get_mut(HEADER_CHECKSUM_AT..RESERVED_AT) {
            field.fill(0);
        }
        disk.work()
            .charge_bytes_within_the_budget(ByteWork::Digested, self.size)?;
        let mut checksum = Crc::new();
        checksum.update(&bytes);
        Ok(checksum.sum() == self.checksum)
    }

    pub fn table_is_whole(
        &self,
        disk: &Object<'_>,
        sector_size: u64,
        length: u64,
    ) -> Result<bool, InputError> {
        let Some(mut at) = self.table_starts_at.checked_mul(sector_size) else {
            return Ok(false);
        };
        let Some(end) = at.checked_add(length).filter(|end| *end <= disk.length()) else {
            return Ok(false);
        };
        let mut checksum = Crc::new();
        while at < end {
            let piece = end.saturating_sub(at).min(BYTES_CHECKED_AT_ONCE);
            disk.work()
                .charge_bytes_within_the_budget(ByteWork::Digested, piece)?;
            let Some(bytes) = read_within(disk, at, piece)? else {
                return Ok(false);
            };
            checksum.update(&bytes);
            at = at.saturating_add(piece);
        }
        Ok(checksum.sum() == self.table_checksum)
    }

    pub fn is_read_by_the_reference(
        &self,
        disk: &Object<'_>,
        at: u64,
        sector_size: u64,
    ) -> Result<bool, InputError> {
        let in_sectors = |bytes: u64| bytes.checked_div(sector_size).unwrap_or_default();
        let last_sector = in_sectors(disk.length()).saturating_sub(1);
        let places = (self.own_place, self.other_place);
        let table_bytes = u64::from(self.entries.wrapping_mul(self.entry_size));
        let table_ends = self
            .table_starts_at
            .wrapping_add(in_sectors(table_bytes))
            .wrapping_sub(1);
        let usable = self.first_usable..=self.last_usable;
        let holds = self.size == HEADER_BYTES
            && self.reserved == 0
            && (places == (1, last_sector) || places == (last_sector, 1))
            && self.first_usable > 1
            && self.first_usable <= self.last_usable
            && self.last_usable < last_sector
            && !(self.table_starts_at..=table_ends).contains(&self.first_usable)
            && !usable.contains(&self.table_starts_at)
            && self.table_starts_at > 1
            && table_ends < last_sector
            && u64::from(self.entry_size) == ENTRY_BYTES;
        Ok(holds
            && self.is_whole(disk, at, sector_size)?
            && self.table_is_whole(disk, sector_size, table_bytes)?)
    }
}

impl GuidEntry {
    pub fn at(disk: &Object<'_>, at: u64) -> Result<Option<Self>, InputError> {
        Ok(read_within(disk, at, ENTRY_BYTES)?.map(|bytes| {
            let fields = Fields::of(&bytes);
            Self {
                holds_nothing: bytes.iter().take(KIND_BYTES).all(|byte| *byte == 0),
                first: fields.u64_at(FIRST_SECTOR_AT),
                last: fields.u64_at(LAST_SECTOR_AT),
            }
        }))
    }

    pub const fn says_nothing(&self) -> bool {
        self.first == 0 && self.last == 0
    }

    pub const fn window(&self, sector_size: u64) -> ObjectWindow {
        let sectors = self.last.saturating_sub(self.first).saturating_add(1);
        ObjectWindow {
            offset: self.first.saturating_mul(sector_size),
            length: sectors.saturating_mul(sector_size),
        }
    }
}
