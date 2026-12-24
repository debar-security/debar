use debar_platform::input::InputError;
use sha2::{Digest as _, Sha256};

use crate::apple_disk_image::order_of_equal_runs::SortedAsTheReferenceDoes;
use crate::apple_disk_image::trailer::crc32_at;
use crate::big_endian::{big_endian_u32, big_endian_u64};
use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::object::Object;

pub const SECTOR_BYTES: u64 = 512;
const HEADER_BYTES: usize = 204;
const RUN_BYTES: usize = 40;
const MARK: [u8; 4] = *b"mish";
const FIRST_SECTOR_AT: usize = 8;
const DATA_START_AT: usize = 24;
const CHECKSUM_AT: usize = 64;
const RUN_COUNT_AT: usize = 200;
const UNITS_FOR_A_RUN: u64 = 16;
const UNITS_FOR_A_RUN_HASHED: u64 = 40;
const UNITS_FOR_A_RUN_LOOKED_AT: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holding {
    Zeros,
    Ignored,
    Stored,
    Adc,
    Zlib,
    Bzip2,
    Lzfse,
    Lzma,
    Nothing,
    Unknown,
}

impl Holding {
    const fn of(kind: u32) -> Self {
        match kind {
            0 => Self::Zeros,
            2 => Self::Ignored,
            1 => Self::Stored,
            0x8000_0004 => Self::Adc,
            0x8000_0005 => Self::Zlib,
            0x8000_0006 => Self::Bzip2,
            0x8000_0007 => Self::Lzfse,
            0x8000_0008 => Self::Lzma,
            0x7fff_fffe | 0xffff_ffff => Self::Nothing,
            _ => Self::Unknown,
        }
    }

    const fn place(self) -> u8 {
        match self {
            Self::Zeros => 0,
            Self::Stored => 1,
            Self::Adc => 2,
            Self::Zlib => 3,
            Self::Bzip2 => 4,
            Self::Lzfse => 5,
            Self::Lzma => 6,
            Self::Nothing => 7,
            Self::Unknown => 8,
            Self::Ignored => 9,
        }
    }

    pub const fn is_read_by_the_reference(self) -> bool {
        matches!(
            self,
            Self::Zeros | Self::Ignored | Self::Stored | Self::Adc | Self::Zlib | Self::Bzip2
        )
    }

    pub const fn holds_data(self) -> bool {
        !matches!(self, Self::Zeros | Self::Ignored | Self::Nothing)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub holding: Holding,
    pub first_sector: u64,
    pub sectors: u64,
    pub offset: u64,
    pub length: u64,
}

impl Run {
    pub const fn bytes_declared(&self) -> u64 {
        self.sectors.saturating_mul(SECTOR_BYTES)
    }

    pub const fn first_byte(&self) -> u64 {
        self.first_sector.saturating_mul(SECTOR_BYTES)
    }
}

pub struct BlockTable {
    pub first_sector: u64,
    pub runs: ChargedList<Run>,
    pub data_starts_at: u64,
    pub checksum: Option<u32>,
}

pub enum TableRead {
    Table(BlockTable),
    NotATable,
    NoRoom,
}

pub trait TableBytes {
    fn fill(&mut self, into: &mut [u8]) -> Result<usize, InputError>;
}

impl BlockTable {
    pub fn read(
        bytes: &mut dyn TableBytes,
        source: &Object<'_>,
        memory: &BoundedMemory,
    ) -> Result<TableRead, InputError> {
        let mut header = [0u8; HEADER_BYTES];
        if bytes.fill(&mut header)? < HEADER_BYTES || !header.starts_with(&MARK) {
            return Ok(TableRead::NotATable);
        }
        let mut table = Self {
            first_sector: big_endian_u64(&header, FIRST_SECTOR_AT),
            runs: ChargedList::within(memory),
            data_starts_at: big_endian_u64(&header, DATA_START_AT),
            checksum: crc32_at(&header, CHECKSUM_AT),
        };
        for _ in 0..big_endian_u32(&header, RUN_COUNT_AT) {
            let mut run = [0u8; RUN_BYTES];
            source.work().charge_within_the_budget(UNITS_FOR_A_RUN)?;
            if bytes.fill(&mut run)? < RUN_BYTES {
                return Ok(TableRead::NotATable);
            }
            let run = Run {
                holding: Holding::of(big_endian_u32(&run, 0)),
                first_sector: big_endian_u64(&run, 8),
                sectors: big_endian_u64(&run, 16),
                offset: big_endian_u64(&run, 24),
                length: big_endian_u64(&run, 32),
            };
            if !table.runs.pushed(run) {
                return Ok(TableRead::NoRoom);
            }
        }
        Ok(TableRead::Table(table))
    }

    pub fn put_in_the_order_of_sectors(&mut self, source: &Object<'_>) -> Result<(), InputError> {
        let runs = u64::try_from(self.runs.len()).unwrap_or(u64::MAX);
        source.work().charge_within_the_budget(runs)?;
        if self.is_in_the_order_of_sectors() {
            return Ok(());
        }
        let work = source.work();
        SortedAsTheReferenceDoes { work: &work }.sort(self.runs.as_mut_slice())
    }

    pub fn charge_a_look_at_each_run(&self, source: &Object<'_>) -> Result<(), InputError> {
        let runs = u64::try_from(self.runs.len()).unwrap_or(u64::MAX);
        source
            .work()
            .charge_within_the_budget(runs.saturating_mul(UNITS_FOR_A_RUN_LOOKED_AT))
    }

    pub fn digest(&self, source: &Object<'_>) -> Result<[u8; 32], InputError> {
        let runs = u64::try_from(self.runs.len()).unwrap_or(u64::MAX);
        source
            .work()
            .charge_within_the_budget(runs.saturating_mul(UNITS_FOR_A_RUN_HASHED))?;
        let mut hasher = Sha256::new();
        hasher.update(self.data_starts_at.to_be_bytes());
        for run in self.runs.as_slice() {
            hasher.update([run.holding.place()]);
            for field in [run.first_sector, run.sectors, run.offset, run.length] {
                hasher.update(field.to_be_bytes());
            }
        }
        Ok(hasher.finalize().into())
    }

    fn is_in_the_order_of_sectors(&self) -> bool {
        self.runs
            .as_slice()
            .windows(2)
            .all(|pair| matches!(pair, [before, next] if before.first_sector <= next.first_sector))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use debar_matching::WorkMeter;

    use super::*;

    struct Held {
        bytes: Vec<u8>,
        at: usize,
    }

    impl TableBytes for Held {
        fn fill(&mut self, into: &mut [u8]) -> Result<usize, InputError> {
            let left = &self.bytes[self.at..];
            let count = left.len().min(into.len());
            into[..count].copy_from_slice(&left[..count]);
            self.at = self.at.saturating_add(count);
            Ok(count)
        }
    }

    #[test]
    fn each_run_is_charged_as_it_is_read() {
        let mut bytes = vec![0u8; HEADER_BYTES];
        bytes[..4].copy_from_slice(&MARK);
        bytes[RUN_COUNT_AT..RUN_COUNT_AT.saturating_add(4)].copy_from_slice(&300u32.to_be_bytes());
        bytes.extend_from_slice(&[0; RUN_BYTES].repeat(300));
        let work = WorkMeter::unlimited();
        let source = Object::held(Vec::new(), work.clone());
        let memory = BoundedMemory::bounded_by(None);
        let read = BlockTable::read(&mut Held { bytes, at: 0 }, &source, &memory).unwrap();
        assert!(matches!(read, TableRead::Table(table) if table.runs.len() == 300));
        assert!(work.spent() >= 300 * UNITS_FOR_A_RUN);
    }
}
