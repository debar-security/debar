use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::InputError;

use crate::object::Object;
use crate::rar::blake2sp::{Blake2sp, Blake2spDigest};
use crate::rar::present::each_piece_present;

const BYTES_ENDING_A_BLAKE2SP_HASH_COSTS: u64 = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListedCheck {
    Crc32(u32),
    LowCrc16(u16),
    Blake2sp(Blake2spDigest),
    Rar14Checksum(u16),
}

impl ListedCheck {
    pub fn first_word(self) -> u32 {
        match self {
            Self::Crc32(crc) => crc,
            Self::LowCrc16(half) | Self::Rar14Checksum(half) => u32::from(half),
            Self::Blake2sp([first, second, third, fourth, ..]) => {
                u32::from_le_bytes([first, second, third, fourth])
            }
        }
    }
}

pub enum CheckBeingMade {
    Crc32(u32, flate2::Crc),
    LowCrc16(u16, flate2::Crc),
    Blake2sp(Blake2spDigest, Box<Blake2sp>),
    Rar14Checksum(u16, u16),
}

impl CheckBeingMade {
    pub fn against(listed: ListedCheck, work: &WorkMeter) -> Result<Self, InputError> {
        let check = match listed {
            ListedCheck::Crc32(listed) => Self::Crc32(listed, flate2::Crc::new()),
            ListedCheck::LowCrc16(listed) => Self::LowCrc16(listed, flate2::Crc::new()),
            ListedCheck::Blake2sp(listed) => Self::Blake2sp(listed, Box::new(Blake2sp::new())),
            ListedCheck::Rar14Checksum(listed) => Self::Rar14Checksum(listed, 0),
        };
        if let Self::Blake2sp(..) = check {
            work.charge_bytes_within_the_budget(
                ByteWork::HashedByBlake2sp,
                BYTES_ENDING_A_BLAKE2SP_HASH_COSTS,
            )?;
        }
        Ok(check)
    }

    const fn work_of_a_byte(&self) -> ByteWork {
        match self {
            Self::Blake2sp(..) => ByteWork::HashedByBlake2sp,
            Self::Crc32(..) | Self::LowCrc16(..) | Self::Rar14Checksum(..) => ByteWork::Digested,
        }
    }

    pub fn take(&mut self, bytes: &[u8], work: &WorkMeter) -> Result<(), InputError> {
        work.charge_bytes_within_the_budget(
            self.work_of_a_byte(),
            u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        )?;
        match self {
            Self::Crc32(_, crc) | Self::LowCrc16(_, crc) => crc.update(bytes),
            Self::Blake2sp(_, hash) => hash.update(bytes),
            Self::Rar14Checksum(_, sum) => {
                *sum = bytes.iter().fold(*sum, |sum, byte| {
                    sum.wrapping_add(u16::from(*byte)).rotate_left(1)
                });
            }
        }
        Ok(())
    }

    pub fn holds(self) -> bool {
        match self {
            Self::Crc32(listed, crc) => crc.sum() == listed,
            Self::LowCrc16(listed, crc) => crc.sum() & 0xffff == u32::from(listed),
            Self::Blake2sp(listed, hash) => hash.digest() == listed,
            Self::Rar14Checksum(listed, sum) => sum == listed,
        }
    }
}

pub fn holds_for_the_bytes_present(
    listed: ListedCheck,
    object: &Object<'_>,
    at: u64,
    wanted: u64,
) -> Result<bool, InputError> {
    let work = object.work();
    let mut check = CheckBeingMade::against(listed, &work)?;
    each_piece_present(object, at, wanted, &mut |piece| check.take(piece, &work))?;
    Ok(check.holds())
}

#[cfg(test)]
mod tests {
    use debar_matching::{INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS, WorkMeter};

    use super::{CheckBeingMade, ListedCheck};

    const INSTRUCTIONS_ENDING_A_BLAKE2SP_HASH: u64 = 27_000;

    #[test]
    fn a_blake2sp_hash_of_few_bytes_is_charged_for_the_blocks_that_end_it() {
        let work = WorkMeter::unlimited();
        assert!(CheckBeingMade::against(ListedCheck::Blake2sp([0; 32]), &work).is_ok());
        assert!(
            work.spent()
                >= INSTRUCTIONS_ENDING_A_BLAKE2SP_HASH / INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS
        );
    }
}
