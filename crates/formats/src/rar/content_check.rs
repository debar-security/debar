use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::InputError;

use crate::object::Object;
use crate::rar::blake2sp::{Blake2sp, Blake2spDigest};
use crate::rar::present::each_piece_present;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListedCheck {
    Crc32(u32),
    LowCrc16(u16),
    Blake2sp(Blake2spDigest),
    Rar14Checksum(u16),
}

pub enum CheckBeingMade {
    Crc32(u32, flate2::Crc),
    LowCrc16(u16, flate2::Crc),
    Blake2sp(Blake2spDigest, Box<Blake2sp>),
    Rar14Checksum(u16, u16),
}

impl CheckBeingMade {
    pub fn against(listed: ListedCheck) -> Self {
        match listed {
            ListedCheck::Crc32(listed) => Self::Crc32(listed, flate2::Crc::new()),
            ListedCheck::LowCrc16(listed) => Self::LowCrc16(listed, flate2::Crc::new()),
            ListedCheck::Blake2sp(listed) => Self::Blake2sp(listed, Box::new(Blake2sp::new())),
            ListedCheck::Rar14Checksum(listed) => Self::Rar14Checksum(listed, 0),
        }
    }

    pub fn take(&mut self, bytes: &[u8], work: &WorkMeter) -> Result<(), InputError> {
        work.charge_bytes_within_the_budget(
            ByteWork::Digested,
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
    let mut check = CheckBeingMade::against(listed);
    each_piece_present(object, at, wanted, &mut |piece| check.take(piece, &work))?;
    Ok(check.holds())
}
