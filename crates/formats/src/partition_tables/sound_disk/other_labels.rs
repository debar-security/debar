use debar_platform::input::{InputError, ObjectBytes as _};

use crate::little_endian::read_within;
use crate::module::ObjectWindow;
use crate::object::Object;

const UNITS_FOR_A_START: u64 = 128;
const SECTOR: u64 = 512;
const SECTORS_SEARCHED_FOR_A_RIGID_DISK_BLOCK: u64 = 16;
const RIGID_DISK_BLOCK: &[u8] = b"RDSK";
const LABELS: [(u64, &[u8]); 13] = [
    (0, &[0x0b, 0xe5, 0xa9, 0x41]),
    (0, &[0xc9, 0xc2, 0xd4, 0xc1]),
    (508, &[0xda, 0xbe]),
    (0, BSD_LABEL),
    (64, BSD_LABEL),
    (128, BSD_LABEL),
    (512, BSD_LABEL),
    (576, BSD_LABEL),
    (524, &[0xee, 0xde, 0x0d, 0x60]),
    (29 * SECTOR + 4, &[0x0d, 0x60, 0x5e, 0xca]),
    (16_312, &[0x57, 0x29, 0x03, 0x00]),
    (16_312, &[0x00, 0x03, 0x29, 0x57]),
    (0, RIGID_DISK_BLOCK),
];
const BSD_LABEL: &[u8] = &[0x57, 0x45, 0x56, 0x82];

pub fn holds_one(disk: &Object<'_>, partitions: &[ObjectWindow]) -> Result<bool, InputError> {
    let starts = partitions
        .iter()
        .map(|partition| partition.offset)
        .filter(|start| *start > 0);
    for start in std::iter::once(0).chain(starts) {
        disk.work().charge_within_the_budget(UNITS_FOR_A_START)?;
        for (at, mark) in LABELS {
            if holds_at(disk, start.saturating_add(at), mark)? {
                return Ok(true);
            }
        }
    }
    for sector in 1..SECTORS_SEARCHED_FOR_A_RIGID_DISK_BLOCK {
        if holds_at(disk, sector.saturating_mul(SECTOR), RIGID_DISK_BLOCK)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn holds_at(disk: &Object<'_>, at: u64, mark: &[u8]) -> Result<bool, InputError> {
    Ok(read_within(disk, at, mark.length())?.is_some_and(|bytes| bytes == mark))
}
