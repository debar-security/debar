use crate::little_endian::Fields;

pub const PRIMARY_VOLUME: u16 = 1;
pub const ANCHOR: u16 = 2;
pub const SEQUENCE_GOES_ON: u16 = 3;
pub const IMPLEMENTATION_USE_VOLUME: u16 = 4;
pub const PARTITION: u16 = 5;
pub const LOGICAL_VOLUME: u16 = 6;
pub const UNALLOCATED_SPACE: u16 = 7;
pub const TERMINATING: u16 = 8;
pub const INTEGRITY: u16 = 9;
pub const FILE_SET: u16 = 256;
pub const FILE_IDENTIFIER: u16 = 257;
pub const ALLOCATION_EXTENT: u16 = 258;
pub const INDIRECT_ENTRY: u16 = 259;
pub const FILE_ENTRY: u16 = 261;
pub const TERMINAL_ENTRY: u16 = 260;
pub const ATTRIBUTES_HEADER: u16 = 262;
pub const UNALLOCATED_SPACE_ENTRY: u16 = 263;
pub const SPACE_BITMAP: u16 = 264;
pub const EXTENDED_FILE_ENTRY: u16 = 266;
pub const TAG_BYTES: usize = 16;

const VERSION_AT: usize = 2;
const VERSIONS_OF_THE_STANDARD: [u16; 2] = [2, 3];
const CHECKSUM_AT: usize = 4;
const CHECK_AT: usize = 8;
const CHECKED_LENGTH_AT: usize = 10;
const LOCATION_AT: usize = 12;
const POLYNOMIAL: u16 = 0x1021;
const CHECKS_OF_A_BYTE: [u16; 256] = checks_of_a_byte();
const BYTES_CHECKED_FOR_A_UNIT: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag {
    pub identifier: u16,
    pub location: u32,
    pub standing: Standing,
    version: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Sound,
    ItsContentIsDamaged,
    NoTag,
}

impl Tag {
    pub fn of(descriptor: &[u8]) -> Self {
        let fields = Fields::of(descriptor);
        let head = descriptor.get(..TAG_BYTES).unwrap_or_default();
        let sum = head
            .iter()
            .enumerate()
            .filter(|(at, _)| *at != CHECKSUM_AT)
            .fold(0u8, |sum, (_, byte)| sum.wrapping_add(*byte));
        let is_a_tag =
            head.iter().any(|byte| *byte != 0) && head.get(CHECKSUM_AT).copied() == Some(sum);
        let content_is_sound = || {
            let length = Self::checked_length_in(descriptor);
            TAG_BYTES
                .checked_add(length)
                .and_then(|end| descriptor.get(TAG_BYTES..end))
                .is_some_and(|content| check_of(content) == fields.u16_at(CHECK_AT))
        };
        Self {
            identifier: fields.u16_at(0),
            location: fields.u32_at(LOCATION_AT),
            standing: if !is_a_tag {
                Standing::NoTag
            } else if content_is_sound() {
                Standing::Sound
            } else {
                Standing::ItsContentIsDamaged
            },
            version: fields.u16_at(VERSION_AT),
        }
    }

    pub fn checked_length_in(descriptor: &[u8]) -> usize {
        usize::from(Fields::of(descriptor).u16_at(CHECKED_LENGTH_AT))
    }

    pub fn is(self, identifier: u16) -> bool {
        self.identifier == identifier && self.standing != Standing::NoTag
    }

    pub fn is_sound(self) -> bool {
        self.standing == Standing::Sound
    }

    pub fn belongs_at(self, location: u64) -> bool {
        self.is_sound()
            && VERSIONS_OF_THE_STANDARD.contains(&self.version)
            && u64::from(self.location) == location
    }
}

pub fn units_to_check(bytes: usize) -> u64 {
    u64::try_from(bytes.div_ceil(BYTES_CHECKED_FOR_A_UNIT)).unwrap_or(u64::MAX)
}

pub fn is_unrecorded(descriptor: &[u8]) -> bool {
    descriptor.iter().all(|byte| *byte == 0)
}

fn check_of(content: &[u8]) -> u16 {
    content.iter().fold(0, |check, byte| {
        let [high, low] = check.to_be_bytes();
        let from_the_table = CHECKS_OF_A_BYTE
            .get(usize::from(high ^ byte))
            .copied()
            .unwrap_or(0);
        u16::from_be_bytes([low, 0]) ^ from_the_table
    })
}

const fn checks_of_a_byte() -> [u16; 256] {
    let mut checks = [0u16; 256];
    let mut byte = 0u16;
    let mut left: &mut [u16] = &mut checks;
    while let Some((check, rest)) = left.split_first_mut() {
        *check = byte << 8;
        let mut bits_left = u8::MAX;
        while bits_left != 0 {
            *check = if *check & 0x8000 == 0 {
                *check << 1
            } else {
                (*check << 1) ^ POLYNOMIAL
            };
            bits_left >>= 1;
        }
        byte = byte.wrapping_add(1);
        left = rest;
    }
    checks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_check_is_the_one_the_standard_gives_as_its_example() {
        assert_eq!(check_of(&[0x70, 0x6a, 0x77]), 0x3299);
        assert_eq!(check_of(b"123456789"), 0x31c3);
    }
}
