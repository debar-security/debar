#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

const LARGEST_COUNT: u64 = 0x8000_0000;
const NUMBER_BYTES: u32 = 8;

pub struct HeaderReader<'h> {
    bytes: &'h [u8],
}

impl<'h> HeaderReader<'h> {
    pub const fn new(bytes: &'h [u8]) -> Self {
        Self { bytes }
    }

    pub fn left(&self) -> u64 {
        u64::try_from(self.bytes.len()).unwrap_or(u64::MAX)
    }

    pub fn byte(&mut self) -> Result<u8, Malformed> {
        let (first, rest) = self.bytes.split_first().ok_or(Malformed)?;
        self.bytes = rest;
        Ok(*first)
    }

    pub fn bytes(&mut self, count: u64) -> Result<&'h [u8], Malformed> {
        let count = usize::try_from(count).map_err(|_| Malformed)?;
        let (taken, rest) = self.bytes.split_at_checked(count).ok_or(Malformed)?;
        self.bytes = rest;
        Ok(taken)
    }

    pub fn skip(&mut self, count: u64) -> Result<(), Malformed> {
        self.bytes(count).map(|_| ())
    }

    pub fn number(&mut self) -> Result<u64, Malformed> {
        let first = self.byte()?;
        let mut value = 0u64;
        let mut mask = 0x80u8;
        for index in 0..NUMBER_BYTES {
            if first & mask == 0 {
                let high = u64::from(first & mask.wrapping_sub(1));
                return Ok(value.wrapping_add(high.wrapping_shl(index.saturating_mul(8))));
            }
            value |= u64::from(self.byte()?).wrapping_shl(index.saturating_mul(8));
            mask >>= 1;
        }
        Ok(value)
    }

    pub fn count(&mut self) -> Result<u32, Malformed> {
        let value = self.number()?;
        if value >= LARGEST_COUNT {
            return Err(Malformed);
        }
        u32::try_from(value).map_err(|_| Malformed)
    }

    pub fn word(&mut self) -> Result<u32, Malformed> {
        let bytes = self.bytes(4)?;
        let word: [u8; 4] = bytes.try_into().map_err(|_| Malformed)?;
        Ok(u32::from_le_bytes(word))
    }

    pub fn sized_data_skipped(&mut self) -> Result<(), Malformed> {
        let size = self.number()?;
        self.skip(size)
    }

    pub fn sized_data_skipped_if_present(&mut self) -> Result<(), Malformed> {
        let size = self.number()?;
        if size <= self.left() {
            self.skip(size)?;
        }
        Ok(())
    }

    pub fn internal(&mut self) -> Result<(), Malformed> {
        if self.byte()? == 0 {
            Ok(())
        } else {
            Err(Malformed)
        }
    }

    pub fn flags(&mut self, count: u32) -> Result<Vec<bool>, Malformed> {
        let count = u64::from(count);
        let needed = count.div_ceil(8);
        let packed = self.bytes(needed)?;
        Ok(packed
            .iter()
            .flat_map(|byte| (0..8).rev().map(move |bit| byte >> bit & 1 == 1))
            .take(usize::try_from(count).unwrap_or(usize::MAX))
            .collect())
    }

    pub fn flags_or_all(&mut self, count: u32) -> Result<Flags, Malformed> {
        if self.byte()? != 0 {
            return Ok(Flags::All);
        }
        self.flags(count).map(Flags::Each)
    }

    pub fn checks(&mut self, count: u32) -> Result<Vec<Option<u32>>, Malformed> {
        let defined = self.flags_or_all(count)?;
        let mut checks = Vec::new();
        for index in 0..count {
            checks.push(if defined.holds(index) {
                Some(self.word()?)
            } else {
                None
            });
        }
        Ok(checks)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Flags {
    All,
    Each(Vec<bool>),
}

impl Flags {
    pub fn holds(&self, index: u32) -> bool {
        match self {
            Self::All => true,
            Self::Each(flags) => usize::try_from(index)
                .ok()
                .and_then(|index| flags.get(index))
                .copied()
                .unwrap_or(false),
        }
    }

    pub fn defined(&self, count: u32) -> u32 {
        match self {
            Self::All => count,
            Self::Each(flags) => {
                u32::try_from(flags.iter().filter(|flag| **flag).count()).unwrap_or(u32::MAX)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{HeaderReader, Malformed};

    #[test]
    fn a_number_takes_one_more_byte_for_each_leading_one_bit() -> Result<(), Malformed> {
        assert_eq!(HeaderReader::new(&[0x7f]).number()?, 0x7f);
        assert_eq!(HeaderReader::new(&[0x81, 0x02]).number()?, 0x0102);
        assert_eq!(HeaderReader::new(&[0xc0, 0x34, 0x12]).number()?, 0x1234);
        assert_eq!(
            HeaderReader::new(&[0xff, 1, 2, 3, 4, 5, 6, 7, 8]).number()?,
            0x0807_0605_0403_0201
        );
        Ok(())
    }

    #[test]
    fn a_checks_list_with_every_check_defined_reads_a_word_for_each() -> Result<(), Malformed> {
        let mut reader = HeaderReader::new(&[1, 1, 0, 0, 0, 2, 0, 0, 0]);
        assert_eq!(reader.checks(2)?, [Some(1), Some(2)]);
        let mut reader = HeaderReader::new(&[0, 0b0100_0000, 9, 0, 0, 0]);
        assert_eq!(reader.checks(2)?, [None, Some(9)]);
        Ok(())
    }
}
