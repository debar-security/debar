#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    Damaged,
    BeyondTheAllowance,
}

const LARGEST_COUNT: u64 = 0x8000_0000;
const NUMBER_BYTES: u32 = 8;
const CHECK_HELD_BYTES: u64 = 8;

pub struct HeaderReader<'h> {
    bytes: &'h [u8],
    allowance: u64,
    left_to_hold: u64,
}

impl<'h> HeaderReader<'h> {
    pub const fn new(bytes: &'h [u8], allowance: u64) -> Self {
        Self {
            bytes,
            allowance,
            left_to_hold: allowance,
        }
    }

    pub const fn held(&self) -> u64 {
        self.allowance.saturating_sub(self.left_to_hold)
    }

    pub fn hold(&mut self, bytes: u64) -> Result<(), Unread> {
        self.left_to_hold = self
            .left_to_hold
            .checked_sub(bytes)
            .ok_or(Unread::BeyondTheAllowance)?;
        Ok(())
    }

    pub fn left(&self) -> u64 {
        u64::try_from(self.bytes.len()).unwrap_or(u64::MAX)
    }

    pub fn byte(&mut self) -> Result<u8, Unread> {
        let (first, rest) = self.bytes.split_first().ok_or(Unread::Damaged)?;
        self.bytes = rest;
        Ok(*first)
    }

    pub fn bytes(&mut self, count: u64) -> Result<&'h [u8], Unread> {
        let count = usize::try_from(count).map_err(|_| Unread::Damaged)?;
        let (taken, rest) = self.bytes.split_at_checked(count).ok_or(Unread::Damaged)?;
        self.bytes = rest;
        Ok(taken)
    }

    pub fn skip(&mut self, count: u64) -> Result<(), Unread> {
        self.bytes(count).map(|_| ())
    }

    pub fn number(&mut self) -> Result<u64, Unread> {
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

    pub fn count(&mut self) -> Result<u32, Unread> {
        let value = self.number()?;
        if value >= LARGEST_COUNT {
            return Err(Unread::Damaged);
        }
        u32::try_from(value).map_err(|_| Unread::Damaged)
    }

    pub fn word(&mut self) -> Result<u32, Unread> {
        let bytes = self.bytes(4)?;
        let word: [u8; 4] = bytes.try_into().map_err(|_| Unread::Damaged)?;
        Ok(u32::from_le_bytes(word))
    }

    pub fn sized_data_skipped(&mut self) -> Result<(), Unread> {
        let size = self.number()?;
        self.skip(size)
    }

    pub fn sized_data_skipped_if_present(&mut self) -> Result<(), Unread> {
        let size = self.number()?;
        if size <= self.left() {
            self.skip(size)?;
        }
        Ok(())
    }

    pub fn internal(&mut self) -> Result<(), Unread> {
        if self.byte()? == 0 {
            Ok(())
        } else {
            Err(Unread::Damaged)
        }
    }

    pub fn flags(&mut self, count: u32) -> Result<Bits, Unread> {
        let packed = self.bytes(u64::from(count).div_ceil(8))?;
        self.hold(packed.length())?;
        Ok(Bits {
            packed: packed.to_vec(),
            count,
        })
    }

    pub fn flags_or_all(&mut self, count: u32) -> Result<Flags, Unread> {
        if self.byte()? != 0 {
            return Ok(Flags::All);
        }
        self.flags(count).map(Flags::Each)
    }

    pub fn checks(&mut self, count: u32) -> Result<Checks, Unread> {
        let defined = self.flags_or_all(count)?;
        let mut checks = Checks::default();
        for index in (0..count).filter(|index| defined.holds(*index)) {
            let check = self.word()?;
            self.hold(CHECK_HELD_BYTES)?;
            checks.defined.push((index, check));
        }
        Ok(checks)
    }
}

trait Length {
    fn length(&self) -> u64;
}

impl Length for [u8] {
    fn length(&self) -> u64 {
        u64::try_from(self.len()).unwrap_or(u64::MAX)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Bits {
    packed: Vec<u8>,
    count: u32,
}

impl Bits {
    pub fn get(&self, index: u32) -> Option<bool> {
        if index >= self.count {
            return None;
        }
        let byte = self.packed.get(usize::try_from(index / 8).ok()?)?;
        Some(byte.wrapping_shl(index % 8) & 0x80 != 0)
    }

    pub fn set_count(&self) -> u32 {
        (0..self.count)
            .filter(|index| self.get(*index) == Some(true))
            .fold(0u32, |set, _| set.saturating_add(1))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Flags {
    All,
    Each(Bits),
}

impl Flags {
    pub fn holds(&self, index: u32) -> bool {
        match self {
            Self::All => true,
            Self::Each(bits) => bits.get(index).unwrap_or(false),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Checks {
    pub defined: Vec<(u32, u32)>,
}

impl Checks {
    pub fn of(&self, index: u32) -> Option<u32> {
        self.defined
            .binary_search_by_key(&index, |(at, _)| *at)
            .ok()
            .and_then(|found| self.defined.get(found))
            .map(|(_, check)| *check)
    }
}

#[cfg(test)]
mod tests {
    use super::{HeaderReader, Unread};

    #[test]
    fn a_number_takes_one_more_byte_for_each_leading_one_bit() -> Result<(), Unread> {
        assert_eq!(HeaderReader::new(&[0x7f], 0).number()?, 0x7f);
        assert_eq!(HeaderReader::new(&[0x81, 0x02], 0).number()?, 0x0102);
        assert_eq!(HeaderReader::new(&[0xc0, 0x34, 0x12], 0).number()?, 0x1234);
        assert_eq!(
            HeaderReader::new(&[0xff, 1, 2, 3, 4, 5, 6, 7, 8], 0).number()?,
            0x0807_0605_0403_0201
        );
        Ok(())
    }

    #[test]
    fn a_checks_list_holds_only_the_checks_it_defines() -> Result<(), Unread> {
        let mut reader = HeaderReader::new(&[1, 1, 0, 0, 0, 2, 0, 0, 0], 64);
        let checks = reader.checks(2)?;
        assert_eq!((checks.of(0), checks.of(1)), (Some(1), Some(2)));
        let mut reader = HeaderReader::new(&[0, 0b0100_0000, 9, 0, 0, 0], 64);
        let checks = reader.checks(2)?;
        assert_eq!((checks.of(0), checks.of(1)), (None, Some(9)));
        Ok(())
    }

    #[test]
    fn what_a_header_holds_is_bounded_by_its_allowance() {
        let flags = [0u8; 64];
        let mut reader = HeaderReader::new(&flags, 32);
        assert_eq!(reader.flags(512), Err(Unread::BeyondTheAllowance));
    }
}
