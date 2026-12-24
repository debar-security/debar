use crate::seven_zip::listed::{Listed, NotTaken};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    Damaged,
    BeyondTheAllowance,
}

const LARGEST_COUNT: u64 = 0x8000_0000;
const NUMBER_BYTES: u32 = 8;
const CHECK_HELD_BYTES: u64 = 8;

const DUMMY: u64 = 0x19;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum BesideTheList {
    Padding,
    Content,
}

pub struct HeaderReader<'h> {
    bytes: &'h [u8],
    allowance: u64,
    left_to_hold: u64,
    padding: Option<u8>,
    beside_the_list: BesideTheList,
    not_taken: NotTaken,
}

impl<'h> HeaderReader<'h> {
    pub fn new(bytes: &'h [u8], allowance: u64) -> Self {
        Self {
            bytes,
            allowance,
            left_to_hold: allowance,
            padding: None,
            beside_the_list: BesideTheList::Padding,
            not_taken: NotTaken::default(),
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

    pub const fn holds_content_beside_the_list(&mut self) {
        self.beside_the_list = BesideTheList::Content;
    }

    pub fn holds_beside_the_list(&mut self, data: &[u8]) {
        let Some(first) = data.first() else {
            return;
        };
        let padding = *self.padding.get_or_insert(*first);
        if data.iter().any(|byte| *byte != padding) {
            self.holds_content_beside_the_list();
        }
    }

    pub fn property_beside_the_list(&mut self, property: u64) -> Result<(), Unread> {
        let size = self.number()?;
        self.sized_property_beside_the_list(property, size)
    }

    pub fn sized_property_beside_the_list(
        &mut self,
        property: u64,
        size: u64,
    ) -> Result<(), Unread> {
        let data = self.bytes(size)?;
        if property == DUMMY {
            self.holds_beside_the_list(data);
        } else {
            self.holds_content_beside_the_list();
        }
        Ok(())
    }

    pub fn property_of_the_archive(&mut self, property: u64) -> Result<(), Unread> {
        let mut size_alone = Self::new(self.bytes, 0);
        let size = size_alone.number()?;
        if size <= size_alone.left() {
            return self.property_beside_the_list(property);
        }
        self.bytes = size_alone.bytes;
        self.holds_content_beside_the_list();
        Ok(())
    }

    pub fn taken_if_next(&mut self, property: u64) {
        let mut ahead = Self::new(self.bytes, 0);
        if ahead.number() == Ok(property) {
            self.bytes = ahead.bytes;
        }
    }

    pub fn ended(mut self) -> BesideTheList {
        self.holds_beside_the_list(self.bytes);
        if !self.not_taken.is_nothing() {
            self.holds_content_beside_the_list();
        }
        self.beside_the_list
    }

    pub fn listed<T>(&self, entries: Vec<T>) -> Listed<T> {
        self.not_taken.listed(entries)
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

pub fn beyond_the_flags(data: &[u8], count: u32) -> Result<&[u8], Unread> {
    let mut flags = HeaderReader::new(data, 0);
    flags.bytes(u64::from(count).div_ceil(8))?;
    Ok(flags.bytes)
}

pub fn beyond_the_values_of_each_file(
    data: &[u8],
    files: u32,
    value_bytes: u64,
) -> Result<&[u8], Unread> {
    let mut values = HeaderReader::new(data, data.length());
    values.values_of_each_file(files, value_bytes)?;
    Ok(values.bytes)
}

impl HeaderReader<'_> {
    pub fn values_of_each_file(&mut self, files: u32, value_bytes: u64) -> Result<(), Unread> {
        let defined = if self.byte()? == 0 {
            let flags = self.bytes(u64::from(files).div_ceil(8))?;
            set_among(flags, files)
        } else {
            files
        };
        self.internal()?;
        self.bytes(u64::from(defined).saturating_mul(value_bytes))?;
        Ok(())
    }
}

fn set_among(flags: &[u8], count: u32) -> u32 {
    let beyond_the_count = (count.next_multiple_of(8)).wrapping_sub(count);
    let within_the_last = u8::MAX.checked_shl(beyond_the_count).unwrap_or(0);
    let Some((last, whole)) = flags.split_last() else {
        return 0;
    };
    whole
        .iter()
        .chain(&[last & within_the_last])
        .map(|flags| flags.count_ones())
        .fold(0u32, u32::saturating_add)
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
