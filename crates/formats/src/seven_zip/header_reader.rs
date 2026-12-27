use debar_matching::SevenZipHeaderWork;

use crate::seven_zip::header_meter::HeaderMeter;
use crate::seven_zip::listed::{Listed, NotTaken};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    Damaged,
    BeyondTheAllowance,
    WorkSpent,
}

const LARGEST_COUNT: u64 = 0x8000_0000;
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
    meter: HeaderMeter,
}

impl<'h> HeaderReader<'h> {
    pub fn new(bytes: &'h [u8], allowance: u64, meter: HeaderMeter) -> Self {
        Self {
            bytes,
            allowance,
            left_to_hold: allowance,
            padding: None,
            beside_the_list: BesideTheList::Padding,
            not_taken: NotTaken::default(),
            meter,
        }
    }

    pub const fn meter(&self) -> &HeaderMeter {
        &self.meter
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
        self.bytes(1)?.first().copied().ok_or(Unread::Damaged)
    }

    pub fn bytes(&mut self, count: u64) -> Result<&'h [u8], Unread> {
        let length = usize::try_from(count).map_err(|_| Unread::Damaged)?;
        let (taken, rest) = self.bytes.split_at_checked(length).ok_or(Unread::Damaged)?;
        self.meter
            .pay(SevenZipHeaderWork::FieldRead { bytes: count })?;
        self.bytes = rest;
        Ok(taken)
    }

    pub fn number(&mut self) -> Result<u64, Unread> {
        let first = *self.bytes.first().ok_or(Unread::Damaged)?;
        let more_bytes = first.leading_ones();
        let number = self.bytes(u64::from(more_bytes).saturating_add(1))?;
        let low = number
            .iter()
            .skip(1)
            .rev()
            .fold(0u64, |low, byte| low.wrapping_shl(8) | u64::from(*byte));
        let high = u64::from(first & u8::MAX.checked_shr(more_bytes).unwrap_or(0));
        let above_the_low = high.checked_shl(more_bytes.saturating_mul(8)).unwrap_or(0);
        Ok(above_the_low | low)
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
        let size = self.number()?;
        if size <= self.left() {
            return self.sized_property_beside_the_list(property, size);
        }
        self.holds_content_beside_the_list();
        Ok(())
    }

    pub fn taken_if_next(&mut self, property: u64) -> Result<(), Unread> {
        let from_here = self.bytes;
        match self.number() {
            Ok(number) if number == property => {}
            Err(Unread::WorkSpent) => return Err(Unread::WorkSpent),
            Ok(_) | Err(Unread::Damaged | Unread::BeyondTheAllowance) => self.bytes = from_here,
        }
        Ok(())
    }

    pub fn ended(mut self) -> Result<BesideTheList, Unread> {
        let after_the_list = self.bytes(self.left())?;
        self.holds_beside_the_list(after_the_list);
        if !self.not_taken.is_nothing() {
            self.holds_content_beside_the_list();
        }
        Ok(self.beside_the_list)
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
        let flags = self.flags(count)?;
        self.meter
            .pay(SevenZipHeaderWork::FlagsLookedUp { flags: count })?;
        Ok(Flags::Each(flags))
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

impl<'h> HeaderReader<'h> {
    fn within(&self, data: &'h [u8]) -> Self {
        Self::new(data, 0, self.meter.clone())
    }

    pub fn beyond_the_flags(&self, data: &'h [u8], count: u32) -> Result<&'h [u8], Unread> {
        let mut flags = self.within(data);
        flags.bytes(u64::from(count).div_ceil(8))?;
        Ok(flags.bytes)
    }

    pub fn beyond_the_values_of_each_file(
        &self,
        data: &'h [u8],
        files: u32,
        value_bytes: u64,
    ) -> Result<&'h [u8], Unread> {
        let mut values = self.within(data);
        values.values_of_each_file(files, value_bytes)?;
        Ok(values.bytes)
    }

    pub fn values_of_each_file(&mut self, files: u32, value_bytes: u64) -> Result<(), Unread> {
        let defined = if self.byte()? == 0 {
            let flags = self.bytes(u64::from(files).div_ceil(8))?;
            set_among(flags, files, &self.meter)?
        } else {
            files
        };
        self.internal()?;
        self.bytes(u64::from(defined).saturating_mul(value_bytes))?;
        Ok(())
    }
}

fn set_among(flags: &[u8], count: u32, meter: &HeaderMeter) -> Result<u32, Unread> {
    meter.pay(SevenZipHeaderWork::FlagsCounted { bytes: flags.len() })?;
    let beyond_the_count = (count.next_multiple_of(8)).wrapping_sub(count);
    let within_the_last = u8::MAX.checked_shl(beyond_the_count).unwrap_or(0);
    let Some((last, whole)) = flags.split_last() else {
        return Ok(0);
    };
    Ok(whole
        .iter()
        .chain(&[last & within_the_last])
        .map(|flags| flags.count_ones())
        .fold(0u32, u32::saturating_add))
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

    pub fn set_count(&self, meter: &HeaderMeter) -> Result<u32, Unread> {
        set_among(&self.packed, self.count, meter)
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

#[derive(Debug, Clone, Copy, Default)]
pub struct ChecksPassed(usize);

impl Checks {
    pub fn next_if_of(&self, index: u32, passed: &mut ChecksPassed) -> Option<u32> {
        let (_, check) = self.defined.get(passed.0).filter(|(of, _)| *of == index)?;
        passed.0 = passed.0.saturating_add(1);
        Some(*check)
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::{Checks, ChecksPassed, HeaderReader, Unread};
    use crate::seven_zip::header_meter::HeaderMeter;

    fn reader(bytes: &[u8], allowance: u64) -> HeaderReader<'_> {
        HeaderReader::new(
            bytes,
            allowance,
            HeaderMeter::charging(WorkMeter::unlimited()),
        )
    }

    fn checks_of_both(checks: &Checks) -> (Option<u32>, Option<u32>) {
        let mut passed = ChecksPassed::default();
        (
            checks.next_if_of(0, &mut passed),
            checks.next_if_of(1, &mut passed),
        )
    }

    #[test]
    fn a_number_takes_one_more_byte_for_each_leading_one_bit() -> Result<(), Unread> {
        assert_eq!(reader(&[0x7f], 0).number()?, 0x7f);
        assert_eq!(reader(&[0x81, 0x02], 0).number()?, 0x0102);
        assert_eq!(reader(&[0xc0, 0x34, 0x12], 0).number()?, 0x1234);
        assert_eq!(
            reader(&[0xff, 1, 2, 3, 4, 5, 6, 7, 8], 0).number()?,
            0x0807_0605_0403_0201
        );
        Ok(())
    }

    #[test]
    fn a_checks_list_holds_only_the_checks_it_defines() -> Result<(), Unread> {
        let mut header = reader(&[1, 1, 0, 0, 0, 2, 0, 0, 0], 64);
        let checks = header.checks(2)?;
        assert_eq!(checks_of_both(&checks), (Some(1), Some(2)));
        let mut header = reader(&[0, 0b0100_0000, 9, 0, 0, 0], 64);
        let checks = header.checks(2)?;
        assert_eq!(checks_of_both(&checks), (None, Some(9)));
        Ok(())
    }

    #[test]
    fn flags_beyond_the_last_file_are_not_counted() -> Result<(), Unread> {
        const FILES: u32 = 3;
        const TWO_OF_THREE_FILES_AND_THE_REST_OF_THE_BYTE: u8 = 0b1011_1111;
        const A_VALUE_FOR_EACH_OF_TWO_FILES: [u8; 2] = [7, 8];
        let flags = [TWO_OF_THREE_FILES_AND_THE_REST_OF_THE_BYTE];
        let mut header = reader(&flags, 1);
        let counted = header.flags(FILES)?.set_count(header.meter())?;
        assert_eq!(counted, 2);

        let values = [&[0], &flags[..], &[0], &A_VALUE_FOR_EACH_OF_TWO_FILES].concat();
        let mut header = reader(&values, 0);
        header.values_of_each_file(FILES, 1)?;
        assert_eq!(header.left(), 0);
        Ok(())
    }

    #[test]
    fn what_a_header_holds_is_bounded_by_its_allowance() {
        let flags = [0u8; 64];
        let mut header = reader(&flags, 32);
        assert_eq!(header.flags(512), Err(Unread::BeyondTheAllowance));
    }
}
