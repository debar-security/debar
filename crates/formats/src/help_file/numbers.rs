use std::cmp::Ordering;

use debar_matching::DecodingWork;

const MOST_BYTES: usize = 9;
const BITS_IN_A_BYTE: u32 = 7;
const MORE_FOLLOWS: u8 = 0x80;

pub struct Cursor<'b> {
    bytes: &'b [u8],
    at: usize,
    looked_at: usize,
}

impl<'b> Cursor<'b> {
    pub const fn starting(bytes: &'b [u8], at: usize) -> Self {
        Self {
            bytes,
            at,
            looked_at: 0,
        }
    }

    pub const fn bytes(&self) -> &'b [u8] {
        self.bytes
    }

    pub const fn at(&self) -> usize {
        self.at
    }

    pub fn work_done(&self) -> DecodingWork {
        DecodingWork::HelpFileEntry {
            bytes: u64::try_from(self.looked_at).unwrap_or(u64::MAX),
        }
    }

    fn next_byte(&mut self) -> Option<u8> {
        let byte = self.bytes.get(self.at).copied()?;
        self.at = self.at.saturating_add(1);
        self.looked_at = self.looked_at.saturating_add(1);
        Some(byte)
    }

    pub fn number(&mut self) -> Option<u64> {
        let mut number = 0u64;
        for _ in 0..MOST_BYTES {
            let byte = self.next_byte()?;
            number = number.checked_shl(BITS_IN_A_BYTE)? | u64::from(byte & !MORE_FOLLOWS);
            if byte & MORE_FOLLOWS == 0 {
                break;
            }
        }
        Some(number)
    }

    pub fn number_passed_over(&mut self) {
        while let Some(byte) = self.next_byte() {
            if byte & MORE_FOLLOWS == 0 {
                return;
            }
        }
    }

    pub fn name(&mut self) -> Option<&'b [u8]> {
        let length = low_half(self.number()?);
        let end = self.at.checked_add(usize::try_from(length).ok()?)?;
        let name = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(name)
    }

    pub fn name_beside(&mut self, wanted: &[u8]) -> Option<Ordering> {
        let found = self.name()?;
        let alike = wanted
            .iter()
            .zip(found)
            .take_while(|(wanted, found)| wanted.eq_ignore_ascii_case(found))
            .count();
        self.looked_at = self.looked_at.saturating_add(alike);
        let differing = wanted.get(alike).zip(found.get(alike));
        Some(differing.map_or_else(
            || wanted.len().cmp(&found.len()),
            |(wanted, found)| wanted.to_ascii_lowercase().cmp(&found.to_ascii_lowercase()),
        ))
    }
}

pub fn low_half(number: u64) -> u32 {
    u32::try_from(number & u64::from(u32::MAX)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::Cursor;

    #[test]
    fn a_number_is_seven_bits_a_byte_most_significant_first_and_ends_with_its_ninth_byte() {
        for (bytes, number, at) in [
            (&[0x05][..], Some(5), 1),
            (&[0x81, 0x00, 0xff], Some(128), 2),
            (&[0xff; 9], Some(i64::MAX.unsigned_abs()), 9),
            (&[0xff; 8], None, 8),
            (&[0x80, 0x80], None, 2),
            (&[], None, 0),
            (
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
                Some(i64::MAX.unsigned_abs()),
                9,
            ),
        ] {
            let mut cursor = Cursor::starting(bytes, 0);
            assert_eq!(cursor.number(), number, "{bytes:?}");
            assert_eq!(cursor.at(), at, "{bytes:?}");
        }
    }

    #[test]
    fn a_name_longer_than_what_is_left_is_no_name() {
        assert_eq!(Cursor::starting(b"\x02ab", 0).name(), Some(&b"ab"[..]));
        assert_eq!(Cursor::starting(b"\x03ab", 0).name(), None);
    }
}
