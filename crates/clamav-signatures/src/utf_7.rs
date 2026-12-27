const BITS_OF_A_DIGIT: u32 = 6;
const BITS_OF_A_UNIT: u32 = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Utf7 {
    ForMail,
    ForMailboxNames,
}

impl Utf7 {
    pub fn named(name: &str) -> Option<Self> {
        [
            ("UTF-7", Self::ForMail),
            ("UTF7", Self::ForMail),
            ("UTF-7-IMAP", Self::ForMailboxNames),
        ]
        .into_iter()
        .find_map(|(known, encoding)| known.eq_ignore_ascii_case(name).then_some(encoding))
    }

    pub const fn characters_of(self, document: &[u8]) -> Utf7Characters<'_> {
        Utf7Characters {
            encoding: self,
            unread: document,
            within: None,
        }
    }

    const fn opens_digits(self) -> u8 {
        match self {
            Self::ForMail => b'+',
            Self::ForMailboxNames => b'&',
        }
    }

    const fn stands_for_itself(self, byte: u8) -> bool {
        match self {
            Self::ForMail => matches!(byte, b'\t' | b'\n' | b'\r' | b' '..=b'}') && byte != b'\\',
            Self::ForMailboxNames => matches!(byte, b' '..=b'~'),
        }
    }

    const fn digit(self, byte: u8) -> Option<u8> {
        Some(match (self, byte) {
            (_, b'A'..=b'Z') => byte.wrapping_sub(b'A'),
            (_, b'a'..=b'z') => byte.wrapping_sub(b'a').wrapping_add(26),
            (_, b'0'..=b'9') => byte.wrapping_sub(b'0').wrapping_add(52),
            (_, b'+') => 62,
            (Self::ForMail, b'/') | (Self::ForMailboxNames, b',') => 63,
            _ => return None,
        })
    }
}

struct NotACharacter;

#[derive(Default)]
struct Digits {
    any: bool,
    bits: u32,
    count: u32,
    first_half: Option<u16>,
}

impl Digits {
    const fn end_within_a_character(&self) -> bool {
        self.first_half.is_some() || self.count >= BITS_OF_A_DIGIT || self.bits != 0
    }

    fn unit_completed_by(&mut self, digit: u8) -> Option<u16> {
        self.any = true;
        self.bits = self.bits.wrapping_shl(BITS_OF_A_DIGIT) | u32::from(digit);
        self.count = self.count.saturating_add(BITS_OF_A_DIGIT);
        let left = self.count.checked_sub(BITS_OF_A_UNIT)?;
        let unit = self.bits.wrapping_shr(left);
        self.count = left;
        self.bits &= 1u32.wrapping_shl(left).wrapping_sub(1);
        u16::try_from(unit).ok()
    }

    fn character_completed_by(&mut self, unit: u16) -> Option<Result<char, NotACharacter>> {
        let units = match self.first_half.take() {
            Some(first_half) => [first_half, unit],
            None if (0xd800..0xdc00).contains(&unit) => {
                self.first_half = Some(unit);
                return None;
            }
            None => return Some(char::from_u32(u32::from(unit)).ok_or(NotACharacter)),
        };
        Some(match char::decode_utf16(units).next() {
            Some(Ok(character)) => Ok(character),
            _ => Err(NotACharacter),
        })
    }
}

pub struct Utf7Characters<'b> {
    encoding: Utf7,
    unread: &'b [u8],
    within: Option<Digits>,
}

impl Iterator for Utf7Characters<'_> {
    type Item = Option<char>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let Some((byte, behind)) = self.unread.split_first() else {
                return self
                    .within
                    .take()
                    .is_some_and(|digits| !digits.any || digits.first_half.is_some())
                    .then_some(None);
            };
            let Some(mut digits) = self.within.take() else {
                self.unread = behind;
                if *byte == self.encoding.opens_digits() {
                    self.within = Some(Digits::default());
                    continue;
                }
                return Some(
                    self.encoding
                        .stands_for_itself(*byte)
                        .then_some(char::from(*byte)),
                );
            };
            if let Some(digit) = self.encoding.digit(*byte) {
                self.unread = behind;
                let completed = digits
                    .unit_completed_by(digit)
                    .and_then(|unit| digits.character_completed_by(unit));
                self.within = Some(digits);
                match completed {
                    Some(character) => return Some(character.ok()),
                    None => continue,
                }
            }
            let closed = *byte == b'-';
            if closed {
                self.unread = behind;
            }
            if digits.end_within_a_character()
                || (!closed && self.encoding == Utf7::ForMailboxNames)
            {
                return Some(None);
            }
            if closed && !digits.any {
                return Some(Some(char::from(self.encoding.opens_digits())));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Utf7;

    fn read(encoding: Utf7, text: &[u8]) -> Vec<Option<char>> {
        encoding.characters_of(text).collect()
    }

    #[test]
    fn every_digit_counts_as_its_place_among_them() {
        for (encoding, first, last) in [
            (Utf7::ForMail, b'+', b'/'),
            (Utf7::ForMailboxNames, b'&', b','),
        ] {
            let every_bit = [first, last, last, b'8', b'-'];
            assert_eq!(read(encoding, &every_bit), [Some('\u{ffff}')]);
            let with_a_plus = [first, b'A', b'+', b'8', b'-'];
            assert_eq!(read(encoding, &with_a_plus), [Some('\u{3ef}')]);
        }
        assert_eq!(
            read(Utf7::ForMail, b"+Zaz09w-").first(),
            Some(&Some('\u{65ac}'))
        );
    }

    #[test]
    fn a_character_cut_short_is_none() {
        for cut in [
            b"+".as_slice(),
            b"+2D0",
            b"+2D0-",
            b"+AAAA-",
            b"+3AA-",
            b"+2D0AZA-",
        ] {
            assert!(read(Utf7::ForMail, cut).contains(&None), "{cut:?}");
        }
    }
}
