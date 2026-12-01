use debar_platform::input::ObjectBytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Codepage(pub u16);

pub const LATIN_1: Codepage = Codepage(28591);
pub const UTF_16_LITTLE_ENDIAN: Codepage = Codepage(1200);
const US_ASCII: Codepage = Codepage(20127);
const UTF_8: Codepage = Codepage(65001);
const WINDOWS_1252: Codepage = Codepage(1252);
const CONTINUATION_MASK: u8 = 0b1100_0000;
const CONTINUATION: u8 = 0b1000_0000;

const WINDOWS_1252_FROM_0X80: [Option<char>; 32] = [
    Some('\u{20ac}'),
    None,
    Some('\u{201a}'),
    Some('\u{0192}'),
    Some('\u{201e}'),
    Some('\u{2026}'),
    Some('\u{2020}'),
    Some('\u{2021}'),
    Some('\u{02c6}'),
    Some('\u{2030}'),
    Some('\u{0160}'),
    Some('\u{2039}'),
    Some('\u{0152}'),
    None,
    Some('\u{017d}'),
    None,
    None,
    Some('\u{2018}'),
    Some('\u{2019}'),
    Some('\u{201c}'),
    Some('\u{201d}'),
    Some('\u{2022}'),
    Some('\u{2013}'),
    Some('\u{2014}'),
    Some('\u{02dc}'),
    Some('\u{2122}'),
    Some('\u{0161}'),
    Some('\u{203a}'),
    Some('\u{0153}'),
    None,
    Some('\u{017e}'),
    Some('\u{0178}'),
];

const HIGH_SURROGATES: std::ops::RangeInclusive<u16> = 0xd800..=0xdbff;
const LOW_SURROGATES: std::ops::RangeInclusive<u16> = 0xdc00..=0xdfff;

pub fn to_utf8(bytes: &[u8], codepage: Codepage) -> Option<Vec<u8>> {
    let mut check = ConversionCheck::new(codepage);
    check.take(bytes);
    let mut converter = check.finish()?;
    let mut utf8 = Vec::with_capacity(bytes.len());
    converter.convert(bytes, &mut utf8);
    Some(utf8)
}

pub struct ConversionCheck {
    codepage: Codepage,
    length: u64,
    first: Option<u8>,
    last: Option<u8>,
    last_lead: Option<(u64, u8)>,
    units: Utf16Units,
    converted_length: u64,
    fails: bool,
}

impl ConversionCheck {
    pub const fn new(codepage: Codepage) -> Self {
        Self {
            codepage,
            length: 0,
            first: None,
            last: None,
            last_lead: None,
            units: Utf16Units::NONE,
            converted_length: 0,
            fails: false,
        }
    }

    pub fn take(&mut self, bytes: &[u8]) {
        if self.codepage == UTF_8 {
            for (byte, position) in bytes.iter().zip(self.length..) {
                if *byte & CONTINUATION_MASK != CONTINUATION {
                    self.last_lead = Some((position, *byte));
                }
            }
        }
        if self.first.is_none() {
            self.first = bytes.first().copied();
        }
        if let Some(last) = bytes.last() {
            self.last = Some(*last);
        }
        self.length = self.length.saturating_add(bytes.length());
        match self.codepage {
            US_ASCII | UTF_8 => {}
            LATIN_1 => {
                for byte in bytes {
                    self.convert_to(char::from(*byte).len_utf8());
                }
            }
            WINDOWS_1252 => {
                for byte in bytes {
                    match windows_1252(*byte) {
                        Some(character) => self.convert_to(character.len_utf8()),
                        None => self.fails = true,
                    }
                }
            }
            UTF_16_LITTLE_ENDIAN => {
                for byte in bytes {
                    match self.units.take(*byte, None) {
                        Some(converted) => self.convert_to(converted),
                        None => self.fails = true,
                    }
                }
            }
            _ => self.fails = true,
        }
    }

    fn convert_to(&mut self, converted_bytes: usize) {
        self.converted_length = self
            .converted_length
            .saturating_add(u64::try_from(converted_bytes).unwrap_or(u64::MAX));
    }

    pub fn allocates_within(&self, largest_allocation: u64) -> bool {
        let fits = |bytes: u64| bytes.saturating_add(1) <= largest_allocation;
        match self.codepage {
            US_ASCII | UTF_8 => fits(self.length),
            _ => {
                let first_attempt = self.length.saturating_mul(2);
                fits(first_attempt)
                    && (self.converted_length <= first_attempt
                        || fits(first_attempt.saturating_mul(2)))
            }
        }
    }

    pub fn finish(self) -> Option<Converter> {
        if self.fails || self.length == 0 || !self.units.finished() {
            return None;
        }
        let zeroed_from = if self.codepage == UTF_8 {
            self.utf8_zeroed_from()
        } else {
            None
        };
        Some(Converter {
            codepage: self.codepage,
            position: 0,
            zeroed_from,
            units: Utf16Units::NONE,
        })
    }

    fn utf8_zeroed_from(&self) -> Option<u64> {
        if self.last.is_some_and(|last| last & CONTINUATION == 0) {
            return None;
        }
        let (start, lead) = self
            .last_lead
            .or_else(|| self.first.map(|first| (0, first)))?;
        let character_bytes = self.length.saturating_sub(start);
        let lead_ones = u64::from(lead.leading_ones());
        (lead_ones != character_bytes).then_some(start)
    }
}

#[derive(Debug, Clone)]
pub struct Converter {
    codepage: Codepage,
    position: u64,
    zeroed_from: Option<u64>,
    units: Utf16Units,
}

impl Converter {
    pub fn convert(&mut self, bytes: &[u8], into: &mut Vec<u8>) {
        match self.codepage {
            UTF_8 => {
                for (byte, position) in bytes.iter().zip(self.position..) {
                    let zeroed = self.zeroed_from.is_some_and(|from| position >= from);
                    into.push(if zeroed { 0 } else { *byte });
                }
            }
            LATIN_1 => {
                for byte in bytes {
                    push_char(char::from(*byte), into);
                }
            }
            WINDOWS_1252 => {
                for character in bytes.iter().filter_map(|byte| windows_1252(*byte)) {
                    push_char(character, into);
                }
            }
            UTF_16_LITTLE_ENDIAN => {
                for byte in bytes {
                    let _converted = self.units.take(*byte, Some(into));
                }
            }
            _ => into.extend_from_slice(bytes),
        }
        self.position = self.position.saturating_add(bytes.length());
    }
}

#[derive(Debug, Clone, Copy)]
struct Utf16Units {
    odd_byte: Option<u8>,
    high_surrogate: Option<u16>,
}

impl Utf16Units {
    const NONE: Self = Self {
        odd_byte: None,
        high_surrogate: None,
    };

    fn take(&mut self, byte: u8, into: Option<&mut Vec<u8>>) -> Option<usize> {
        let Some(low_byte) = self.odd_byte.take() else {
            self.odd_byte = Some(byte);
            return Some(0);
        };
        let unit = u16::from_le_bytes([low_byte, byte]);
        let character = match self.high_surrogate.take() {
            Some(high) if LOW_SURROGATES.contains(&unit) => {
                char::decode_utf16([high, unit]).next().and_then(Result::ok)
            }
            Some(_) => None,
            None if HIGH_SURROGATES.contains(&unit) => {
                self.high_surrogate = Some(unit);
                return Some(0);
            }
            None => char::decode_utf16([unit]).next().and_then(Result::ok),
        };
        let character = character?;
        if let Some(into) = into {
            push_char(character, into);
        }
        Some(character.len_utf8())
    }

    const fn finished(self) -> bool {
        self.odd_byte.is_none() && self.high_surrogate.is_none()
    }
}

fn push_char(character: char, into: &mut Vec<u8>) {
    let mut encoded = [0u8; 4];
    into.extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
}

fn windows_1252(byte: u8) -> Option<char> {
    match byte {
        0x80..=0x9f => WINDOWS_1252_FROM_0X80
            .get(usize::from(byte.saturating_sub(0x80)))
            .copied()
            .flatten(),
        _ => Some(char::from(byte)),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn converted_in_pieces_of(bytes: &[u8], codepage: Codepage, piece: usize) -> Option<Vec<u8>> {
        let mut check = ConversionCheck::new(codepage);
        for chunk in bytes.chunks(piece) {
            check.take(chunk);
        }
        let mut converter = check.finish()?;
        let mut utf8 = Vec::new();
        for chunk in bytes.chunks(piece) {
            converter.convert(chunk, &mut utf8);
        }
        Some(utf8)
    }

    fn converts_alike_in_every_piece_size(
        bytes: &[u8],
        codepage: Codepage,
        expected: Option<&[u8]>,
    ) {
        assert_eq!(to_utf8(bytes, codepage).as_deref(), expected, "whole");
        for piece in 1..=bytes.len() {
            assert_eq!(
                converted_in_pieces_of(bytes, codepage, piece).as_deref(),
                expected,
                "in pieces of {piece}"
            );
        }
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn windows_1252_converts_alike_whole_and_in_pieces() {
        converts_alike_in_every_piece_size(b"a\x80b\x9f", WINDOWS_1252, Some("a€bŸ".as_bytes()));
        converts_alike_in_every_piece_size(b"ab\x81cd", WINDOWS_1252, None);
    }

    #[test]
    fn latin_1_and_us_ascii_convert_alike_whole_and_in_pieces() {
        converts_alike_in_every_piece_size(b"caf\xe9", LATIN_1, Some("café".as_bytes()));
        converts_alike_in_every_piece_size(b"plain\x7f", US_ASCII, Some(b"plain\x7f"));
    }

    #[test]
    fn utf_16_surrogate_pairs_split_across_pieces_convert_alike() {
        let text = "a\u{1f600}b\u{10348}";
        converts_alike_in_every_piece_size(
            &utf16(text),
            UTF_16_LITTLE_ENDIAN,
            Some(text.as_bytes()),
        );
    }

    #[test]
    fn utf_16_unpaired_surrogates_and_odd_lengths_fail_alike_in_pieces() {
        let mut unpaired_high = utf16("ab");
        unpaired_high.extend_from_slice(&0xd83du16.to_le_bytes());
        converts_alike_in_every_piece_size(&unpaired_high, UTF_16_LITTLE_ENDIAN, None);
        let mut high_then_letter = 0xd83du16.to_le_bytes().to_vec();
        high_then_letter.extend_from_slice(&utf16("a"));
        converts_alike_in_every_piece_size(&high_then_letter, UTF_16_LITTLE_ENDIAN, None);
        let mut lone_low = utf16("a");
        lone_low.extend_from_slice(&0xde00u16.to_le_bytes());
        converts_alike_in_every_piece_size(&lone_low, UTF_16_LITTLE_ENDIAN, None);
        converts_alike_in_every_piece_size(b"a\0b", UTF_16_LITTLE_ENDIAN, None);
    }

    #[test]
    fn utf_8_zeroes_only_an_unfinished_last_character_whole_and_in_pieces() {
        converts_alike_in_every_piece_size(
            "ok\u{e9}".as_bytes(),
            UTF_8,
            Some("ok\u{e9}".as_bytes()),
        );
        converts_alike_in_every_piece_size(b"ok\xe2\x82", UTF_8, Some(b"ok\0\0"));
        converts_alike_in_every_piece_size(b"\xe2\x82\xac\xe2", UTF_8, Some(b"\xe2\x82\xac\0"));
        converts_alike_in_every_piece_size(b"\x82\x82", UTF_8, Some(b"\0\0"));
    }

    #[test]
    fn a_conversion_allocates_what_the_codepage_needs() {
        let mut ascii = ConversionCheck::new(US_ASCII);
        ascii.take(b"abcd");
        assert!(ascii.allocates_within(5));
        assert!(!ascii.allocates_within(4));

        let mut latin = ConversionCheck::new(LATIN_1);
        latin.take(b"caf\xe9");
        assert!(latin.allocates_within(9));
        assert!(!latin.allocates_within(8));

        let mut euros = ConversionCheck::new(WINDOWS_1252);
        euros.take(b"\x80\x80");
        assert!(euros.allocates_within(9));
        assert!(!euros.allocates_within(8));

        let mut plain = ConversionCheck::new(WINDOWS_1252);
        plain.take(b"ab");
        assert!(plain.allocates_within(5));
    }
}
