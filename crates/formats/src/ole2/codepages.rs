mod beyond_two_bytes;
pub mod compositions;
mod decoder;
mod encodings;
mod four_byte_runs;
mod switching;

use debar_matching::SetupWork;
use debar_platform::input::ObjectBytes;

use crate::ole2::codepages::decoder::{AsciiKeeper, Characters, Decoder, Kept, leading_ascii};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Codepage(pub u16);

pub const LATIN_1: Codepage = Codepage(28591);
pub const UTF_16_LITTLE_ENDIAN: Codepage = Codepage(1200);
const NO_CODEPAGE: Codepage = Codepage(0);
const US_ASCII: Codepage = Codepage(20127);
const UTF_8: Codepage = Codepage(65001);
const CONTINUATION_MASK: u8 = 0b1100_0000;
const CONTINUATION: u8 = 0b1000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Decoding {
    AsTheReference,
    KeepingAscii,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Losses {
    pub ascii_reads_otherwise: bool,
    pub codepage_is_not_decoded: bool,
}

impl Losses {
    pub const fn and(self, other: Self) -> Self {
        Self {
            ascii_reads_otherwise: self.ascii_reads_otherwise || other.ascii_reads_otherwise,
            codepage_is_not_decoded: self.codepage_is_not_decoded || other.codepage_is_not_decoded,
        }
    }
}

pub fn to_utf8(bytes: &[u8], codepage: Codepage, decoding: Decoding) -> (Option<Vec<u8>>, Losses) {
    let mut check = ConversionCheck::new(codepage);
    check.take(bytes);
    let (converter, losses) = check.whole().finish(decoding);
    let text = converter.map(|mut converter| {
        let mut text = Vec::with_capacity(bytes.len());
        converter.convert(bytes, &mut text);
        converter.finish(&mut text);
        text
    });
    (text, losses)
}

pub fn work_of_converting(bytes: &[u8], codepage: Codepage) -> SetupWork {
    let ascii = match codepage {
        US_ASCII | UTF_8 => bytes.len(),
        Codepage(number) => {
            Decoder::of(number).map_or(0, |decoder| decoder.ascii_kept_apart_in(bytes))
        }
    };
    SetupWork::TextConverted {
        ascii,
        others: bytes.len().saturating_sub(ascii),
    }
}

#[derive(Debug, Clone, Copy)]
enum Reading {
    Copied,
    Decoded(Decoder),
    Failed,
    UnknownCodepage,
}

impl Reading {
    fn of(codepage: Codepage) -> Self {
        match codepage {
            US_ASCII | UTF_8 => Self::Copied,
            Codepage(number) => Decoder::of(number).map_or(Self::UnknownCodepage, Self::Decoded),
        }
    }
}

struct Utf8Bytes(i64);

impl Characters for Utf8Bytes {
    fn ascii(&mut self, run: &[u8]) {
        self.0 = self.0.saturating_add(count_of(run.len()));
    }

    fn character(&mut self, character: char) {
        self.0 = self.0.saturating_add(count_of(character.len_utf8()));
    }
}

fn count_of(bytes: usize) -> i64 {
    i64::try_from(bytes).unwrap_or(i64::MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Lead {
    at: i64,
    byte: u8,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct TextStart {
    taken: i64,
    converted: i64,
    ascii_changes: i64,
    first: Option<u8>,
}

impl TextStart {
    pub fn moved_from(self, check: &ConversionCheck, to: &ConversionCheck) -> Self {
        let moved = |at: i64, from: i64, to: i64| at.saturating_sub(from).saturating_add(to);
        Self {
            taken: moved(self.taken, check.taken, to.taken),
            converted: moved(self.converted, check.converted, to.converted),
            ascii_changes: moved(
                self.ascii_changes,
                check.ascii_changes(),
                to.ascii_changes(),
            ),
            first: self.first.or(check.first),
        }
    }
}

pub struct ConversionCheck {
    codepage: Codepage,
    reading: Reading,
    first: Option<u8>,
    last: Option<u8>,
    last_lead: Option<Lead>,
    taken: i64,
    converted: i64,
}

impl ConversionCheck {
    pub fn new(codepage: Codepage) -> Self {
        Self {
            codepage,
            reading: Reading::of(codepage),
            first: None,
            last: None,
            last_lead: None,
            taken: 0,
            converted: 0,
        }
    }

    pub const fn codepage(&self) -> Codepage {
        self.codepage
    }

    pub fn take(&mut self, bytes: &[u8]) {
        if self.codepage == UTF_8
            && let Some(at) = bytes
                .iter()
                .rposition(|byte| *byte & CONTINUATION_MASK != CONTINUATION)
            && let Some(byte) = bytes.get(at)
        {
            self.last_lead = Some(Lead {
                at: self.taken.saturating_add(count_of(at)),
                byte: *byte,
            });
        }
        if self.first.is_none() {
            self.first = bytes.first().copied();
        }
        if let Some(last) = bytes.last() {
            self.last = Some(*last);
        }
        self.taken = self.taken.saturating_add(count_of(bytes.len()));
        let decoder = match &mut self.reading {
            Reading::Decoded(decoder) => decoder,
            Reading::UnknownCodepage => {
                let beyond_ascii = bytes.iter().filter(|byte| !byte.is_ascii()).count();
                self.converted = self.converted.saturating_add(count_of(beyond_ascii));
                return;
            }
            Reading::Copied | Reading::Failed => return,
        };
        let mut converted = Utf8Bytes(0);
        let taken = decoder.take(bytes, &mut converted);
        self.converted = self.converted.saturating_add(converted.0);
        if taken.is_err() {
            self.reading = Reading::Failed;
        }
    }

    pub fn reads_on_as(&self, other: &Self) -> bool {
        let since_the_lead = |check: &Self| {
            check
                .last_lead
                .map(|lead| check.taken.saturating_sub(lead.at))
        };
        self.codepage == other.codepage
            && since_the_lead(self) == since_the_lead(other)
            && match (&self.reading, &other.reading) {
                (Reading::Decoded(decoder), Reading::Decoded(another)) => {
                    decoder.reads_on_as(another)
                }
                (Reading::Copied, Reading::Copied)
                | (Reading::Failed, Reading::Failed)
                | (Reading::UnknownCodepage, Reading::UnknownCodepage) => true,
                _ => false,
            }
    }

    fn ascii_changes(&self) -> i64 {
        match self.reading {
            Reading::Decoded(decoder) => i64::try_from(decoder.ascii_changes()).unwrap_or(i64::MAX),
            Reading::Copied | Reading::Failed | Reading::UnknownCodepage => 0,
        }
    }

    pub fn whole(&self) -> CheckedText<'_> {
        self.since(TextStart::default())
    }

    pub const fn since(&self, start: TextStart) -> CheckedText<'_> {
        CheckedText { check: self, start }
    }
}

pub struct CheckedText<'c> {
    check: &'c ConversionCheck,
    start: TextStart,
}

impl CheckedText<'_> {
    pub fn length(&self) -> u64 {
        u64::try_from(self.check.taken.saturating_sub(self.start.taken)).unwrap_or(0)
    }

    pub fn allocates_within(&self, largest_allocation: u64) -> bool {
        let fits = |bytes: u64| bytes.saturating_add(1) <= largest_allocation;
        match self.check.reading {
            Reading::Copied => fits(self.length()),
            Reading::Decoded(_) | Reading::Failed | Reading::UnknownCodepage => {
                let converted = self.check.converted.saturating_sub(self.start.converted);
                let first_attempt = self.length().saturating_mul(2);
                fits(first_attempt)
                    && (u64::try_from(converted).unwrap_or(0) <= first_attempt
                        || fits(first_attempt.saturating_mul(2)))
            }
        }
    }

    pub fn finish(&self, decoding: Decoding) -> (Option<Converter>, Losses) {
        if self.length() == 0 {
            return (None, Losses::default());
        }
        let codepage = self.check.codepage;
        let zeroed_from = (codepage == UTF_8)
            .then(|| self.utf8_zeroed_from())
            .flatten();
        let as_the_reference = match self.check.reading {
            Reading::Copied => Some(Converting::Copying {
                position: 0,
                zeroed_from: zeroed_from.map(|(from, _)| from),
            }),
            Reading::Decoded(decoder) if decoder.ends_whole() => {
                Decoder::of(codepage.0).map(Converting::Decoding)
            }
            Reading::Decoded(_) | Reading::Failed | Reading::UnknownCodepage => None,
        };
        let losses = Losses {
            ascii_reads_otherwise: match self.check.reading {
                Reading::Copied => zeroed_from.is_some_and(|(_, lead)| lead.is_ascii()),
                Reading::Decoded(decoder) => {
                    !decoder.ends_whole()
                        || !decoder.extends_ascii()
                        || decoder.withholds_a_letter()
                        || self.check.ascii_changes() > self.start.ascii_changes
                }
                Reading::Failed | Reading::UnknownCodepage => true,
            },
            codepage_is_not_decoded: matches!(self.check.reading, Reading::UnknownCodepage)
                && (codepage != NO_CODEPAGE || self.check.converted > self.start.converted),
        };
        let converting = match decoding {
            Decoding::AsTheReference => as_the_reference,
            Decoding::KeepingAscii => Some(match self.check.reading {
                Reading::Copied => Converting::Copying {
                    position: 0,
                    zeroed_from: None,
                },
                Reading::Decoded(_) | Reading::Failed | Reading::UnknownCodepage => {
                    Converting::KeepingAscii(AsciiKeeper::of(codepage.0))
                }
            }),
        };
        (converting.map(Converter), losses)
    }

    fn utf8_zeroed_from(&self) -> Option<(u64, u8)> {
        if self.check.last.is_some_and(|last| last & CONTINUATION == 0) {
            return None;
        }
        let within = self.check.last_lead.and_then(|lead| {
            let at = u64::try_from(lead.at.checked_sub(self.start.taken)?).ok()?;
            Some((at, lead.byte))
        });
        let (start, lead) = within.or_else(|| {
            self.start
                .first
                .or(self.check.first)
                .map(|first| (0, first))
        })?;
        let character_bytes = self.length().saturating_sub(start);
        let lead_ones = u64::from(lead.leading_ones());
        (lead_ones != character_bytes).then_some((start, lead))
    }
}

#[derive(Debug, Clone)]
pub struct Converter(Converting);

#[derive(Debug, Clone)]
enum Converting {
    Copying {
        position: u64,
        zeroed_from: Option<u64>,
    },
    Decoding(Decoder),
    KeepingAscii(AsciiKeeper),
}

impl Converter {
    pub fn convert(&mut self, bytes: &[u8], into: &mut Vec<u8>) {
        match &mut self.0 {
            Converting::Copying {
                position,
                zeroed_from,
            } => {
                let copied = zeroed_from
                    .map_or(u64::MAX, |from| from.saturating_sub(*position))
                    .min(bytes.length());
                let copied = usize::try_from(copied).unwrap_or(bytes.len());
                let converted_to = into.len().saturating_add(bytes.len());
                into.extend_from_slice(bytes.get(..copied).unwrap_or(bytes));
                into.resize(converted_to, 0);
                *position = position.saturating_add(bytes.length());
            }
            Converting::Decoding(decoder) => {
                let _checked_before = decoder.take(bytes, &mut Utf8Text(into));
            }
            Converting::KeepingAscii(keeper) => {
                let mut left = bytes;
                loop {
                    if keeper.holds_nothing() {
                        let (ascii, rest) = left
                            .split_at_checked(leading_ascii(left))
                            .unwrap_or((left, &[]));
                        into.extend_from_slice(ascii);
                        left = rest;
                    }
                    let Some((byte, rest)) = left.split_first() else {
                        break;
                    };
                    keeper.take(*byte, |kept| push_kept(kept, into));
                    left = rest;
                }
            }
        }
    }

    pub fn finish(&mut self, into: &mut Vec<u8>) {
        if let Converting::KeepingAscii(keeper) = &mut self.0 {
            keeper.finish(|kept| push_kept(kept, into));
        }
    }
}

struct Utf8Text<'t>(&'t mut Vec<u8>);

impl Characters for Utf8Text<'_> {
    fn ascii(&mut self, run: &[u8]) {
        self.0.extend_from_slice(run);
    }

    fn character(&mut self, character: char) {
        push_char(character, self.0);
    }
}

fn push_kept(kept: Kept, into: &mut Vec<u8>) {
    match kept {
        Kept::Character(character) => push_char(character, into),
        Kept::Byte(byte) => into.push(byte),
    }
}

fn push_char(character: char, into: &mut Vec<u8>) {
    let mut encoded = [0u8; 4];
    into.extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const WINDOWS_1252: Codepage = Codepage(1252);

    fn converted_in_pieces_of(
        bytes: &[u8],
        codepage: Codepage,
        decoding: Decoding,
        piece: usize,
    ) -> Option<Vec<u8>> {
        let mut check = ConversionCheck::new(codepage);
        for chunk in bytes.chunks(piece) {
            check.take(chunk);
        }
        let mut converter = check.whole().finish(decoding).0?;
        let mut utf8 = Vec::new();
        for chunk in bytes.chunks(piece) {
            converter.convert(chunk, &mut utf8);
        }
        converter.finish(&mut utf8);
        Some(utf8)
    }

    fn converts_alike_in_every_piece_size(
        bytes: &[u8],
        codepage: Codepage,
        expected: Option<&[u8]>,
    ) {
        reads_alike_in_every_piece_size(bytes, codepage, Decoding::AsTheReference, expected);
    }

    fn reads_alike_in_every_piece_size(
        bytes: &[u8],
        codepage: Codepage,
        decoding: Decoding,
        expected: Option<&[u8]>,
    ) {
        let (whole, _) = to_utf8(bytes, codepage, decoding);
        assert_eq!(whole.as_deref(), expected, "whole in {codepage:?}");
        for piece in 1..=bytes.len() {
            assert_eq!(
                converted_in_pieces_of(bytes, codepage, decoding, piece).as_deref(),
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
        assert!(ascii.whole().allocates_within(5));
        assert!(!ascii.whole().allocates_within(4));

        let mut latin = ConversionCheck::new(LATIN_1);
        latin.take(b"caf\xe9");
        assert!(latin.whole().allocates_within(9));
        assert!(!latin.whole().allocates_within(8));

        let mut euros = ConversionCheck::new(WINDOWS_1252);
        euros.take(b"\x80\x80");
        assert!(euros.whole().allocates_within(9));
        assert!(!euros.whole().allocates_within(8));

        let mut plain = ConversionCheck::new(WINDOWS_1252);
        plain.take(b"ab");
        assert!(plain.whole().allocates_within(5));
    }

    #[rustfmt::skip]
    const IN_EVERY_CODEPAGE: [(u16, &[u8], &str); 68] = [
        (37, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (437, b"\xc1\xc2\xc3", "\u{2534}\u{252c}\u{251c}"),
        (500, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (708, b"\xc1\xc2\xc3", "\u{621}\u{622}\u{623}"),
        (775, b"\xc1\xc2\xc3", "\u{2534}\u{252c}\u{251c}"),
        (850, b"\xc1\xc2\xc3", "\u{2534}\u{252c}\u{251c}"),
        (852, b"\xc1\xc2\xc3", "\u{2534}\u{252c}\u{251c}"),
        (855, b"\xc1\xc2\xc3", "\u{2534}\u{252c}\u{251c}"),
        (857, b"\xc1\xc2\xc3", "\u{2534}\u{252c}\u{251c}"),
        (860, b"\xc1\xc2\xc3", "\u{2534}\u{252c}\u{251c}"),
        (861, b"\xc1\xc2\xc3", "\u{2534}\u{252c}\u{251c}"),
        (863, b"\xc1\xc2\xc3", "\u{2534}\u{252c}\u{251c}"),
        (864, b"\xc1\xc2\xc3", "\u{fe80}\u{fe81}\u{fe83}"),
        (865, b"\xc1\xc2\xc3", "\u{2534}\u{252c}\u{251c}"),
        (866, b"\xc1\xc2\xc3", "\u{2534}\u{252c}\u{251c}"),
        (869, b"\xc1\xc2\xc3", "\u{2534}\u{252c}\u{251c}"),
        (870, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (874, b"\xc1\xc2\xc3", "\u{e21}\u{e22}\u{e23}"),
        (875, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (936, b"\xb0\xa1", "\u{554a}"),
        (949, b"\xb0\xa1", "\u{ac00}"),
        (950, b"\xb0\xa1", "\u{965b}"),
        (1026, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (1250, b"\xc1\xc2\xc3", "\u{c1}\u{c2}\u{102}"),
        (1251, b"\xc1\xc2\xc3", "\u{411}\u{412}\u{413}"),
        (1252, b"\xc1\xc2\xc3", "\u{c1}\u{c2}\u{c3}"),
        (1253, b"\xc1\xc2\xc3", "\u{391}\u{392}\u{393}"),
        (1254, b"\xc1\xc2\xc3", "\u{c1}\u{c2}\u{c3}"),
        (1255, b"\xc1\xc2\xc3", "\u{5b1}\u{5b2}\u{5b3}"),
        (1256, b"\xc1\xc2\xc3", "\u{621}\u{622}\u{623}"),
        (1257, b"\xc1\xc2\xc3", "\u{12e}\u{100}\u{106}"),
        (1258, b"\xcc\xd2\xde", "\u{300}\u{309}\u{303}"),
        (1361, b"\xb0\xa1", "\u{c330}"),
        (10000, b"\xc1\xc2\xc3", "\u{a1}\u{ac}\u{221a}"),
        (20273, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (20277, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (20278, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (20280, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (20284, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (20285, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (20290, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (20297, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (20420, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (20423, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (20424, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (20866, b"\xc1\xc2\xc3", "\u{430}\u{431}\u{446}"),
        (20871, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (20880, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (20905, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (20932, b"\xb0\xa1", "\u{4e9c}"),
        (21025, b"\xc1\xc2\xc3", "\u{41}\u{42}\u{43}"),
        (21866, b"\xc1\xc2\xc3", "\u{430}\u{431}\u{446}"),
        (28591, b"\xc1\xc2\xc3", "\u{c1}\u{c2}\u{c3}"),
        (28592, b"\xc1\xc2\xc3", "\u{c1}\u{c2}\u{102}"),
        (28593, b"\xc1\xc2\xc4", "\u{c1}\u{c2}\u{c4}"),
        (28594, b"\xc1\xc2\xc3", "\u{c1}\u{c2}\u{c3}"),
        (28595, b"\xc1\xc2\xc3", "\u{421}\u{422}\u{423}"),
        (28596, b"\xc1\xc2\xc3", "\u{621}\u{622}\u{623}"),
        (28597, b"\xc1\xc2\xc3", "\u{391}\u{392}\u{393}"),
        (28598, b"\xdf\xe0\xe1", "\u{2017}\u{5d0}\u{5d1}"),
        (28599, b"\xc1\xc2\xc3", "\u{c1}\u{c2}\u{c3}"),
        (28603, b"\xc1\xc2\xc3", "\u{12e}\u{100}\u{106}"),
        (28605, b"\xc1\xc2\xc3", "\u{c1}\u{c2}\u{c3}"),
        (51932, b"\xb0\xa1", "\u{4e9c}"),
        (51936, b"\xb0\xa1", "\u{554a}"),
        (51949, b"\xb0\xa1", "\u{ac00}"),
        (54936, b"\xb0\xa1", "\u{554a}"),
        (65001, b"\xc8\xa1", "\u{221}"),
    ];

    #[test]
    fn every_codepage_the_reference_converts_is_decoded_alike_whole_and_in_pieces() {
        for (codepage, bytes, text) in IN_EVERY_CODEPAGE {
            converts_alike_in_every_piece_size(bytes, Codepage(codepage), Some(text.as_bytes()));
        }
    }

    #[test]
    fn encodings_of_several_forms_convert_alike_whole_and_in_pieces() {
        for (codepage, bytes, text) in [
            (
                932,
                b"\x5c\x7e\xb1\x82\xa0".as_slice(),
                "\u{a5}\u{203e}\u{ff71}\u{3042}",
            ),
            (
                932,
                b"\x83\x80\x83\x94\x81\x9e\x82\x9f",
                "\u{30e0}\u{30f4}\u{25c7}\u{3041}",
            ),
            (950, b"\x80a", "\u{80}a"),
            (
                20932,
                b"a\x8e\xb1\x8f\xb0\xa1\xa4\xa2",
                "a\u{ff71}\u{4e02}\u{3042}",
            ),
            (1361, b"\x5c", "\u{20a9}"),
            (51949, b"\xa2\xe8", "\u{327e}"),
            (
                54936,
                b"\x81\x30\x81\x30\x90\x30\x81\x30a",
                "\u{80}\u{10000}a",
            ),
            (1201, b"\x00a\xd8\x3d\xde\x00", "a\u{1f600}"),
            (12000, b"\x00\xf6\x01\x00", "\u{1f600}"),
            (12001, b"\x00\x01\xf6\x00", "\u{1f600}"),
            (65000, b"a+2D3eAA-b+-", "a\u{1f600}b+"),
            (50220, b"plain", "plain"),
            (37, b"\xc8\x85\x93\x93\x96", "Hello"),
        ] {
            converts_alike_in_every_piece_size(bytes, Codepage(codepage), Some(text.as_bytes()));
        }
    }

    #[test]
    fn text_that_switches_character_sets_keeps_the_set_it_switched_to_whole_and_in_pieces() {
        for (codepage, bytes, text) in [
            (
                50220,
                b"a\x1b$B$\"\n$$\x1b(J\\~\x1b(B\\".as_slice(),
                "a\u{3042}\n\u{3044}\u{a5}\u{203e}\\",
            ),
            (50220, b"\x1b$@$\"\x1b(!", "\u{3042}\u{1b}\u{2500}"),
            (50220, b"\x1b(X", "\u{1b}(X"),
            (
                50221,
                b"\x1b$A0!\x1b$(C0!\x1b$(D0!\x1b(I1",
                "\u{554a}\u{ac00}\u{4e02}\u{ff71}",
            ),
            (50221, b"\x1b.A\x1bNi\x1b.F\x1bNa", "\u{e9}\u{3b1}"),
            (50222, b"\x1b$(O$w\x1b$(P!!", "\u{304b}\u{309a}\u{20089}"),
            (50225, b"\x1b$)Ca\x0e0!\x0fb\x1bc", "a\u{ac00}b\u{1b}c"),
        ] {
            converts_alike_in_every_piece_size(bytes, Codepage(codepage), Some(text.as_bytes()));
        }
    }

    #[test]
    fn hebrew_and_vietnamese_marks_join_their_letter_and_a_letter_left_waiting_is_dropped() {
        for (codepage, bytes, text) in [
            (1255, b"\xe0\xc7 ".as_slice(), "\u{fb2e} "),
            (1255, b"\xe0\xe1", "\u{5d0}"),
            (1255, b"\xf9\xcc\xd1 ", "\u{fb2c} "),
            (1255, b"\xf9\xd1\xcc ", "\u{fb2c} "),
            (1255, b"\xe0\xb9 ", "\u{5d0}\u{b9} "),
            (1258, b"a\xcc ", "\u{e0} "),
            (1258, b"ab ", "ab "),
            (1258, b"ab", "a"),
        ] {
            converts_alike_in_every_piece_size(bytes, Codepage(codepage), Some(text.as_bytes()));
        }
    }

    #[test]
    fn bytes_a_codepage_does_not_define_or_that_end_part_way_fail_whole_and_in_pieces() {
        for (codepage, bytes) in [
            (932, b"a\x82".as_slice()),
            (932, b"\x87\x40"),
            (936, b"\x81\x40"),
            (949, b"\xff\xff"),
            (54936, b"\x81\x30\x81"),
            (54936, b"\x81\x30\x81a"),
            (1253, b"\xaa"),
            (12000, b"\x00\xd8\x00\x00"),
            (65000, b"\\"),
            (65000, b"a+"),
            (50220, b"\x1b$B$"),
            (50220, b"\x1b$B$\x1b(B"),
            (50220, b"a\x1b("),
            (50221, b"\x1b$("),
            (50221, b"\x1bNa"),
            (50225, b"\x0e0!\n0!"),
            (50225, b"\x0e\x1b(B"),
            (50225, b"a\x1b$)"),
            (0, b"a"),
            (10007, b"a"),
        ] {
            converts_alike_in_every_piece_size(bytes, Codepage(codepage), None);
        }
    }

    #[test]
    fn text_keeping_ascii_holds_every_ascii_byte_and_every_character_its_codepage_defines() {
        for (codepage, bytes, text) in [
            (
                932,
                b"C:\\\x82\xa0~\x87\x40\x82".as_slice(),
                b"C:\\\xe3\x81\x82~\x87@\x82".as_slice(),
            ),
            (54936, b"\x81\x30\x81a\x81\x30", b"\x810\xe4\xb9\xa4\x810"),
            (1258, b"a\xccb", b"a\xcc\x80b"),
            (1200, b"a\0b", b"a\0b"),
            (37, b"ab\xc1", b"ab\xc1"),
            (65000, b"+AGE-", b"+AGE-"),
            (65001, b"a\x82", b"a\x82"),
            (999, b"a\\\xff", b"a\\\xff"),
        ] {
            reads_alike_in_every_piece_size(
                bytes,
                Codepage(codepage),
                Decoding::KeepingAscii,
                Some(text),
            );
        }
    }

    #[test]
    fn what_a_conversion_loses_is_told() {
        const NOTHING: Losses = Losses {
            ascii_reads_otherwise: false,
            codepage_is_not_decoded: false,
        };
        const ASCII: Losses = Losses {
            ascii_reads_otherwise: true,
            codepage_is_not_decoded: false,
        };
        const THE_CODEPAGE: Losses = Losses {
            ascii_reads_otherwise: true,
            codepage_is_not_decoded: true,
        };
        for (codepage, bytes, losses) in [
            (932, b"a\x82\xa0".as_slice(), NOTHING),
            (932, b"a\\", ASCII),
            (932, b"a\x82", ASCII),
            (1252, b"a\\\xe9", NOTHING),
            (1252, b"\x81", ASCII),
            (1258, b"ab ", NOTHING),
            (1258, b"ab", ASCII),
            (1258, b"a\xcc ", ASCII),
            (37, b"a", ASCII),
            (1200, b"a\0", ASCII),
            (65000, b"a-b", NOTHING),
            (65000, b"+-", ASCII),
            (65001, b"a\x82", ASCII),
            (65001, b"\xe2\x82", NOTHING),
            (20127, b"a\xff", NOTHING),
            (50220, b"a", NOTHING),
            (50220, b"\x1b(B", ASCII),
            (50220, b"\x1b(", ASCII),
            (50225, b"a\x0f", ASCII),
            (50225, b"a\x0e0", ASCII),
            (0, b"a", ASCII),
            (0, b"a\x80", THE_CODEPAGE),
            (999, b"a", THE_CODEPAGE),
            (0, b"", NOTHING),
        ] {
            assert_eq!(
                to_utf8(bytes, Codepage(codepage), Decoding::AsTheReference).1,
                losses,
                "{bytes:02x?} in {codepage}"
            );
        }
    }
}
