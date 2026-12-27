use std::ops::ControlFlow;

use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::headers::CommentCharacters;
use crate::rar::names::{LAST_ASCII, MARK_OF_RAW_BYTES, byte_carried_by};
use crate::rar::present::bytes_present;

const LONGEST_COMMENT_TEXT: usize = 65_535;
const PIECE_LENGTH: u64 = 64 * 1024;
const REPLACEMENT_CHARACTER: u32 = 0xfffd;
const UNPAIRED_BYTE: u16 = 0xfffd;
const HIGH_SURROGATES: std::ops::RangeInclusive<u16> = 0xd800..=0xdbff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Conversion {
    BytesAsStored,
    AsciiOnly,
    RawBytesCarried,
}

pub fn comment_text(
    characters: CommentCharacters,
    stored: &dyn ObjectBytes,
    work: &WorkMeter,
) -> Result<Vec<u8>, InputError> {
    let mut text = CommentTextOfAStream::new(characters);
    each_piece(stored, &mut |piece, _| {
        text.take(piece, work)?;
        Ok(if text.done() {
            Piece::Stopped
        } else {
            Piece::Carry(&[])
        })
    })?;
    Ok(text.text())
}

pub fn utf8_of_utf16(
    comment: &Object<'_>,
    each: &mut dyn FnMut(&[u8]) -> Result<(), ModuleError>,
) -> Result<(), ModuleError> {
    let length = comment.length();
    let mut at = 0u64;
    let mut high_surrogate = None;
    while at < length {
        let taken = length.saturating_sub(at).min(PIECE_LENGTH);
        let piece = bytes_present(comment, at, taken)?;
        at = at.saturating_add(taken);
        comment.charge_read_as_comment_text(piece.len())?;
        let units = piece.chunks(2).map(|unit| match unit {
            [low, high] => u16::from_le_bytes([*low, *high]),
            _ => UNPAIRED_BYTE,
        });
        let mut units: Vec<u16> = high_surrogate.take().into_iter().chain(units).collect();
        if at < length {
            high_surrogate = units.pop_if(|last| HIGH_SURROGATES.contains(last));
        }
        each(String::from_utf16_lossy(&units).as_bytes())?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentExtent {
    read: u64,
    last_byte_not_zero_ends_at: u64,
}

impl ContentExtent {
    pub const fn new() -> Self {
        Self {
            read: 0,
            last_byte_not_zero_ends_at: 0,
        }
    }

    pub fn of(comment: &dyn ObjectBytes) -> Result<Self, InputError> {
        let mut extent = Self::new();
        each_piece(comment, &mut |piece, _| {
            extent.take(piece);
            Ok(Piece::Carry(&[]))
        })?;
        Ok(extent)
    }

    pub fn take(&mut self, bytes: &[u8]) {
        if let Some(last) = bytes.iter().rposition(|byte| *byte != 0) {
            let ends_at = u64::try_from(last).unwrap_or(u64::MAX).saturating_add(1);
            self.last_byte_not_zero_ends_at = self.read.saturating_add(ends_at);
        }
        self.read = self
            .read
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    }

    pub fn is_all_in(self, zero_ended_text: &[u8]) -> bool {
        let text = zero_ended_text.len().saturating_sub(1);
        u64::try_from(text).ok() == Some(self.last_byte_not_zero_ends_at)
    }
}

#[derive(Default)]
struct ConversionFound {
    mark_before_the_first_zero: Option<bool>,
}

impl ConversionFound {
    fn after(&mut self, character: u32) -> ControlFlow<()> {
        match character {
            0 => self.mark_before_the_first_zero = Some(false),
            MARK_OF_RAW_BYTES => self.mark_before_the_first_zero = Some(true),
            _ => return ControlFlow::Continue(()),
        }
        ControlFlow::Break(())
    }
}

struct TextBeingConverted {
    conversion: Conversion,
    text: Vec<u8>,
    ended_by_a_zero: bool,
}

impl TextBeingConverted {
    const fn new(conversion: Conversion) -> Self {
        Self {
            conversion,
            text: Vec::new(),
            ended_by_a_zero: false,
        }
    }

    fn after(&mut self, character: u32) -> ControlFlow<()> {
        let kept = match (self.conversion, character) {
            (_, 0) => {
                self.ended_by_a_zero = true;
                return ControlFlow::Break(());
            }
            (Conversion::BytesAsStored, byte) => u8::try_from(byte).ok(),
            (Conversion::AsciiOnly, character) if character <= LAST_ASCII => {
                u8::try_from(character).ok()
            }
            (Conversion::AsciiOnly, _) => return ControlFlow::Break(()),
            (Conversion::RawBytesCarried, MARK_OF_RAW_BYTES) => None,
            (Conversion::RawBytesCarried, character) => Some(byte_carried_by(character)),
        };
        if let Some(byte) = kept {
            self.text.push(byte);
        }
        if self.text.len() <= LONGEST_COMMENT_TEXT {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    }

    fn ended(mut self) -> Vec<u8> {
        if self.its_last_byte_is_lost_to_the_mark() {
            self.text.pop();
        }
        self.text.truncate(LONGEST_COMMENT_TEXT);
        self.text.push(0);
        self.text
    }

    fn its_last_byte_is_lost_to_the_mark(&self) -> bool {
        self.conversion == Conversion::BytesAsStored
            && !self.ended_by_a_zero
            && !self.text.is_ascii()
    }
}

pub struct CommentTextOfAStream {
    characters: CommentCharacters,
    carried: Vec<u8>,
    found: ConversionFound,
    found_done: bool,
    without_the_mark: TextBeingConverted,
    without_the_mark_done: bool,
    mapped: TextBeingConverted,
    mapped_done: bool,
}

impl CommentTextOfAStream {
    pub const fn new(characters: CommentCharacters) -> Self {
        let may_hold_the_mark = !matches!(characters, CommentCharacters::Bytes);
        Self {
            characters,
            carried: Vec::new(),
            found: ConversionFound {
                mark_before_the_first_zero: None,
            },
            found_done: !may_hold_the_mark,
            without_the_mark: TextBeingConverted::new(if may_hold_the_mark {
                Conversion::AsciiOnly
            } else {
                Conversion::BytesAsStored
            }),
            without_the_mark_done: false,
            mapped: TextBeingConverted::new(Conversion::RawBytesCarried),
            mapped_done: !may_hold_the_mark,
        }
    }

    pub fn take(&mut self, bytes: &[u8], work: &WorkMeter) -> Result<(), InputError> {
        if !self.done() {
            work.charge_bytes_within_the_budget(
                ByteWork::ReadAsCommentText,
                u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            )?;
            self.decode(bytes, false);
        }
        Ok(())
    }

    pub fn text(mut self) -> Vec<u8> {
        self.decode(&[], true);
        if self.found.mark_before_the_first_zero == Some(true) {
            self.mapped.ended()
        } else {
            self.without_the_mark.ended()
        }
    }

    const fn done(&self) -> bool {
        self.found_done && self.without_the_mark_done && self.mapped_done
    }

    fn decode(&mut self, bytes: &[u8], last: bool) {
        if self.done() {
            return;
        }
        let mut piece = std::mem::take(&mut self.carried);
        piece.extend_from_slice(bytes);
        let mut visit = |character: u32| {
            if !self.found_done {
                self.found_done = self.found.after(character).is_break();
            }
            if !self.without_the_mark_done {
                self.without_the_mark_done = self.without_the_mark.after(character).is_break();
            }
            if !self.mapped_done {
                self.mapped_done = self.mapped.after(character).is_break();
            }
            if self.found_done && self.without_the_mark_done && self.mapped_done {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        };
        let decoded = match self.characters {
            CommentCharacters::Bytes => bytes_decoded(&piece, &mut visit),
            CommentCharacters::Utf8 => utf8_decoded(&piece, last, &mut visit),
            CommentCharacters::Utf16LittleEndian => utf16_units(&piece, &mut visit),
        };
        let carried = match decoded {
            Piece::Stopped => Vec::new(),
            Piece::Carry(rest) => rest.to_vec(),
        };
        self.carried = carried;
    }
}

fn bytes_decoded<'p>(piece: &'p [u8], visit: &mut dyn FnMut(u32) -> ControlFlow<()>) -> Piece<'p> {
    for byte in piece {
        if visit(u32::from(*byte)).is_break() {
            return Piece::Stopped;
        }
    }
    Piece::Carry(&[])
}

fn utf16_units<'p>(piece: &'p [u8], visit: &mut dyn FnMut(u32) -> ControlFlow<()>) -> Piece<'p> {
    let (units, rest) = piece.as_chunks::<2>();
    for unit in units {
        if visit(u32::from(u16::from_le_bytes(*unit))).is_break() {
            return Piece::Stopped;
        }
    }
    Piece::Carry(rest)
}

type VisitPiece<'v> = &'v mut dyn for<'p> FnMut(&'p [u8], bool) -> Result<Piece<'p>, InputError>;

enum Piece<'p> {
    Stopped,
    Carry(&'p [u8]),
}

fn each_piece(stored: &dyn ObjectBytes, visit: VisitPiece<'_>) -> Result<(), InputError> {
    let length = stored.length();
    let mut at = 0u64;
    let mut carried = Vec::new();
    while at < length {
        let wanted = length.saturating_sub(at).min(PIECE_LENGTH);
        let mut piece = std::mem::take(&mut carried);
        let start = piece.len();
        piece.resize(
            start.saturating_add(usize::try_from(wanted).unwrap_or(0)),
            0,
        );
        stored.read_at(at, piece.get_mut(start..).unwrap_or_default())?;
        at = at.saturating_add(wanted);
        match visit(&piece, at >= length)? {
            Piece::Stopped => return Ok(()),
            Piece::Carry(rest) => carried = rest.to_vec(),
        }
    }
    Ok(())
}

fn utf8_decoded<'p>(
    piece: &'p [u8],
    last: bool,
    visit: &mut dyn FnMut(u32) -> ControlFlow<()>,
) -> Piece<'p> {
    let mut read = 0usize;
    for chunk in piece.utf8_chunks() {
        for character in chunk.valid().chars() {
            if visit(u32::from(character)).is_break() {
                return Piece::Stopped;
            }
        }
        let invalid = chunk.invalid();
        read = read
            .saturating_add(chunk.valid().len())
            .saturating_add(invalid.len());
        if invalid.is_empty() {
            continue;
        }
        if !last && read == piece.len() && is_an_unfinished_character(invalid) {
            let unfinished = piece.len().saturating_sub(invalid.len());
            return Piece::Carry(piece.get(unfinished..).unwrap_or_default());
        }
        if visit(REPLACEMENT_CHARACTER).is_break() {
            return Piece::Stopped;
        }
    }
    Piece::Carry(&[])
}

fn is_an_unfinished_character(invalid: &[u8]) -> bool {
    std::str::from_utf8(invalid).is_err_and(|error| error.error_len().is_none())
}

#[cfg(test)]
mod tests {
    use super::*;

    use CommentCharacters::{Bytes, Utf8, Utf16LittleEndian};

    fn converted(characters: CommentCharacters, stored: &[u8]) -> Vec<u8> {
        let text = comment_text(characters, &stored, &WorkMeter::unlimited()).unwrap();
        for piece in [1, 2, 3, 7] {
            let mut in_pieces = CommentTextOfAStream::new(characters);
            for bytes in stored.chunks(piece) {
                in_pieces.take(bytes, &WorkMeter::unlimited()).unwrap();
            }
            assert_eq!(in_pieces.text(), text, "in pieces of {piece}");
        }
        text
    }

    fn before_a_piece_ends(tail: &[u8]) -> Vec<u8> {
        let mut stored = vec![
            b'a';
            usize::try_from(PIECE_LENGTH)
                .unwrap()
                .checked_sub(1)
                .unwrap()
        ];
        stored.extend_from_slice(tail);
        stored
    }

    #[test]
    fn characters_read_in_pieces_are_the_lossy_conversions_characters() {
        for stored in [
            b"ab\xffcd\xef\xbf\xbe".to_vec(),
            b"ab\xe2\x82cd".to_vec(),
            b"ab\xef\xbf\xbe\xe2\x82".to_vec(),
            before_a_piece_ends("\u{e0e9}z".as_bytes()),
            before_a_piece_ends(b"\xe2\x82z"),
            before_a_piece_ends(b"\xe2\x82"),
            before_a_piece_ends(b"\xff\xfez"),
        ] {
            let expected: Vec<u32> = String::from_utf8_lossy(&stored)
                .chars()
                .map(u32::from)
                .collect();
            let mut found = Vec::new();
            each_piece(&stored.as_slice(), &mut |piece, last| {
                Ok(utf8_decoded(piece, last, &mut |character| {
                    found.push(character);
                    ControlFlow::Continue(())
                }))
            })
            .unwrap();
            assert_eq!(found, expected);
        }
    }

    #[test]
    fn every_short_run_of_whole_and_broken_characters_reads_as_the_lossy_conversion_does() {
        const BYTES: [u8; 9] = [b'a', 0x80, 0xa0, 0xbf, 0xc3, 0xe2, 0xed, 0xf0, 0xff];
        const LONGEST_RUN: u32 = 5;
        for number in 0..BYTES.len().pow(LONGEST_RUN) {
            let run: Vec<u8> = (0..LONGEST_RUN)
                .map(|place| BYTES[number / BYTES.len().pow(place) % BYTES.len()])
                .collect();
            let expected: Vec<u32> = String::from_utf8_lossy(&run)
                .chars()
                .map(u32::from)
                .collect();
            for length in 1..=run.len() {
                let (mut found, mut carried) = (Vec::new(), Vec::new());
                let pieces = run.chunks(length).map(|piece| (piece, false));
                for (piece, last) in pieces.chain([(&[][..], true)]) {
                    carried.extend_from_slice(piece);
                    let rest = utf8_decoded(&carried, last, &mut |character| {
                        found.push(character);
                        ControlFlow::Continue(())
                    });
                    carried = match rest {
                        Piece::Stopped => Vec::new(),
                        Piece::Carry(rest) => rest.to_vec(),
                    };
                }
                assert_eq!(found, expected, "{run:02x?} in pieces of {length}");
            }
        }
    }

    #[test]
    fn a_comment_holding_the_mark_maps_every_character_before_its_first_zero() {
        let text = converted(Utf8, "a\u{e0e9}\u{fffe}\u{e9}z\0b".as_bytes());
        assert_eq!(text, b"a\xe9_z\0");
        let text = converted(Utf8, "caf\u{e9} \u{e0e9}".as_bytes());
        assert_eq!(text, b"caf\0");
    }

    #[test]
    fn the_cap_applies_to_the_converted_text() {
        let mut stored = "\u{e0e9}".repeat(70_000).into_bytes();
        stored.extend("\u{fffe}".as_bytes());
        let text = converted(Utf8, &stored);
        assert_eq!(text.len(), LONGEST_COMMENT_TEXT + 1);
        assert!(
            text.iter()
                .take(LONGEST_COMMENT_TEXT)
                .all(|byte| *byte == 0xe9)
        );
    }

    #[test]
    fn a_rar4_comment_keeps_its_bytes_to_the_first_zero() {
        assert_eq!(converted(Bytes, b"caf\xe9\0rest"), b"caf\xe9\0");
    }

    #[test]
    fn a_rar4_comment_outside_ascii_that_no_zero_ends_loses_its_last_byte() {
        assert_eq!(converted(Bytes, b"caf\xe9 au lait"), b"caf\xe9 au lai\0");
        assert_eq!(converted(Bytes, b"caf\xe9"), b"caf\0");
        assert_eq!(converted(Bytes, b"coffee"), b"coffee\0");
        assert_eq!(converted(Bytes, b"caf\xe9 au lait\0"), b"caf\xe9 au lait\0");
        for (stored, kept) in [
            (65_534, 65_533),
            (65_535, 65_534),
            (65_536, 65_535),
            (70_000, 65_535),
        ] {
            let text = converted(Bytes, &vec![0xe9; stored]);
            assert_eq!(text.len(), kept + 1, "{stored}");
        }
    }

    #[test]
    fn a_utf_16_comment_is_read_unit_by_unit_to_its_first_zero_unit() {
        let stored =
            |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        for (text, expected) in [
            ("words\0more", &b"words\0"[..]),
            ("caf\u{e9} more", b"caf\0"),
            ("\u{416}more", b"\0"),
            ("\u{100}\u{200}", b"\0"),
            ("a\u{e0e9}\u{fffe}\u{e9}\u{1f600}z\0b", b"a\xe9___z\0"),
        ] {
            assert_eq!(converted(Utf16LittleEndian, &stored(text)), expected);
        }
        let mut odd = stored("ab");
        odd.push(b'c');
        assert_eq!(converted(Utf16LittleEndian, &odd), b"ab\0");
    }
}
