use std::ops::ControlFlow;

use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::headers::Format;
use crate::rar::names::{LAST_ASCII, MAPPED_NAME_MARK, mapped_byte};
use crate::rar::present::bytes_present;

const LONGEST_COMMENT_TEXT: usize = 65_535;
const PIECE_LENGTH: u64 = 64 * 1024;
const REPLACEMENT_CHARACTER: u32 = 0xfffd;
const UNPAIRED_BYTE: u16 = 0xfffd;
const HIGH_SURROGATES: std::ops::RangeInclusive<u16> = 0xd800..=0xdbff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conversion {
    BytesAsStored,
    AsciiOnly,
    Mapped,
}

pub fn conversion_of(format: Format, stored: &dyn ObjectBytes) -> Result<Conversion, InputError> {
    if matches!(format, Format::Rar4 | Format::Rar14) {
        return Ok(Conversion::BytesAsStored);
    }
    let mut found = ConversionFound::default();
    each_character(stored, &mut |character| found.after(character))?;
    Ok(found.conversion())
}

pub fn comment_text(
    conversion: Conversion,
    stored: &dyn ObjectBytes,
) -> Result<Vec<u8>, InputError> {
    let mut text = TextBeingConverted::new(conversion);
    match conversion {
        Conversion::BytesAsStored => {
            each_byte(stored, &mut |byte| text.after(u32::from(byte)))?;
        }
        Conversion::AsciiOnly | Conversion::Mapped => {
            each_character(stored, &mut |character| text.after(character))?;
        }
    }
    Ok(text.ended())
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
        comment.charge_decoded(piece.len())?;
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
            Piece::Carry(&[])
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
            MAPPED_NAME_MARK => self.mark_before_the_first_zero = Some(true),
            _ => return ControlFlow::Continue(()),
        }
        ControlFlow::Break(())
    }

    const fn conversion(&self) -> Conversion {
        match self.mark_before_the_first_zero {
            Some(true) => Conversion::Mapped,
            Some(false) | None => Conversion::AsciiOnly,
        }
    }
}

struct TextBeingConverted {
    conversion: Conversion,
    text: Vec<u8>,
}

impl TextBeingConverted {
    const fn new(conversion: Conversion) -> Self {
        Self {
            conversion,
            text: Vec::new(),
        }
    }

    fn after(&mut self, character: u32) -> ControlFlow<()> {
        let kept = match (self.conversion, character) {
            (_, 0) => return ControlFlow::Break(()),
            (Conversion::BytesAsStored, byte) => u8::try_from(byte).ok(),
            (Conversion::AsciiOnly, character) if character <= LAST_ASCII => {
                u8::try_from(character).ok()
            }
            (Conversion::AsciiOnly, _) => return ControlFlow::Break(()),
            (Conversion::Mapped, MAPPED_NAME_MARK) => None,
            (Conversion::Mapped, character) => Some(mapped_byte(character)),
        };
        if let Some(byte) = kept {
            self.text.push(byte);
        }
        if self.text.len() < LONGEST_COMMENT_TEXT {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    }

    fn ended(mut self) -> Vec<u8> {
        self.text.push(0);
        self.text
    }
}

pub struct CommentTextOfAStream {
    carried: Vec<u8>,
    found: ConversionFound,
    found_done: bool,
    ascii_only: TextBeingConverted,
    ascii_only_done: bool,
    mapped: TextBeingConverted,
    mapped_done: bool,
}

impl CommentTextOfAStream {
    pub const fn new() -> Self {
        Self {
            carried: Vec::new(),
            found: ConversionFound {
                mark_before_the_first_zero: None,
            },
            found_done: false,
            ascii_only: TextBeingConverted::new(Conversion::AsciiOnly),
            ascii_only_done: false,
            mapped: TextBeingConverted::new(Conversion::Mapped),
            mapped_done: false,
        }
    }

    pub fn take(&mut self, bytes: &[u8]) {
        self.decode(bytes, false);
    }

    pub fn text(mut self) -> Vec<u8> {
        self.decode(&[], true);
        match self.found.conversion() {
            Conversion::Mapped => self.mapped.ended(),
            Conversion::AsciiOnly | Conversion::BytesAsStored => self.ascii_only.ended(),
        }
    }

    const fn done(&self) -> bool {
        self.found_done && self.ascii_only_done && self.mapped_done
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
            if !self.ascii_only_done {
                self.ascii_only_done = self.ascii_only.after(character).is_break();
            }
            if !self.mapped_done {
                self.mapped_done = self.mapped.after(character).is_break();
            }
            if self.found_done && self.ascii_only_done && self.mapped_done {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        };
        let carried = match utf8_decoded(&piece, last, &mut visit) {
            Piece::Stopped => Vec::new(),
            Piece::Carry(rest) => rest.to_vec(),
        };
        self.carried = carried;
    }
}

fn each_byte(
    stored: &dyn ObjectBytes,
    visit: &mut dyn FnMut(u8) -> ControlFlow<()>,
) -> Result<(), InputError> {
    each_piece(stored, &mut |piece, _| {
        for byte in piece {
            if visit(*byte).is_break() {
                return Piece::Stopped;
            }
        }
        Piece::Carry(&[])
    })
}

fn each_character(
    stored: &dyn ObjectBytes,
    visit: &mut dyn FnMut(u32) -> ControlFlow<()>,
) -> Result<(), InputError> {
    each_piece(stored, &mut |piece, last| utf8_decoded(piece, last, visit))
}

enum Piece<'p> {
    Stopped,
    Carry(&'p [u8]),
}

fn each_piece(
    stored: &dyn ObjectBytes,
    visit: &mut dyn for<'p> FnMut(&'p [u8], bool) -> Piece<'p>,
) -> Result<(), InputError> {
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
        match visit(&piece, at >= length) {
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
    let mut rest = piece;
    loop {
        let (valid, invalid) = match std::str::from_utf8(rest) {
            Ok(valid) => (valid, None),
            Err(error) => {
                let (valid, invalid) = rest.split_at(error.valid_up_to());
                (
                    std::str::from_utf8(valid).unwrap_or_default(),
                    Some((invalid, error.error_len())),
                )
            }
        };
        for character in valid.chars() {
            if visit(u32::from(character)).is_break() {
                return Piece::Stopped;
            }
        }
        match invalid {
            None => return Piece::Carry(&[]),
            Some((unfinished, None)) if !last => return Piece::Carry(unfinished),
            Some((invalid, length)) => {
                if visit(REPLACEMENT_CHARACTER).is_break() {
                    return Piece::Stopped;
                }
                match length {
                    Some(length) => rest = invalid.get(length..).unwrap_or_default(),
                    None => return Piece::Carry(&[]),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn converted(format: Format, stored: &[u8]) -> Vec<u8> {
        let conversion = conversion_of(format, &stored).unwrap();
        comment_text(conversion, &stored).unwrap()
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
            each_character(&stored.as_slice(), &mut |character| {
                found.push(character);
                ControlFlow::Continue(())
            })
            .unwrap();
            assert_eq!(found, expected);
        }
    }

    #[test]
    fn a_comment_holding_the_mark_maps_every_character_before_its_first_zero() {
        let text = converted(Format::Rar5, "a\u{e0e9}\u{fffe}\u{e9}z\0b".as_bytes());
        assert_eq!(text, b"a\xe9_z\0");
        let text = converted(Format::Rar5, "caf\u{e9} \u{e0e9}".as_bytes());
        assert_eq!(text, b"caf\0");
    }

    #[test]
    fn the_cap_applies_to_the_converted_text() {
        let mut stored = "\u{e0e9}".repeat(70_000).into_bytes();
        stored.extend("\u{fffe}".as_bytes());
        let text = converted(Format::Rar5, &stored);
        assert_eq!(text.len(), LONGEST_COMMENT_TEXT + 1);
        assert!(
            text.iter()
                .take(LONGEST_COMMENT_TEXT)
                .all(|byte| *byte == 0xe9)
        );
    }

    #[test]
    fn a_rar4_comment_keeps_its_bytes_to_the_first_zero() {
        assert_eq!(converted(Format::Rar4, b"caf\xe9\0rest"), b"caf\xe9\0");
    }
}
