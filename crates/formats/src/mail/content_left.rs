use debar_platform::input::InputError;
use memchr::memchr2;

use crate::encoded_lines::base64_padding::Base64Padding;
use crate::encoded_lines::decoding::{Decoding, EncodedLines, ends_in_a_soft_break};
use crate::encoded_lines::encoded_blocks::{starts_a_block, starts_encrypted_text};
use crate::encoded_lines::lines::{RawLine, charge_work_on};
pub use crate::lines_read::Decoded;
use crate::lines_read::{LinesRead, ReadBecause};
use crate::mail::handed_on::Reading;
use crate::mail::marker_lines::names_binhex;
use crate::object::Object;

const WORK_OF_LOOKING_THROUGH_A_TEXT_IN_BYTES: usize = 384;
const WORK_OF_LOOKING_AT_A_PIECE_IN_BYTES: usize = 48;
const BYTES_LOOKED_AT_OF_A_LINE: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentLeft {
    pub from: u64,
    pub to: u64,
    pub decoded: Decoded,
    pub is_a_message: bool,
    pub because: ReadBecause,
}

impl ContentLeft {
    pub const fn encoded_lines(&self) -> EncodedLines {
        EncodedLines {
            from: self.from,
            to: self.to,
            decoded: self.decoded,
            characters_before_each: 0,
        }
    }

    pub const fn lines_read(&self) -> LinesRead {
        LinesRead {
            from: self.from,
            to: self.to,
            decoded: self.decoded,
            put_before: 0,
            because: self.because,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Irregular {
    not_kept_as_written: bool,
    base64: Base64Padding,
    escapes: Escapes,
    cut_line: bool,
    soft_break: SoftBreak,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Escapes {
    #[default]
    Regular,
    AllRegularBesideTrailingBlanks,
    OneIsMalformed,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum SoftBreak {
    #[default]
    NotAtTheLineEnd,
    AtTheLineEnd,
    BeforeTwoLineEnds,
}

impl Irregular {
    pub fn note(&mut self, line: &RawLine) {
        let text = line.text.as_slice();
        if self.soft_break != SoftBreak::BeforeTwoLineEnds {
            self.soft_break = if ends_in_a_soft_break(text) {
                SoftBreak::AtTheLineEnd
            } else {
                SoftBreak::NotAtTheLineEnd
            };
        }
        self.not_kept_as_written |= line.is_not_kept_as_written();
        self.cut_line |= line.cut;
        if text.is_empty() {
            return;
        }
        self.escapes = self.escapes.max(if holds_a_malformed_escape(text) {
            Escapes::OneIsMalformed
        } else if text.last().is_some_and(u8::is_ascii_whitespace) {
            Escapes::AllRegularBesideTrailingBlanks
        } else {
            Escapes::Regular
        });
        self.base64.note(text);
    }

    pub const fn the_line_end_goes_on(&mut self) {
        if matches!(self.soft_break, SoftBreak::AtTheLineEnd) {
            self.soft_break = SoftBreak::BeforeTwoLineEnds;
        }
    }

    pub const fn holds_a_malformed_escape(self) -> bool {
        matches!(self.escapes, Escapes::OneIsMalformed)
    }

    pub const fn goes_on_after_padding(self) -> bool {
        self.base64.goes_on_after_it()
    }

    pub const fn another_reading_of(self, reading: Reading) -> bool {
        match reading {
            Reading::AsWritten => self.not_kept_as_written || self.cut_line,
            Reading::Base64 => self.not_kept_as_written,
            Reading::QuotedPrintable => {
                self.not_kept_as_written
                    || !matches!(self.escapes, Escapes::Regular)
                    || self.cut_line
                    || matches!(self.soft_break, SoftBreak::BeforeTwoLineEnds)
            }
            Reading::Uuencoded | Reading::YEnc => false,
        }
    }
}

pub fn first_line_of(object: &Object<'_>, content: &ContentLeft) -> Result<Vec<u8>, InputError> {
    let mut decoding = Decoding::of(object, content.encoded_lines());
    let mut piece = Vec::new();
    while piece.is_empty() && decoding.next_line(&mut piece)? {}
    Ok(piece)
}

pub fn as_written_in(object: &Object<'_>, content: &ContentLeft) -> Result<Vec<u8>, InputError> {
    let mut decoding = Decoding::of(object, content.encoded_lines());
    let mut text = Vec::new();
    while decoding.next_line(&mut text)? {}
    Ok(text)
}

pub fn announces_an_encoded_block(
    object: &Object<'_>,
    content: &ContentLeft,
) -> Result<bool, InputError> {
    charge_work_on(object, WORK_OF_LOOKING_THROUGH_A_TEXT_IN_BYTES)?;
    let mut decoding = Decoding::of(object, content.encoded_lines());
    let mut piece = Vec::new();
    let mut line = LineLookedAt::default();
    while decoding.next_line(&mut piece)? {
        charge_work_on(
            object,
            piece
                .len()
                .saturating_add(WORK_OF_LOOKING_AT_A_PIECE_IN_BYTES),
        )?;
        let mut rest = piece.as_slice();
        while let Some(end) = memchr2(b'\n', b'\r', rest) {
            line.goes_on_with(rest.get(..end).unwrap_or_default());
            if may_announce_a_block(&line.text) {
                return Ok(true);
            }
            line.clear();
            rest = rest.get(end.saturating_add(1)..).unwrap_or_default();
        }
        line.goes_on_with(rest);
        piece.clear();
    }
    Ok(may_announce_a_block(&line.text))
}

fn may_announce_a_block(text: &[u8]) -> bool {
    starts_a_block(text) || starts_encrypted_text(text) || names_binhex(text)
}

#[derive(Debug, Default)]
struct LineLookedAt {
    text: Vec<u8>,
}

impl LineLookedAt {
    fn goes_on_with(&mut self, bytes: &[u8]) {
        let room = BYTES_LOOKED_AT_OF_A_LINE.saturating_sub(self.text.len());
        self.text
            .extend_from_slice(bytes.get(..room.min(bytes.len())).unwrap_or_default());
    }

    fn clear(&mut self) {
        self.text.clear();
    }
}

fn holds_a_malformed_escape(text: &[u8]) -> bool {
    let mut escapes = text.split(|byte| *byte == b'=').skip(1).peekable();
    while let Some(after) = escapes.next() {
        let is_a_soft_break = after.is_empty() && escapes.peek().is_none();
        let digits = after.iter().take(2).filter(|byte| byte.is_ascii_hexdigit());
        if !is_a_soft_break && digits.count() < 2 {
            return true;
        }
    }
    false
}
