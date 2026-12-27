use debar_platform::input::InputError;
use memchr::memchr2;

pub use crate::lines_read::Decoded;
use crate::lines_read::{LinesRead, ReadBecause};
use crate::mail::encoded_blocks::may_announce_a_block;
use crate::mail::handed_on::Reading;
use crate::mail::line_decoding::{
    Base64Carry, base64, base64_flush, hex_digit, is_yenc_end, uudecoded_line_with_its_blanks,
    yenc_with_both_shifts,
};
use crate::mail::lines::{LineReader, RawLine, Reading as Pass, charge_work_on};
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
    base64: Padding,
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Padding {
    #[default]
    NotYet,
    Seen,
    BeforeMoreData,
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
        for run in text.split_inclusive(|byte| *byte == b'=') {
            let more_data = run.iter().any(u8::is_ascii_alphanumeric);
            self.base64 = match self.base64 {
                Padding::Seen if more_data => Padding::BeforeMoreData,
                Padding::NotYet if run.last() == Some(&b'=') => Padding::Seen,
                unchanged => unchanged,
            };
        }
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
        matches!(self.base64, Padding::BeforeMoreData)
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
    let mut decoding = Decoding::of(object, content);
    let mut piece = Vec::new();
    while piece.is_empty() && decoding.next_line(&mut piece)? {}
    Ok(piece)
}

pub fn as_written_in(object: &Object<'_>, content: &ContentLeft) -> Result<Vec<u8>, InputError> {
    let mut decoding = Decoding::of(object, content);
    let mut text = Vec::new();
    while decoding.next_line(&mut text)? {}
    Ok(text)
}

pub fn announces_an_encoded_block(
    object: &Object<'_>,
    content: &ContentLeft,
) -> Result<bool, InputError> {
    charge_work_on(object, WORK_OF_LOOKING_THROUGH_A_TEXT_IN_BYTES)?;
    let mut decoding = Decoding::of(object, content);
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

#[cfg(test)]
pub fn decoded_in_memory(
    object: &Object<'_>,
    content: &ContentLeft,
) -> Result<Vec<u8>, InputError> {
    let mut decoding = Decoding::of(object, content);
    let mut decoded = Vec::new();
    while decoding.next_line(&mut decoded)? {}
    Ok(decoded)
}

#[derive(Debug, Clone)]
pub struct Resumed {
    pub from: u64,
    pub unfinished_escape: Box<[u8]>,
    carry: Base64Carry,
    after_a_cut: bool,
    after_a_soft_break_ended_by_a_return: bool,
}

pub struct Decoding<'o> {
    lines: LineReader<'o>,
    decoded: Decoded,
    carry: Base64Carry,
    unfinished_escape: Vec<u8>,
    after_a_cut: bool,
    after_a_soft_break_ended_by_a_return: bool,
    finished: bool,
}

const BYTES_KEPT_OF_AN_ESCAPE_AND_ITS_BLANKS: usize = 1024;

impl<'o> Decoding<'o> {
    pub fn of(object: &Object<'o>, content: &ContentLeft) -> Self {
        Self {
            lines: LineReader::new(object, content.from, content.to, Pass::Again),
            decoded: content.decoded,
            carry: Base64Carry::default(),
            unfinished_escape: Vec::new(),
            after_a_cut: false,
            after_a_soft_break_ended_by_a_return: false,
            finished: false,
        }
    }

    pub fn resumed_at(object: &Object<'o>, content: &ContentLeft, resumed: Resumed) -> Self {
        Self {
            unfinished_escape: resumed.unfinished_escape.into_vec(),
            carry: resumed.carry,
            after_a_cut: resumed.after_a_cut,
            after_a_soft_break_ended_by_a_return: resumed.after_a_soft_break_ended_by_a_return,
            ..Self::of(
                object,
                &ContentLeft {
                    from: resumed.from,
                    ..*content
                },
            )
        }
    }

    pub fn likely_done_at(self, place: u64) -> Self {
        Self {
            lines: self.lines.likely_done_at(place),
            ..self
        }
    }

    pub const fn place(&self) -> u64 {
        self.lines.position()
    }

    pub fn resumed(&self) -> Resumed {
        Resumed {
            from: self.place(),
            unfinished_escape: self.unfinished_escape.as_slice().into(),
            carry: self.carry,
            after_a_cut: self.after_a_cut,
            after_a_soft_break_ended_by_a_return: self.after_a_soft_break_ended_by_a_return,
        }
    }

    pub fn next_line(&mut self, piece: &mut Vec<u8>) -> Result<bool, InputError> {
        if self.finished {
            return Ok(false);
        }
        let Some(line) = self.lines.next_line()? else {
            self.finished = true;
            base64_flush(&mut self.carry, piece);
            if self.decoded == Decoded::QuotedPrintable {
                quoted_printable(&std::mem::take(&mut self.unfinished_escape), b"", piece);
            }
            return Ok(true);
        };
        let text = line.text.as_slice();
        let goes_on = std::mem::replace(&mut self.after_a_cut, line.cut);
        match self.decoded {
            Decoded::AsWritten => {
                piece.extend_from_slice(text);
                piece.extend_from_slice(line.ended_by);
            }
            Decoded::Base64 => base64(Some(text), &mut self.carry, piece),
            Decoded::Base64StartedAgainAfterPadding => {
                for run in text.split_inclusive(|byte| *byte == b'=') {
                    base64(Some(run), &mut self.carry, piece);
                    if run.last() == Some(&b'=') {
                        base64_flush(&mut self.carry, piece);
                    }
                }
            }
            Decoded::Base64WithPaddingPassedOver => {
                for run in text.split(|byte| *byte == b'=') {
                    base64(Some(run), &mut self.carry, piece);
                }
            }
            Decoded::QuotedPrintable => {
                let goes_on_after_a_soft_break =
                    std::mem::take(&mut self.after_a_soft_break_ended_by_a_return);
                if goes_on_after_a_soft_break && text.is_empty() && line.ended_by == b"\r\n" {
                    return Ok(true);
                }
                self.after_a_soft_break_ended_by_a_return =
                    line.ended_by == b"\r" && ends_in_a_soft_break(text);
                let mut text = std::mem::take(&mut self.unfinished_escape);
                text.extend_from_slice(&line.text);
                if line.cut {
                    self.unfinished_escape = text.split_off(start_of_an_unfinished_escape(&text));
                    self.unfinished_escape
                        .truncate(BYTES_KEPT_OF_AN_ESCAPE_AND_ITS_BLANKS);
                    quoted_printable(&text, b"", piece);
                } else {
                    quoted_printable(text.trim_ascii_end(), line.ended_by, piece);
                }
            }
            Decoded::Uuencoded => {
                if !goes_on {
                    uudecoded_line_with_its_blanks(text, piece);
                }
            }
            Decoded::YEnc => {
                if goes_on || !is_yenc_end(Some(text)) {
                    let escaped = goes_on && !self.unfinished_escape.is_empty();
                    self.unfinished_escape.clear();
                    if yenc_with_both_shifts(text, escaped, piece) && line.cut {
                        self.unfinished_escape.push(b'=');
                    }
                }
            }
        }
        Ok(true)
    }
}

fn start_of_an_unfinished_escape(text: &[u8]) -> usize {
    let whole = text.len();
    let Some(escape) = text.iter().rposition(|byte| *byte == b'=') else {
        return whole;
    };
    let after = text.get(escape.saturating_add(1)..).unwrap_or_default();
    let one_digit = matches!(after, [digit] if digit.is_ascii_hexdigit());
    let blanks = after.iter().all(|byte| matches!(byte, b' ' | b'\t'));
    if one_digit || blanks { escape } else { whole }
}

fn ends_in_a_soft_break(text: &[u8]) -> bool {
    text.trim_ascii_end().last() == Some(&b'=')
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

fn quoted_printable(text: &[u8], ended_by: &[u8], piece: &mut Vec<u8>) {
    let mut rest = text;
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        if byte != b'=' {
            piece.push(byte);
            continue;
        }
        if after.is_empty() {
            return;
        }
        match after.split_at_checked(2) {
            Some((&[high, low], following))
                if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() =>
            {
                piece.push(hex_digit(high).wrapping_shl(4) | hex_digit(low));
                rest = following;
            }
            _ => piece.push(b'='),
        }
    }
    piece.extend_from_slice(ended_by);
}
