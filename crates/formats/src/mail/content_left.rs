use debar_platform::input::InputError;

use crate::byte_store::Production;
use crate::mail::handed_on::Reading;
use crate::mail::line_decoding::{
    Base64Carry, base64, base64_flush, hex_digit, is_yenc_end, uudecoded_line_with_its_blanks,
    yenc_with_both_shifts,
};
use crate::mail::lines::{LineReader, RawLine, Reading as Pass};
use crate::module::ModuleError;
use crate::object::Object;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoded {
    AsWritten,
    Base64,
    Base64StartedAgainAfterPadding,
    Base64WithPaddingPassedOver,
    QuotedPrintable,
    Uuencoded,
    YEnc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentLeft {
    pub from: u64,
    pub to: u64,
    pub decoded: Decoded,
    pub is_a_message: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Irregular {
    not_kept_as_written: bool,
    base64: Padding,
    malformed_escape: bool,
    cut_line: bool,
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
        self.not_kept_as_written |= line.is_not_kept_as_written();
        self.cut_line |= line.cut;
        for run in text.split_inclusive(|byte| *byte == b'=') {
            let more_data = run.iter().any(u8::is_ascii_alphanumeric);
            self.base64 = match self.base64 {
                Padding::Seen if more_data => Padding::BeforeMoreData,
                Padding::NotYet if run.last() == Some(&b'=') => Padding::Seen,
                unchanged => unchanged,
            };
        }
        self.malformed_escape |= holds_a_malformed_escape(text);
    }

    pub const fn goes_on_after_padding(self) -> bool {
        matches!(self.base64, Padding::BeforeMoreData)
    }

    pub const fn another_reading_of(self, reading: Reading) -> bool {
        match reading {
            Reading::AsWritten => self.not_kept_as_written || self.cut_line,
            Reading::Base64 => {
                self.not_kept_as_written || matches!(self.base64, Padding::BeforeMoreData)
            }
            Reading::QuotedPrintable => {
                self.not_kept_as_written || self.malformed_escape || self.cut_line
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

pub fn decode(
    object: &Object<'_>,
    content: &ContentLeft,
    production: &mut dyn Production,
) -> Result<(), ModuleError> {
    let mut decoding = Decoding::of(object, content);
    let mut piece = Vec::new();
    while decoding.next_line(&mut piece)? {
        production.write(&piece)?;
        if production.kept_whole().is_err() {
            break;
        }
        piece.clear();
    }
    Ok(())
}

struct Decoding<'o> {
    lines: LineReader<'o>,
    decoded: Decoded,
    carry: Base64Carry,
    unfinished_escape: Vec<u8>,
    after_a_cut: bool,
    finished: bool,
}

const BYTES_KEPT_OF_AN_ESCAPE_AND_ITS_BLANKS: usize = 1024;

impl<'o> Decoding<'o> {
    fn of(object: &Object<'o>, content: &ContentLeft) -> Self {
        Self {
            lines: LineReader::new(object, content.from, content.to, Pass::Again),
            decoded: content.decoded,
            carry: Base64Carry::default(),
            unfinished_escape: Vec::new(),
            after_a_cut: false,
            finished: false,
        }
    }

    fn next_line(&mut self, piece: &mut Vec<u8>) -> Result<bool, InputError> {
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
