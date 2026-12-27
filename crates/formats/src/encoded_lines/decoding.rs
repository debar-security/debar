use debar_platform::input::InputError;

use crate::encoded_lines::line_decoding::{
    Base64Carry, base64, base64_flush, hex_digit, is_yenc_end, uudecoded_line_with_its_blanks,
    yenc_with_both_shifts,
};
use crate::encoded_lines::lines::{LineReader, Reading as Pass};
use crate::lines_read::Decoded;
use crate::object::Object;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedLines {
    pub from: u64,
    pub to: u64,
    pub decoded: Decoded,
    pub characters_before_each: usize,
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
    characters_before_each: usize,
    carry: Base64Carry,
    unfinished_escape: Vec<u8>,
    after_a_cut: bool,
    after_a_soft_break_ended_by_a_return: bool,
    finished: bool,
}

const BYTES_KEPT_OF_AN_ESCAPE_AND_ITS_BLANKS: usize = 1024;

impl<'o> Decoding<'o> {
    pub fn of(object: &Object<'o>, lines: EncodedLines) -> Self {
        Self {
            lines: LineReader::new(object, lines.from, lines.to, Pass::Again),
            decoded: lines.decoded,
            characters_before_each: lines.characters_before_each,
            carry: Base64Carry::default(),
            unfinished_escape: Vec::new(),
            after_a_cut: false,
            after_a_soft_break_ended_by_a_return: false,
            finished: false,
        }
    }

    pub fn resumed_at(object: &Object<'o>, lines: EncodedLines, resumed: Resumed) -> Self {
        Self {
            unfinished_escape: resumed.unfinished_escape.into_vec(),
            carry: resumed.carry,
            after_a_cut: resumed.after_a_cut,
            after_a_soft_break_ended_by_a_return: resumed.after_a_soft_break_ended_by_a_return,
            ..Self::of(
                object,
                EncodedLines {
                    from: resumed.from,
                    ..lines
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
        let goes_on = std::mem::replace(&mut self.after_a_cut, line.cut);
        let passed_over = if goes_on {
            0
        } else {
            self.characters_before_each
        };
        let text = line.text.get(passed_over..).unwrap_or_default();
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
                let encoded = text;
                let mut text = std::mem::take(&mut self.unfinished_escape);
                text.extend_from_slice(encoded);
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

pub fn ends_in_a_soft_break(text: &[u8]) -> bool {
    text.trim_ascii_end().last() == Some(&b'=')
}
