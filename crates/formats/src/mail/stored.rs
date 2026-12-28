use debar_platform::input::InputError;

use crate::encoded_lines::line_decoding::Decoding;
use crate::encoded_lines::lines::{
    LineReader, RawLine, Reading, up_to_the_first_nul, without_line_ends,
};
use crate::encoded_lines::uuencoded_block::{is_uuencode_begin, skip_uuencoded_block};
use crate::held_bytes::BoundedMemory;
use crate::mail::notable_lines::{Notable, NotableLines};
use crate::object::Object;
use crate::text_search::field;

const SPACE: &[u8] = b" ";
const MOST_BLANK_LED_LINES_IN_A_ROW: u32 = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Storing {
    pub lines: LineSource,
    pub after_a_blank_line: bool,
    pub after_only_blanks_and_semicolons: bool,
    pub drops_leading_header_lines: bool,
    pub blank_led_lines_in_a_row: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineSource {
    MessageFile,
    TextMessageFile,
    Mailbox,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stored {
    LeftOut,
    Line(Option<Vec<u8>>),
    LineOfBlanksAsOne,
    UuencodedBlock,
    Ended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinesGiven {
    EveryLine { up_to: u64 },
    NotEveryLine,
}

impl LinesGiven {
    const fn none_yet_from(position: u64) -> Self {
        Self::EveryLine { up_to: position }
    }

    const fn given_up_to(&mut self, position: u64) {
        if let Self::EveryLine { up_to } = self {
            *up_to = position;
        }
    }

    const fn not_given(&mut self) {
        *self = Self::NotEveryLine;
    }
}

impl Storing {
    pub const fn reading_headers() -> Self {
        Self {
            lines: LineSource::MessageFile,
            after_a_blank_line: false,
            after_only_blanks_and_semicolons: false,
            drops_leading_header_lines: true,
            blank_led_lines_in_a_row: 0,
        }
    }

    pub const fn reading_a_mailbox_message() -> Self {
        Self {
            lines: LineSource::Mailbox,
            after_a_blank_line: false,
            after_only_blanks_and_semicolons: false,
            drops_leading_header_lines: false,
            blank_led_lines_in_a_row: 0,
        }
    }

    pub fn drops_a_repeated_line_of_blanks_and_semicolons(&mut self, line: &[u8]) -> bool {
        if line.is_empty() {
            return false;
        }
        let only_blanks_and_semicolons =
            line.iter().all(|byte| matches!(byte, b' ' | b'\t' | b';'));
        if !only_blanks_and_semicolons {
            self.after_only_blanks_and_semicolons = false;
            return false;
        }
        if self.after_only_blanks_and_semicolons {
            return true;
        }
        self.after_only_blanks_and_semicolons = true;
        false
    }

    pub fn ends_at_too_many_blank_led_lines(&mut self, line: &[u8]) -> bool {
        let Some(&first) = line.first() else {
            return false;
        };
        if is_c_blank(first) {
            self.blank_led_lines_in_a_row = self.blank_led_lines_in_a_row.saturating_add(1);
        } else {
            self.blank_led_lines_in_a_row = 0;
        }
        self.blank_led_lines_in_a_row >= MOST_BLANK_LED_LINES_IN_A_ROW
    }

    fn stored(&mut self, line: &[u8]) -> Stored {
        if self.lines != LineSource::Mailbox {
            if self.drops_a_repeated_line_of_blanks_and_semicolons(line) {
                return Stored::LeftOut;
            }
            if self.ends_at_too_many_blank_led_lines(line) {
                return Stored::Ended;
            }
        }
        if is_uuencode_begin(line) {
            self.drops_leading_header_lines = false;
            if field(line, 2, b" ").is_some() {
                return Stored::UuencodedBlock;
            }
            return Stored::Line(Some(line.to_vec()));
        }
        if line.is_empty() {
            if self.after_a_blank_line && self.lines != LineSource::TextMessageFile {
                return Stored::LeftOut;
            }
            self.after_a_blank_line = true;
            return Stored::Line(None);
        }
        if self.drops_leading_header_lines {
            if line.starts_with(b"Message-Id: ") || line.starts_with(b"Date: ") {
                return Stored::LeftOut;
            }
            self.drops_leading_header_lines = false;
        }
        self.after_a_blank_line = false;
        if line.iter().all(|byte| is_c_space(*byte)) {
            return Stored::LineOfBlanksAsOne;
        }
        Stored::Line(Some(line.to_vec()))
    }
}

pub const fn is_c_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

pub const fn is_c_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    pub position: u64,
    pub storing: Storing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub from: Mark,
    pub to: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredLine {
    pub mark: Mark,
    pub after: u64,
    pub text: Option<Vec<u8>>,
}

impl StoredLine {
    pub fn text(&self) -> &[u8] {
        self.text.as_deref().unwrap_or_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UuencodedBlocks {
    pub lines: Span,
    pub last: u64,
}

pub struct StoredLines<'o> {
    reader: LineReader<'o>,
    storing: Storing,
    to: u64,
    ended: bool,
    peeked: Option<StoredLine>,
    uuencoded_blocks: Option<UuencodedBlocks>,
    stretches_looked_at: usize,
    decoding: Decoding,
    given: LinesGiven,
}

enum Read {
    Line(StoredLine),
    UuencodedBlock(u64),
}

impl<'o> StoredLines<'o> {
    pub fn new(object: &Object<'o>, span: Span, reading: Reading) -> Self {
        Self {
            reader: LineReader::new(object, span.from.position, span.to, reading),
            storing: span.from.storing,
            to: span.to,
            ended: false,
            peeked: None,
            uuencoded_blocks: None,
            stretches_looked_at: 0,
            decoding: Decoding::AsWritten,
            given: LinesGiven::none_yet_from(span.from.position),
        }
    }

    pub fn reading_ahead_within(self, memory: &BoundedMemory) -> Self {
        Self {
            reader: self.reader.reading_ahead_within(memory),
            ..self
        }
    }

    pub fn decoded_as(self, decoding: Decoding) -> Self {
        Self { decoding, ..self }
    }

    pub fn next_line(&mut self) -> Result<Option<StoredLine>, InputError> {
        if let Some(peeked) = self.peeked.take() {
            return Ok(Some(peeked));
        }
        self.read_line()
    }

    pub fn peek(&mut self) -> Result<Option<&StoredLine>, InputError> {
        if self.peeked.is_none() {
            self.peeked = self.read_line()?;
        }
        Ok(self.peeked.as_ref())
    }

    pub fn note_every_line_in(&mut self, notable: &mut NotableLines) -> Result<(), InputError> {
        loop {
            notable.reached(self.next_mark());
            match self.read()? {
                Some(Read::Line(line)) => {
                    if let Some(text) = &line.text {
                        notable.holds_a_line(text);
                    }
                }
                Some(Read::UuencodedBlock(_)) => {}
                None => break,
            }
        }
        if self.ended {
            notable.ends_at_the_line_fold_limit();
        }
        Ok(())
    }

    pub fn pass_over_lines_without(&mut self, notable: Notable, lines: &NotableLines) {
        let next = self
            .peeked
            .as_ref()
            .map_or_else(|| self.next_mark(), |line| line.mark);
        if let Some(mark) =
            lines.next_after_lines_without(notable, next, self.to, &mut self.stretches_looked_at)
        {
            self.peeked = None;
            self.reader.move_to(mark.position);
            self.storing = mark.storing;
            self.given.not_given();
        }
    }

    const fn next_mark(&self) -> Mark {
        Mark {
            position: self.reader.position(),
            storing: self.storing,
        }
    }

    pub const fn ended_at_the_line_fold_limit(&self) -> bool {
        self.ended
    }

    pub const fn lines_given(&self) -> LinesGiven {
        self.given
    }

    pub const fn take_uuencoded_blocks(&mut self) -> Option<UuencodedBlocks> {
        self.uuencoded_blocks.take()
    }

    pub fn next_uuencoded_block(&mut self) -> Result<Option<u64>, InputError> {
        while let Some(read) = self.read()? {
            if let Read::UuencodedBlock(from) = read {
                return Ok(Some(from));
            }
        }
        Ok(None)
    }

    fn read_line(&mut self) -> Result<Option<StoredLine>, InputError> {
        while let Some(read) = self.read()? {
            if let Read::Line(line) = read {
                return Ok(Some(line));
            }
        }
        Ok(None)
    }

    fn read(&mut self) -> Result<Option<Read>, InputError> {
        while !self.ended {
            let mark = self.next_mark();
            let read = if self.storing.lines == LineSource::Mailbox {
                self.reader.next_line_up_to_a_line_feed()?.map(|mut raw| {
                    let kept = without_line_ends(up_to_the_first_nul(&raw.text)).len();
                    raw.text.truncate(kept);
                    raw
                })
            } else {
                self.reader.next_line()?
            };
            let Some(RawLine { text, .. }) = read else {
                return Ok(None);
            };
            match self.storing.stored(&text) {
                Stored::LeftOut => self.kept_as(&text, b""),
                Stored::Ended => {
                    self.given.not_given();
                    self.ended = true;
                }
                Stored::UuencodedBlock => {
                    let from = self.reader.position();
                    self.note_a_uuencoded_block(mark, from);
                    if skip_uuencoded_block(&mut self.reader)? {
                        self.given.given_up_to(self.reader.position());
                    } else {
                        self.given.not_given();
                    }
                    return Ok(Some(Read::UuencodedBlock(from)));
                }
                Stored::LineOfBlanksAsOne => {
                    if text != SPACE {
                        self.kept_as(&text, &self.decoding.of_one_line(SPACE));
                    }
                    return Ok(Some(self.line(mark, Some(SPACE.to_vec()))));
                }
                Stored::Line(text) => return Ok(Some(self.line(mark, text))),
            }
        }
        Ok(None)
    }

    const fn line(&mut self, mark: Mark, text: Option<Vec<u8>>) -> Read {
        let after = self.reader.position();
        self.given.given_up_to(after);
        Read::Line(StoredLine { mark, after, text })
    }

    fn kept_as(&mut self, line: &[u8], decoded: &[u8]) {
        if self.given == LinesGiven::NotEveryLine {
            return;
        }
        if self.decoding.of_one_line(line) == decoded {
            self.given.given_up_to(self.reader.position());
        } else {
            self.given.not_given();
        }
    }

    fn note_a_uuencoded_block(&mut self, begin_line: Mark, from: u64) {
        self.uuencoded_blocks = Some(match self.uuencoded_blocks {
            Some(blocks) => UuencodedBlocks {
                last: from,
                ..blocks
            },
            None => UuencodedBlocks {
                lines: Span {
                    from: begin_line,
                    to: self.to,
                },
                last: from,
            },
        });
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_platform::input::ObjectBytes;

    use super::*;

    fn stored(bytes: &[u8], keeps_blank_runs: bool) -> Vec<Option<Vec<u8>>> {
        let object = Object::held(bytes.to_vec(), debar_matching::WorkMeter::unlimited());
        let span = Span {
            from: Mark {
                position: 0,
                storing: Storing {
                    lines: if keeps_blank_runs {
                        LineSource::TextMessageFile
                    } else {
                        LineSource::MessageFile
                    },
                    ..Storing::reading_headers()
                },
            },
            to: object.length(),
        };
        let mut lines = StoredLines::new(&object, span, Reading::First);
        let mut found = Vec::new();
        while let Some(line) = lines.next_line().unwrap() {
            found.push(line.text);
        }
        found
    }

    #[test]
    fn blank_runs_are_one_line_unless_the_message_is_text() {
        let body = b"a\n\n\n\nb\n";
        assert_eq!(
            stored(body, false),
            [Some(b"a".to_vec()), None, Some(b"b".to_vec())]
        );
        assert_eq!(stored(body, true).len(), 5);
    }

    #[test]
    fn a_line_of_whitespace_is_one_space_and_a_second_in_a_row_is_dropped() {
        assert_eq!(
            stored(b"a\n  \t\n \nb\n", false),
            [
                Some(b"a".to_vec()),
                Some(b" ".to_vec()),
                Some(b"b".to_vec())
            ]
        );
    }

    #[test]
    fn leading_message_id_and_date_lines_are_dropped() {
        assert_eq!(
            stored(b"\nDate: x\nMessage-Id: y\nhello\nDate: z\n", false),
            [None, Some(b"hello".to_vec()), Some(b"Date: z".to_vec())]
        );
    }

    #[test]
    fn a_uuencoded_block_is_left_out_up_to_the_line_that_ends_it() {
        assert_eq!(
            stored(b"before\nbegin 644 f.txt\n#86)C\n`\nend\nafter\n", false),
            [
                Some(b"before".to_vec()),
                Some(b"end".to_vec()),
                Some(b"after".to_vec())
            ]
        );
    }
}
