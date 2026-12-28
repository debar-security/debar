use debar_platform::input::InputError;

use crate::mail::content_left::{ContentLeft, Decoded};
use crate::mail::generous_headers::Encodings;
use crate::mail::lines::{LineReader, RawLine, Reading, charge_work_on};
use crate::mail::message_start::field_of;
use crate::object::Object;

const LETTERS_LOOKED_AT_TOGETHER: u32 = 16;
const FEWEST_PIECES_OF_BASE64_AMONG_THEM: u32 = 8;
const FEWEST_CHANGES_OF_KIND_IN_A_WORD_OF_BASE64: usize = 3;
const SHORTEST_WORD_JUDGED_BY_ITS_CHANGES: usize = 8;
const FEWEST_LETTERS_TOGETHER_THAT_ARE_NO_WORD: usize = 40;
const FEWEST_LETTERS_BEFORE_PADDING: usize = 4;
const LETTERS_OF_A_GROUP: usize = 4;
const FEWEST_BYTES_OF_A_LONG_BODY: u64 = 257;
const FEWEST_CHANGES_OF_KIND_IN_A_SHORT_BODY: usize = 2;
const FEWEST_LETTERS_OF_A_SHORT_BODY: u32 = 4;
const BYTES_OF_AN_ESCAPE: usize = 3;
const WORK_OF_JUDGING_A_LINE_IN_BYTES: usize = 16;

#[derive(Debug, Default)]
pub struct WrittenEncodings {
    letters: LettersOfBase64,
    end_of_the_piece_before: Vec<u8>,
    body_starts: u64,
    any_text_yet: bool,
    last_line_showing_base64: Option<u64>,
    last_line_showing_an_escape: Option<u64>,
}

impl WrittenEncodings {
    pub fn a_body_starts_at(&mut self, body_starts: u64) {
        self.letters = LettersOfBase64::default();
        self.body_starts = body_starts;
        self.any_text_yet = false;
    }

    pub fn read(
        &mut self,
        line: &RawLine,
        goes_on: bool,
        sought: Encodings,
        object: &Object<'_>,
    ) -> Result<(), InputError> {
        let looks_for_base64 =
            sought.base64 && !shown_from(self.last_line_showing_base64, self.body_starts);
        let looks_for_an_escape = sought.quoted_printable
            && !shown_from(self.last_line_showing_an_escape, self.body_starts);
        if !looks_for_base64 && !looks_for_an_escape || line.start < self.body_starts {
            return Ok(());
        }
        charge_work_on(
            object,
            line.text
                .len()
                .saturating_add(WORK_OF_JUDGING_A_LINE_IN_BYTES),
        )?;
        if looks_for_base64 && self.shows_base64(line, goes_on) {
            self.last_line_showing_base64 = Some(line.start);
        }
        if looks_for_an_escape && self.shows_an_escape(line, goes_on) {
            self.last_line_showing_an_escape = Some(line.start);
        }
        Ok(())
    }

    pub fn is_written_in(
        &self,
        object: &Object<'_>,
        body: &ContentLeft,
    ) -> Result<bool, InputError> {
        match body.decoded {
            Decoded::QuotedPrintable => Ok(shown_from(self.last_line_showing_an_escape, body.from)),
            Decoded::Base64
            | Decoded::Base64StartedAgainAfterPadding
            | Decoded::Base64WithPaddingPassedOver => {
                Ok(shown_from(self.last_line_showing_base64, body.from)
                    || is_a_short_body_in_base64(object, body)?)
            }
            Decoded::AsWritten | Decoded::Uuencoded | Decoded::YEnc => Ok(true),
        }
    }

    fn shows_base64(&mut self, line: &RawLine, goes_on: bool) -> bool {
        let text = line.text.trim_ascii();
        if text.is_empty() {
            return false;
        }
        let is_the_first = !std::mem::replace(&mut self.any_text_yet, true);
        is_the_first && is_a_line_of_base64(text)
            || self.letters.show_base64_in(text, goes_on)
            || !line.cut && ends_in_the_padding_of_a_group(text)
    }

    fn shows_an_escape(&mut self, line: &RawLine, goes_on: bool) -> bool {
        let mut across = std::mem::take(&mut self.end_of_the_piece_before);
        if !goes_on {
            across.clear();
        }
        let text = line.text.as_slice();
        across.extend_from_slice(
            text.get(..BYTES_OF_AN_ESCAPE.min(text.len()))
                .unwrap_or_default(),
        );
        if line.cut {
            let kept = text
                .len()
                .saturating_sub(BYTES_OF_AN_ESCAPE.saturating_sub(1));
            self.end_of_the_piece_before
                .extend_from_slice(text.get(kept..).unwrap_or_default());
        }
        !line.cut && text.trim_ascii_end().ends_with(b"=")
            || holds_an_escape(&across)
            || holds_an_escape(text)
    }
}

fn shown_from(last_line: Option<u64>, body_starts: u64) -> bool {
    last_line.is_some_and(|line| line >= body_starts)
}

fn is_a_short_body_in_base64(object: &Object<'_>, body: &ContentLeft) -> Result<bool, InputError> {
    if body.to.saturating_sub(body.from) >= FEWEST_BYTES_OF_A_LONG_BODY {
        return Ok(false);
    }
    let mut lines = LineReader::new(object, body.from, body.to, Reading::Again);
    let mut letters_outside_fields = LettersOfBase64::default();
    while let Some(line) = lines.next_line()? {
        if field_of(&line.text).is_none() {
            letters_outside_fields.show_base64_in(line.text.trim_ascii(), false);
        }
    }
    Ok(letters_outside_fields.are_those_of_a_short_body_in_base64())
}

pub fn letters_of_a_line_of_base64(line: &[u8]) -> usize {
    let text = line.trim_ascii();
    let is_of_whole_groups = text.len().is_multiple_of(LETTERS_OF_A_GROUP)
        || text.len() >= FEWEST_LETTERS_TOGETHER_THAT_ARE_NO_WORD;
    if is_of_whole_groups && is_a_line_of_base64(text) {
        text.len()
    } else {
        0
    }
}

fn is_a_line_of_base64(text: &[u8]) -> bool {
    text.iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

pub fn holds_an_escape(text: &[u8]) -> bool {
    text.windows(BYTES_OF_AN_ESCAPE).any(|escape| {
        escape
            .strip_prefix(b"=")
            .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum LetterKind {
    #[default]
    Outside,
    Lower,
    Upper,
    Digit,
    Sign,
}

impl LetterKind {
    const fn of(byte: u8) -> Self {
        match byte {
            b'a'..=b'z' => Self::Lower,
            b'A'..=b'Z' => Self::Upper,
            b'0'..=b'9' => Self::Digit,
            b'+' | b'/' => Self::Sign,
            _ => Self::Outside,
        }
    }
}

#[derive(Debug, Default)]
struct LettersOfBase64 {
    starts_of_pieces: u32,
    pieces: u32,
    letters: u32,
    changes_of_kind: usize,
    word: Word,
    before: LetterKind,
}

#[derive(Debug, Default)]
struct Word {
    length: usize,
    capitals_at_its_end: usize,
    changes_of_kind: usize,
}

impl LettersOfBase64 {
    fn show_base64_in(&mut self, text: &[u8], goes_on: bool) -> bool {
        if !goes_on {
            self.word = Word::default();
            self.before = LetterKind::Outside;
        }
        text.iter().any(|byte| self.letter_shows_base64(*byte))
    }

    fn letter_shows_base64(&mut self, byte: u8) -> bool {
        if !byte.is_ascii() {
            return false;
        }
        let kind = LetterKind::of(byte);
        let before = std::mem::replace(&mut self.before, kind);
        let word = &mut self.word;
        let starts_a_piece = match (before, kind) {
            (LetterKind::Upper, LetterKind::Lower) => word.capitals_at_its_end > 1,
            (LetterKind::Lower | LetterKind::Upper, LetterKind::Digit)
            | (LetterKind::Lower | LetterKind::Digit, LetterKind::Upper)
            | (LetterKind::Digit, LetterKind::Lower) => true,
            _ => false,
        };
        if kind == LetterKind::Outside {
            *word = Word::default();
            return false;
        }
        word.length = word.length.saturating_add(1);
        word.capitals_at_its_end = if kind == LetterKind::Upper {
            word.capitals_at_its_end.saturating_add(1)
        } else {
            0
        };
        if starts_a_piece {
            word.changes_of_kind = word.changes_of_kind.saturating_add(1);
            self.changes_of_kind = self.changes_of_kind.saturating_add(1);
        }
        if byte.is_ascii_alphabetic() {
            let follows_no_letter = !matches!(before, LetterKind::Lower | LetterKind::Upper);
            let starts = u32::from(starts_a_piece || follows_no_letter);
            self.starts_of_pieces = self.starts_of_pieces << 1 | starts;
            self.pieces = self.pieces.saturating_add(starts);
            self.letters = self.letters.saturating_add(1);
        }
        let last_letters = self.starts_of_pieces & ((1 << LETTERS_LOOKED_AT_TOGETHER) - 1);
        last_letters.count_ones() >= FEWEST_PIECES_OF_BASE64_AMONG_THEM
            || word.length >= FEWEST_LETTERS_TOGETHER_THAT_ARE_NO_WORD
            || word.length >= SHORTEST_WORD_JUDGED_BY_ITS_CHANGES
                && word.changes_of_kind >= FEWEST_CHANGES_OF_KIND_IN_A_WORD_OF_BASE64
    }

    const fn are_those_of_a_short_body_in_base64(&self) -> bool {
        self.changes_of_kind >= FEWEST_CHANGES_OF_KIND_IN_A_SHORT_BODY
            || self.letters >= FEWEST_LETTERS_OF_A_SHORT_BODY
                && self.pieces.saturating_mul(2) >= self.letters
    }
}

fn ends_in_the_padding_of_a_group(text: &[u8]) -> bool {
    let Some(last) = text.iter().rposition(|byte| *byte != b'=') else {
        return false;
    };
    let padding = text.len().saturating_sub(last).saturating_sub(1);
    let letters = text
        .get(..=last)
        .unwrap_or_default()
        .iter()
        .rev()
        .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
        .count();
    matches!(padding, 1 | 2)
        && letters >= FEWEST_LETTERS_BEFORE_PADDING
        && letters
            .saturating_add(padding)
            .is_multiple_of(LETTERS_OF_A_GROUP)
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;
    use debar_platform::input::ObjectBytes;

    use super::*;
    use crate::lines_read::ReadBecause;

    const IN_BASE64: &str = "TUFSS0VEIHdvcmRzIG9mIGEgdGV4dCB0aGF0IGdvZXMgb24K";

    const BASE64: Encodings = Encodings {
        as_written: false,
        base64: true,
        quoted_printable: false,
    };
    const QUOTED_PRINTABLE: Encodings = Encodings {
        as_written: false,
        base64: false,
        quoted_printable: true,
    };

    fn bodies_written_in(text: &str, bodies_start: &[usize], encoding: Encodings) -> Vec<bool> {
        let object = Object::held(text.as_bytes().to_vec(), WorkMeter::unlimited());
        let mut starts = bodies_start
            .iter()
            .map(|start| u64::try_from(*start).unwrap_or(u64::MAX))
            .peekable();
        let mut written = WrittenEncodings::default();
        let mut lines = LineReader::new(&object, 0, object.length(), Reading::Again);
        let mut goes_on = false;
        while let Ok(Some(line)) = lines.next_line() {
            if let Some(start) = starts.next_if_eq(&line.start) {
                written.a_body_starts_at(start);
            }
            let cut = line.cut;
            assert!(written.read(&line, goes_on, encoding, &object).is_ok());
            goes_on = cut;
        }
        bodies_start
            .iter()
            .map(|start| {
                let body = ContentLeft {
                    from: u64::try_from(*start).unwrap_or(u64::MAX),
                    to: object.length(),
                    decoded: if encoding.base64 {
                        Decoded::Base64
                    } else {
                        Decoded::QuotedPrintable
                    },
                    is_a_message: false,
                    because: ReadBecause::ItMayBeReadSoToo,
                };
                written
                    .is_written_in(&object, &body)
                    .is_ok_and(|written| written)
            })
            .collect()
    }

    fn written_in(body: &str, encoding: Encodings) -> bool {
        bodies_written_in(body, &[0], encoding) == [true]
    }

    #[test]
    fn base64_is_seen_through_whatever_a_decoder_passes_over() {
        for between in [" ", ",", ".", "\n", "\n> ", "\u{e9}", " - "] {
            for letters_together in [1, 2, 3, 5, 8, 20, 48] {
                let mut body = "- ".to_owned();
                for (at, letter) in IN_BASE64.chars().enumerate() {
                    if at % letters_together == 0 {
                        body.push_str(between);
                    }
                    body.push(letter);
                }
                for body in [
                    body.clone(),
                    format!("{body}\n{}", "words of a text\n".repeat(30)),
                ] {
                    assert!(written_in(&body, BASE64), "{body:?}");
                }
            }
        }
    }

    #[test]
    fn base64_of_one_letter_or_of_one_word_is_seen_among_words() {
        let words = "words of a text that goes on\n".repeat(30);
        for line in [
            format!("- {}", "a".repeat(60)),
            "words aBcDeFgh and".to_owned(),
        ] {
            let body = format!("{words}{line}\n{words}");
            assert!(written_in(&body, BASE64), "{line:?}");
        }
    }

    #[test]
    fn a_body_is_judged_by_its_own_lines_and_those_below_it() {
        let words = "words of a text that goes on\n".repeat(30);
        let text = format!("{words}aaaa\n{words}");
        let (second, third) = (words.len(), words.len() + 5);
        assert_eq!(
            bodies_written_in(&text, &[0, second, third], BASE64),
            [true, true, false]
        );
        assert_eq!(bodies_written_in(&text, &[0], BASE64), [false]);
        let text = format!("{words}caf=E9\n{words}");
        assert_eq!(
            bodies_written_in(&text, &[0, second, third], QUOTED_PRINTABLE),
            [true, true, false]
        );
    }

    #[test]
    fn an_escape_and_a_word_of_base64_are_seen_across_the_end_of_a_piece_of_a_long_line() {
        for before in 994..=1000 {
            let body = format!("{}=41 words\n", "w ".repeat(500).split_at(before).0);
            assert!(written_in(&body, QUOTED_PRINTABLE), "{before}");
            let body = format!(
                "{}{}\n",
                "w ".repeat(500).split_at(before).0,
                "a".repeat(60)
            );
            assert!(written_in(&body, BASE64), "{before}");
        }
        assert!(!written_in(
            &format!("{}= 4\n", "w".repeat(998)),
            QUOTED_PRINTABLE
        ));
    }

    #[test]
    fn short_base64_is_seen_too() {
        for body in [
            "QUJD",
            " QUJD\n",
            "- QUJDRA==\n",
            "- TUFSS0VE\n",
            "- T U F S S 0 V E\n",
        ] {
            assert!(written_in(body, BASE64), "{body:?}");
        }
    }

    #[test]
    fn words_tables_of_numbers_and_records_are_no_base64() {
        for text in [
            "MARKED words of a text\n",
            "A HEADING IN CAPITALS\nand a McDonald, an iPhone and JavaScript\n",
            "2026-12-23 10:00:01 INFO started 10.0.0.1 and 10.0.0.2\n",
            "Name: 7\nContent-Transfer-Encoding: base64\nReturns: words\n\n",
            "<a href=\"http://a.test/\">Gr\u{fc}\u{df}e</a> width=80\n",
        ] {
            let body = text.repeat(40);
            assert!(!written_in(&body, BASE64), "{text:?}");
        }
        for text in [
            "some words\n",
            "Content-Transfer-Encoding: base64\nX-Id: 1\n\nsome words\n",
        ] {
            assert!(!written_in(text, BASE64), "{text:?}");
        }
    }

    #[test]
    fn quoted_printable_is_seen_by_an_escape() {
        for (body, is_written) in [
            ("a=41b\n", true),
            ("words\nthat go=\non\n", true),
            ("words\nthat go= \non\n", true),
            ("a=4 b=g1\n", false),
            ("a = b\n", false),
        ] {
            assert_eq!(written_in(body, QUOTED_PRINTABLE), is_written, "{body:?}");
        }
    }
}
