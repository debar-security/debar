use debar_platform::input::InputError;

use crate::mail::headers::TransferEncoding;
use crate::mail::lines::Reading;
use crate::mail::marker_lines::{is_a_binhex_notice, starts_yenc_data};
use crate::mail::message_start::field_of;
use crate::mail::stored::{Span, StoredLines};
use crate::object::Object;

const YENC_BEGIN_OF_ANY_FORM: &[u8] = b"=ybegin ";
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

#[derive(Debug, Default)]
pub struct NotWrittenFromHereOn(Vec<TransferEncoding>);

impl NotWrittenFromHereOn {
    pub fn is_written_in(
        &mut self,
        object: &Object<'_>,
        body: Span,
        encoding: TransferEncoding,
    ) -> Result<bool, InputError> {
        if is_short(body) {
            return is_written_in(object, body, encoding);
        }
        if self.0.contains(&encoding) {
            return Ok(
                encoding == TransferEncoding::Base64 && begins_with_a_line_of_base64(object, body)?
            );
        }
        let is_written = is_written_in(object, body, encoding)?;
        if !is_written {
            self.0.push(encoding);
        }
        Ok(is_written)
    }
}

pub fn is_written_in(
    object: &Object<'_>,
    body: Span,
    encoding: TransferEncoding,
) -> Result<bool, InputError> {
    let mut lines = StoredLines::new(object, body, Reading::Again);
    let mut letters = LettersOfBase64::default();
    let mut letters_outside_fields = LettersOfBase64::default();
    let mut any_text_yet = false;
    while let Some(line) = lines.next_line()? {
        let text = line.text().trim_ascii();
        if text.is_empty() {
            continue;
        }
        let is_the_first = !std::mem::replace(&mut any_text_yet, true);
        if is_short(body) && field_of(text).is_none() {
            letters_outside_fields.show_base64_in(text);
        }
        let is_found = match encoding {
            TransferEncoding::Base64 => {
                is_the_first && is_a_line_of_base64(text) || letters.show_base64_in(text)
            }
            TransferEncoding::QuotedPrintable => holds_an_escape(text),
            TransferEncoding::Yencode => {
                starts_yenc_data(line.text()) || line.text().starts_with(YENC_BEGIN_OF_ANY_FORM)
            }
            TransferEncoding::Binhex => is_a_binhex_notice(object, text)?,
            TransferEncoding::AsWritten
            | TransferEncoding::EightBit
            | TransferEncoding::Binary
            | TransferEncoding::Uuencode => return Ok(false),
        };
        if is_found {
            return Ok(true);
        }
    }
    Ok(encoding == TransferEncoding::Base64
        && is_short(body)
        && letters_outside_fields.are_those_of_a_short_body_in_base64())
}

const fn is_short(body: Span) -> bool {
    body.to.saturating_sub(body.from.position) < FEWEST_BYTES_OF_A_LONG_BODY
}

fn begins_with_a_line_of_base64(object: &Object<'_>, body: Span) -> Result<bool, InputError> {
    let mut lines = StoredLines::new(object, body, Reading::Again);
    while let Some(line) = lines.next_line()? {
        let text = line.text().trim_ascii();
        if !text.is_empty() {
            return Ok(is_a_line_of_base64(text));
        }
    }
    Ok(false)
}

fn is_a_line_of_base64(text: &[u8]) -> bool {
    text.iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

fn holds_an_escape(text: &[u8]) -> bool {
    text.ends_with(b"=")
        || text.windows(3).any(|escape| {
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
            b'a'..=b'z' | 0x80.. => Self::Lower,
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
}

#[derive(Debug, Default)]
struct Word {
    length: usize,
    capitals_at_its_end: usize,
    changes_of_kind: usize,
}

impl LettersOfBase64 {
    fn show_base64_in(&mut self, text: &[u8]) -> bool {
        let mut word = Word::default();
        let mut before = LetterKind::Outside;
        for byte in text {
            let kind = LetterKind::of(*byte);
            if self.letter_shows_base64(*byte, kind, before, &mut word) {
                return true;
            }
            before = kind;
        }
        ends_in_the_padding_of_a_group(text)
    }

    fn letter_shows_base64(
        &mut self,
        byte: u8,
        kind: LetterKind,
        before: LetterKind,
        word: &mut Word,
    ) -> bool {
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
    use crate::mail::stored::{Mark, Storing};

    const IN_BASE64: &str = "TUFSS0VEIHdvcmRzIG9mIGEgdGV4dCB0aGF0IGdvZXMgb24K";

    fn written_in(body: &str, encoding: TransferEncoding) -> bool {
        let object = Object::held(body.as_bytes().to_vec(), WorkMeter::unlimited());
        let from = Mark {
            position: 0,
            storing: Storing::reading_headers(),
        };
        let to = object.length();
        is_written_in(&object, Span { from, to }, encoding).is_ok_and(|written| written)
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
                    assert!(written_in(&body, TransferEncoding::Base64), "{body:?}");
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
            assert!(written_in(&body, TransferEncoding::Base64), "{line:?}");
        }
    }

    #[test]
    fn a_body_of_words_does_not_hide_the_base64_that_starts_one_within_it() {
        let words = "words of a text that goes on\n".repeat(30);
        let text = format!("{words}aaaa\n{words}");
        let object = Object::held(text.clone().into_bytes(), WorkMeter::unlimited());
        let body = |position: usize| Span {
            from: Mark {
                position: u64::try_from(position).unwrap_or(u64::MAX),
                storing: Storing::reading_headers(),
            },
            to: object.length(),
        };
        let mut not_written = NotWrittenFromHereOn::default();
        let mut judged = |position| {
            not_written
                .is_written_in(&object, body(position), TransferEncoding::Base64)
                .is_ok_and(|written| written)
        };
        assert!(!judged(0));
        assert!(judged(words.len()));
        assert!(!judged(words.len().saturating_add(5)));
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
            assert!(written_in(body, TransferEncoding::Base64), "{body:?}");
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
            assert!(!written_in(&body, TransferEncoding::Base64), "{text:?}");
        }
        for text in [
            "some words\n",
            "Content-Transfer-Encoding: base64\nX-Id: 1\n\nsome words\n",
        ] {
            assert!(!written_in(text, TransferEncoding::Base64), "{text:?}");
        }
    }

    #[test]
    fn quoted_printable_is_seen_by_an_escape_and_yenc_by_the_line_that_begins_it() {
        let quoted = TransferEncoding::QuotedPrintable;
        for (body, is_written) in [
            ("a=41b\n", true),
            ("words\nthat go=\non\n", true),
            ("a=4 b=g1\n", false),
            ("a = b\n", false),
        ] {
            assert_eq!(written_in(body, quoted), is_written, "{body:?}");
        }
        for (body, is_written) in [
            ("words\n=ybegin line=128 size=1 name=a\n", true),
            ("=ybegin part=1 line=128 size=1 name=a\n", true),
            ("the =ybegin line=128\n", false),
        ] {
            assert_eq!(
                written_in(body, TransferEncoding::Yencode),
                is_written,
                "{body:?}"
            );
        }
    }
}
