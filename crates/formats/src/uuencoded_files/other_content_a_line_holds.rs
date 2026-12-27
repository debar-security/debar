use crate::text_search::starts_with_ignoring_case;

const PADDING: [u8; 2] = [0, 0x1a];
const CONTROLS_A_TEXT_HOLDS: [u8; 9] = *b"\x7f\x08\t\n\x0b\x0c\r\x1a\x1b";
const STARTS_OF_DOCUMENTS_WRITTEN_AS_TEXT: [&[u8]; 6] = [
    b"{\\rt",
    b"%PDF-",
    b"<?xml",
    b"<html",
    b"<!doctype",
    b"<script",
];

pub fn holds_bytes_no_text_holds(line: &[u8]) -> bool {
    without_padding(line)
        .iter()
        .any(|byte| byte.is_ascii_control() && !CONTROLS_A_TEXT_HOLDS.contains(byte))
}

pub fn starts_a_document(line: &[u8]) -> bool {
    let line = without_padding(line);
    STARTS_OF_DOCUMENTS_WRITTEN_AS_TEXT
        .iter()
        .any(|start| starts_with_ignoring_case(line, start))
}

fn without_padding(line: &[u8]) -> &[u8] {
    let is_padding = |byte: &u8| PADDING.contains(byte) || byte.is_ascii_whitespace();
    let from = line.iter().position(|byte| !is_padding(byte));
    let to = line.iter().rposition(|byte| !is_padding(byte));
    from.zip(to)
        .and_then(|(from, to)| line.get(from..=to))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_bytes_are_told_from_words_in_any_language_and_from_padding() {
        for packed in [
            &b"\x1f\x8b\x08\0\0\0\0\0\0\x03"[..],
            b"words \x01\x02",
            b"PK\x03\x04",
            b"words\0words",
        ] {
            assert!(
                holds_bytes_no_text_holds(packed),
                "{}",
                packed.escape_ascii()
            );
        }
        for words in [
            &b""[..],
            b"words\0\0\0\0",
            b"\0\0\0\0",
            b"\x1a",
            b"\x0c Page 2",
            b"\x1b[1mwords\x1b[0m",
            "d\u{e9}j\u{e0} vu".as_bytes(),
            b"d\xe9j\xe0 vu",
        ] {
            assert!(
                !holds_bytes_no_text_holds(words),
                "{}",
                words.escape_ascii()
            );
        }
    }

    #[test]
    fn a_document_is_known_by_what_its_first_line_starts_with() {
        for start in [
            &b"  <!DOCTYPE html>"[..],
            b"{\\rtf1 words}",
            b"<?xml version",
        ] {
            assert!(starts_a_document(start), "{}", start.escape_ascii());
        }
        for words in [&b"<a@b.c> wrote:"[..], b"{ return; }", b"100% PDF"] {
            assert!(!starts_a_document(words), "{}", words.escape_ascii());
        }
    }
}
