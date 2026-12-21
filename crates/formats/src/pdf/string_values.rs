use crate::pdf::searchable::Searchable;
use crate::pdf::tokens::{dictionary_value, hex_value};

const OCTAL_ESCAPE_DIGITS: usize = 3;

pub fn string_value<T: Searchable + ?Sized>(
    text: &T,
    from: u64,
    length: u64,
    key: &[u8],
) -> Option<Vec<u8>> {
    let value = dictionary_value(text, from, i64::try_from(length).ok()?, key)?;
    let end = value
        .at
        .saturating_add(u64::try_from(value.left).ok()?)
        .min(from.saturating_add(length));
    match text.byte(value.at)? {
        b'(' => {
            let close = literal_close(text, value.at, end)?;
            let mut content = Vec::new();
            text.copy(
                value.at.saturating_add(1),
                close.saturating_sub(value.at.saturating_add(1)),
                &mut content,
            );
            Some(unescaped(&content))
        }
        b'<' => hex_string(text, value.at, end),
        _ => None,
    }
}

pub fn literal_close<T: Searchable + ?Sized>(text: &T, open: u64, end: u64) -> Option<u64> {
    let mut depth = 1u64;
    let mut at = open.checked_add(1)?;
    while at < end {
        match text.byte(at)? {
            b'(' => depth = depth.saturating_add(1),
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(at);
                }
            }
            b'\\' => at = at.saturating_add(1),
            _ => {}
        }
        at = at.saturating_add(1);
    }
    None
}

pub fn unescaped(content: &[u8]) -> Vec<u8> {
    let mut value = Vec::with_capacity(content.len());
    let mut at = 0usize;
    while let Some(&byte) = content.get(at) {
        at = at.saturating_add(1);
        if byte != b'\\' {
            value.push(byte);
            continue;
        }
        let Some(&escaped) = content.get(at) else {
            value.push(byte);
            break;
        };
        at = at.saturating_add(1);
        match escaped {
            b'n' => value.push(b'\n'),
            b'r' => value.push(b'\r'),
            b't' => value.push(b'\t'),
            b'b' => value.push(0x08),
            b'f' => value.push(0x0c),
            b'(' | b')' | b'\\' => value.push(escaped),
            b'\n' => {}
            b'\r' => {
                if content.get(at) == Some(&b'\n') {
                    at = at.saturating_add(1);
                }
            }
            b'0'..=b'9' => {
                let digits_from = at.saturating_sub(1);
                let digits =
                    content.get(digits_from..digits_from.saturating_add(OCTAL_ESCAPE_DIGITS));
                if let Some(&[first, second, third]) = digits {
                    value.push(octal_value(first, second, third));
                    at = digits_from.saturating_add(OCTAL_ESCAPE_DIGITS);
                }
            }
            _ => value.extend_from_slice(&[byte, escaped]),
        }
    }
    value
}

fn octal_value(first: u8, second: u8, third: u8) -> u8 {
    let digit = |byte: u8| u32::from(byte.wrapping_sub(b'0'));
    let value = digit(first)
        .wrapping_mul(64)
        .wrapping_add(digit(second).wrapping_mul(8))
        .wrapping_add(digit(third));
    value.to_le_bytes().first().copied().unwrap_or(0)
}

fn hex_string<T: Searchable + ?Sized>(text: &T, open: u64, end: u64) -> Option<Vec<u8>> {
    let mut at = open.checked_add(1)?;
    while at < end && text.byte(at)? == b'\n' {
        at = at.saturating_add(1);
    }
    let close = text.find_byte(b'>', at, end)?;
    let mut value = Vec::new();
    while at < close {
        let high = hex_value(text.byte(at)?)?;
        let next = at.checked_add(1).filter(|next| *next < close)?;
        let low = hex_value(text.byte(next)?)?;
        value.push(high.checked_mul(16)?.checked_add(low)?);
        at = next.saturating_add(1);
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_escapes_become_their_characters() {
        assert_eq!(
            unescaped(b"a\\n\\r\\t\\b\\f\\(\\)\\\\z"),
            b"a\n\r\t\x08\x0c()\\z"
        );
    }

    #[test]
    fn a_backslash_before_a_line_end_drops_both() {
        assert_eq!(unescaped(b"a\\\nb\\\r\nc\\\rd"), b"abcd");
    }

    #[test]
    fn a_backslash_before_another_character_is_kept_with_it() {
        assert_eq!(unescaped(b"\\/x"), b"\\/x");
    }

    #[test]
    fn an_octal_escape_always_takes_three_characters() {
        assert_eq!(unescaped(b"\\101\\777"), b"A\xff");
        assert_eq!(unescaped(b"\\7|\\"), b"L");
        assert_eq!(unescaped(b"\\1x|"), [0xcc]);
    }

    #[test]
    fn a_short_final_octal_escape_drops_its_first_digit() {
        assert_eq!(unescaped(b"ab\\12"), b"ab2");
    }

    #[test]
    fn a_string_value_is_read_literal_or_hex() {
        let text: &[u8] = b"<< /O (a\\)b(c)) /U <4142\n> /I <41> /H < 41> /P <414>>>";
        let length = u64::try_from(text.len()).unwrap_or(0);
        assert_eq!(
            string_value(text, 0, length, b"/O"),
            Some(b"a)b(c)".to_vec())
        );
        assert_eq!(string_value(text, 0, length, b"/U"), None);
        assert_eq!(string_value(text, 0, length, b"/I"), Some(b"A".to_vec()));
        assert_eq!(string_value(text, 0, length, b"/H"), None);
        assert_eq!(string_value(text, 0, length, b"/P"), None);
    }
}
