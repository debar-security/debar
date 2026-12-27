use crate::pdf::searchable::Searchable;
use crate::pdf::tokens::{dictionary_value, hex_value};

const OCTAL_ESCAPE_DIGITS: usize = 3;
const BYTES_AN_ESCAPE_SPANS: usize = 1 + OCTAL_ESCAPE_DIGITS;
const READ_IN_PIECES_OF: u64 = 4 * 1024;

pub struct StringStart {
    pub bytes: Vec<u8>,
    pub length: u64,
    pub only_zeros_follow: bool,
}

impl StringStart {
    pub fn before_only_zeros(self, wanted: usize) -> Option<Vec<u8>> {
        (self.bytes.len() == wanted && self.only_zeros_follow).then_some(self.bytes)
    }

    pub fn whole(self, wanted: usize) -> Option<Vec<u8>> {
        (u64::try_from(wanted) == Ok(self.length)).then_some(self.bytes)
    }
}

pub fn string_start<T: Searchable + ?Sized>(
    text: &T,
    from: u64,
    length: u64,
    key: &[u8],
    kept: usize,
) -> Option<StringStart> {
    let value = dictionary_value(text, from, i64::try_from(length).ok()?, key)?;
    let end = value
        .at
        .saturating_add(u64::try_from(value.left).ok()?)
        .min(from.saturating_add(length));
    string_start_at(text, value.at, end, kept)
}

pub fn string_start_at<T: Searchable + ?Sized>(
    text: &T,
    at: u64,
    end: u64,
    kept: usize,
) -> Option<StringStart> {
    let mut start = StringStart {
        bytes: Vec::with_capacity(kept),
        length: 0,
        only_zeros_follow: true,
    };
    string_read(text, at, end, &mut |piece| {
        let room = kept.saturating_sub(start.bytes.len()).min(piece.len());
        let (within, after) = piece.split_at_checked(room).unwrap_or((piece, &[]));
        start.bytes.extend_from_slice(within);
        start.length = start
            .length
            .saturating_add(u64::try_from(piece.len()).unwrap_or(u64::MAX));
        start.only_zeros_follow &= after.iter().all(|byte| *byte == 0);
    })?;
    Some(start)
}

fn string_read<T: Searchable + ?Sized>(
    text: &T,
    at: u64,
    end: u64,
    piece_read: &mut dyn FnMut(&[u8]),
) -> Option<()> {
    match text.byte(at)? {
        b'(' => {
            let close = literal_close(text, at, end)?;
            literal_string(text, at.saturating_add(1), close, piece_read);
            Some(())
        }
        b'<' => hex_string(text, at, end, piece_read),
        _ => None,
    }
}

pub fn is_a_string_read_alike<T: Searchable + ?Sized>(text: &T, at: u64, end: u64) -> bool {
    let is_literal = text.byte(at) == Some(b'(');
    let mut at = at.saturating_add(1);
    while is_literal && at < end {
        let step = match text.byte_or_nul(at) {
            b'\r' => return false,
            b'\\' => match text.byte_or_nul(at.saturating_add(1)) {
                b'n' | b'r' | b't' | b'b' | b'f' | b'(' | b')' | b'\\' | b'\n' => 2,
                b'0'..=b'3' if [2, 3].iter().all(|next| is_an_octal_digit(text, at, *next)) => 4,
                _ => return false,
            },
            _ => 1,
        };
        at = at.saturating_add(step);
    }
    true
}

fn is_an_octal_digit<T: Searchable + ?Sized>(text: &T, at: u64, next: u64) -> bool {
    matches!(text.byte_or_nul(at.saturating_add(next)), b'0'..=b'7')
}

fn literal_string<T: Searchable + ?Sized>(
    text: &T,
    from: u64,
    close: u64,
    piece_read: &mut dyn FnMut(&[u8]),
) {
    let mut at = from;
    let mut escaped = Vec::new();
    let mut piece = Vec::new();
    while at < close {
        let wanted = close.saturating_sub(at).min(READ_IN_PIECES_OF);
        escaped.clear();
        text.copy(at, wanted, &mut escaped);
        let last = escaped.as_slice().length() < wanted || at.saturating_add(wanted) >= close;
        piece.clear();
        let consumed = unescaped_into(&escaped, last, &mut piece);
        piece_read(&piece);
        if last {
            return;
        }
        at = at.saturating_add(u64::try_from(consumed).unwrap_or(u64::MAX));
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

pub fn unescaped_into(content: &[u8], last: bool, value: &mut Vec<u8>) -> usize {
    value.reserve_exact(content.len());
    let mut at = 0usize;
    while let Some(&byte) = content.get(at) {
        if !last && content.len().saturating_sub(at) < BYTES_AN_ESCAPE_SPANS {
            break;
        }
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
    at
}

fn octal_value(first: u8, second: u8, third: u8) -> u8 {
    let digit = |byte: u8| u32::from(byte.wrapping_sub(b'0'));
    let value = digit(first)
        .wrapping_mul(64)
        .wrapping_add(digit(second).wrapping_mul(8))
        .wrapping_add(digit(third));
    value.to_le_bytes().first().copied().unwrap_or(0)
}

fn hex_string<T: Searchable + ?Sized>(
    text: &T,
    open: u64,
    end: u64,
    piece_read: &mut dyn FnMut(&[u8]),
) -> Option<()> {
    let mut at = open.checked_add(1)?;
    while at < end && text.byte(at)? == b'\n' {
        at = at.saturating_add(1);
    }
    let close = text.find_byte(b'>', at, end)?;
    let mut piece = Vec::new();
    while at < close {
        let high = hex_value(text.byte(at)?)?;
        let next = at.checked_add(1).filter(|next| *next < close)?;
        let low = hex_value(text.byte(next)?)?;
        piece.push(high.checked_mul(16)?.checked_add(low)?);
        at = next.saturating_add(1);
        if piece.as_slice().length() >= READ_IN_PIECES_OF {
            piece_read(&piece);
            piece.clear();
        }
    }
    piece_read(&piece);
    Some(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;

    fn unescaped(content: &[u8]) -> Vec<u8> {
        let mut whole = Vec::new();
        assert_eq!(unescaped_into(content, true, &mut whole), content.len());
        for piece in 4..=content.len() {
            let mut in_pieces = Vec::new();
            let mut at = 0;
            while at < content.len() {
                let end = content.len().min(at + piece);
                at += unescaped_into(&content[at..end], end == content.len(), &mut in_pieces);
            }
            assert_eq!(in_pieces, whole, "in pieces of {piece}");
        }
        whole
    }

    fn string_value(text: &[u8], length: u64, key: &[u8]) -> Option<Vec<u8>> {
        string_start(text, 0, length, key, 64).map(|start| start.bytes)
    }

    #[test]
    fn a_string_longer_than_is_kept_tells_its_length_and_whether_zeros_follow() {
        for (string, only_zeros_follow) in [
            (format!("(ab{})", "\\000".repeat(5_000)), true),
            (format!("(ab{}c)", "\\000".repeat(5_000)), false),
            (format!("<6162{}>", "00".repeat(5_000)), true),
            (format!("<6162{}63>", "00".repeat(5_000)), false),
        ] {
            let text = format!("<< /O {string} >>").into_bytes();
            let length = u64::try_from(text.len()).unwrap();
            let start = string_start(text.as_slice(), 0, length, b"/O", 2).unwrap();
            assert_eq!(start.bytes, b"ab");
            assert_eq!(start.length, if only_zeros_follow { 5_002 } else { 5_003 });
            assert_eq!(start.only_zeros_follow, only_zeros_follow);
        }
    }

    #[test]
    fn a_string_with_an_escape_the_reference_reads_in_its_own_way_is_not_read_alike() {
        for (string, is_alike) in [
            ("(ab\\n\\(\\101\\\n(c))", true),
            ("<4142>", true),
            ("(\\7|a)", false),
            ("(\\41|)", false),
            ("(\\401)", false),
            ("(\\8)", false),
            ("(\\q)", false),
            ("(\\\r)", false),
            ("(a\rb)", false),
        ] {
            let text = string.as_bytes();
            let end = u64::try_from(text.len()).unwrap();
            assert_eq!(is_a_string_read_alike(text, 0, end), is_alike, "{string}");
        }
    }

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
        assert_eq!(string_value(text, length, b"/O"), Some(b"a)b(c)".to_vec()));
        assert_eq!(string_value(text, length, b"/U"), None);
        assert_eq!(string_value(text, length, b"/I"), Some(b"A".to_vec()));
        assert_eq!(string_value(text, length, b"/H"), None);
        assert_eq!(string_value(text, length, b"/P"), None);
    }
}
