use super::{is_base64, is_blank};

const FEWEST_LINES_WITHOUT_AN_END: u64 = 4;
const CHARACTERS_OF_THE_LONGEST_LINE_TOLD_BY_ITS_END: usize = 61;
const CHARACTER_REFERENCES: [(&[u8], u8); 3] = [(b"&amp;", b'&'), (b"&lt;", b'<'), (b"&gt;", b'>')];
const END_LINE: &[u8] = b"end";
const NOTHING_ENCODED: u8 = b' ';
const FIRST_OF_A_FULL_XXENCODED_LINE: u8 = b'h';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Alphabet {
    Uuencoding,
    Xxencoding,
}

impl Alphabet {
    fn value(self, character: u8) -> Option<u64> {
        let (from, value_of_the_first) = match (self, character) {
            (Self::Uuencoding, b'~') => (b'~', 62),
            (Self::Uuencoding, b' '..=b'_') => (b' ', 0),
            (Self::Uuencoding, b'`'..=b'\x7f') => (b'`', 0),
            (Self::Xxencoding, b'+') => (b'+', 0),
            (Self::Xxencoding, b'-') => (b'-', 1),
            (Self::Xxencoding, b'0'..=b'9') => (b'0', 2),
            (Self::Xxencoding, b'A'..=b'Z') => (b'A', 12),
            (Self::Xxencoding, b'a'..=b'z') => (b'a', 38),
            _ => return None,
        };
        Some(u64::from(character.wrapping_sub(from)).saturating_add(value_of_the_first))
    }

    const fn may_lack(self, bytes: u64) -> usize {
        match (self, bytes % 3) {
            (Self::Uuencoding, 0) => 1,
            (Self::Uuencoding, 1) => 3,
            _ => 2,
        }
    }
}

fn bytes_encoded(line: &[u8]) -> Option<u64> {
    bytes_encoded_in(Alphabet::Uuencoding, line)
        .or_else(|| bytes_encoded_in(Alphabet::Xxencoding, line))
}

fn bytes_encoded_in(alphabet: Alphabet, line: &[u8]) -> Option<u64> {
    let first = line.first().copied().unwrap_or(NOTHING_ENCODED);
    let bytes = alphabet.value(first)?;
    let whole = usize::try_from(bytes.div_ceil(3).saturating_mul(4).saturating_add(1)).ok()?;
    let shortest = whole.saturating_sub(alphabet.may_lack(bytes));
    let fits = (shortest..=whole.saturating_add(1)).contains(&line.len());
    let has_a_tail = line.len() > whole
        && line.len() <= CHARACTERS_OF_THE_LONGEST_LINE_TOLD_BY_ITS_END
        && first != FIRST_OF_A_FULL_XXENCODED_LINE
        && !line.contains(&b' ');
    let encoded = line
        .iter()
        .take(whole)
        .all(|character| alphabet.value(*character).is_some());
    let encoded_in_capitals = alphabet == Alphabet::Uuencoding
        && bytes > 0
        && line.len() > whole
        && line
            .iter()
            .take(whole)
            .all(|character| (b' '..=b'`').contains(character));
    ((fits || has_a_tail) && encoded || encoded_in_capitals).then_some(bytes)
}

fn is_in_base64(line: &[u8]) -> bool {
    let line = line.trim_ascii_end();
    let encoded = line
        .strip_suffix(b"==")
        .or_else(|| line.strip_suffix(b"="))
        .unwrap_or(line);
    !line.is_empty() && encoded.iter().copied().all(is_base64)
}

fn without_references(line: &[u8]) -> Vec<u8> {
    let mut read = Vec::with_capacity(line.len());
    let mut left = line;
    while let Some((character, after)) = left.split_first() {
        let reference = CHARACTER_REFERENCES.iter().find(|(reference, _)| {
            left.get(..reference.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(reference))
        });
        let (character, after) = match reference {
            Some((reference, stands_for)) => {
                (*stands_for, left.get(reference.len()..).unwrap_or_default())
            }
            None => (*character, after),
        };
        read.push(character);
        left = after;
    }
    read
}

#[derive(Debug, Default)]
pub(super) struct DecodableLines {
    line: Vec<u8>,
    lines_together: u64,
    base64_lines_together: u64,
    base64_was_padded: bool,
    lengths_before: [usize; 3],
    bytes_together: u64,
    found_without_an_end: bool,
}

impl DecodableLines {
    pub(super) fn characters_in_the_line(&self) -> u64 {
        u64::try_from(self.line.len()).unwrap_or(u64::MAX)
    }

    pub(super) fn take(&mut self, character: u8) {
        self.line.push(character);
    }

    pub(super) fn are_shown_once_the_line_ends(&mut self) -> bool {
        let line = std::mem::take(&mut self.line);
        let shown = self.are_shown_by(line.split(|byte| *byte == 0).next().unwrap_or_default());
        self.line = line;
        self.line.clear();
        shown
    }

    fn are_shown_by(&mut self, line: &[u8]) -> bool {
        if line.iter().copied().all(is_blank) {
            return false;
        }
        if line.starts_with(END_LINE)
            && (self.base64_was_padded
                || self.lines_together > 0
                    && (self.found_without_an_end || self.bytes_together > 0))
        {
            return true;
        }
        if is_in_base64(line) {
            self.base64_lines_together = self.base64_lines_together.saturating_add(1);
            self.base64_was_padded |= line.contains(&b'=');
        } else {
            self.base64_lines_together = 0;
            self.base64_was_padded = false;
        }
        if self.base64_lines_together >= FEWEST_LINES_WITHOUT_AN_END {
            return true;
        }
        let mut length = line.len();
        let bytes = bytes_encoded(line).or_else(|| {
            if !line.contains(&b'&') {
                return None;
            }
            let read = without_references(line);
            length = read.len();
            bytes_encoded(&read)
        });
        let Some(bytes) = bytes else {
            self.lines_together = 0;
            self.bytes_together = 0;
            return false;
        };
        self.lines_together = self.lines_together.saturating_add(1);
        self.bytes_together = self.bytes_together.saturating_add(bytes);
        let [first, second, third] = self.lengths_before;
        self.lengths_before = [second, third, length];
        let enough = self.lines_together >= FEWEST_LINES_WITHOUT_AN_END && self.bytes_together > 0;
        self.found_without_an_end |= enough;
        enough && first == second && second == third && length <= third
    }
}
