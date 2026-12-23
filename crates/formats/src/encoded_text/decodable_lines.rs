const FEWEST_LINES_WITHOUT_AN_END: u64 = 4;
const CHARACTERS_OF_THE_LONGEST_LINE_TOLD_BY_ITS_END: u64 = 61;
const END_LINE: &[u8] = b"end";
const NOTHING_ENCODED: u8 = b' ';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Alphabet {
    Uuencoding,
    Xxencoding,
}

impl Alphabet {
    const fn value(self, character: u8) -> Option<u64> {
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
        Some((character.wrapping_sub(from) as u64).wrapping_add(value_of_the_first))
    }

    const fn is_first_of_a_full_line(self, character: u8) -> bool {
        match self {
            Self::Uuencoding => matches!(character, b'M' | b'h'),
            Self::Xxencoding => character == b'h',
        }
    }

    const fn may_lack(self, bytes: u64) -> u64 {
        match (self, bytes % 3) {
            (Self::Uuencoding, 0 | 2) => 1,
            _ => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Line {
    first: Option<u8>,
    characters: u64,
    in_uuencoding: u64,
    in_xxencoding: u64,
    holds_a_space: bool,
    like_the_end: usize,
    cut_by_a_nul: bool,
}

impl Line {
    fn take(&mut self, character: u8) {
        if self.cut_by_a_nul || character == 0 {
            self.cut_by_a_nul = true;
            return;
        }
        for (alphabet, held) in [
            (Alphabet::Uuencoding, &mut self.in_uuencoding),
            (Alphabet::Xxencoding, &mut self.in_xxencoding),
        ] {
            if *held == self.characters && alphabet.value(character).is_some() {
                *held = held.saturating_add(1);
            }
        }
        if u64::try_from(self.like_the_end) == Ok(self.characters)
            && END_LINE.get(self.like_the_end) == Some(&character)
        {
            self.like_the_end = self.like_the_end.saturating_add(1);
        }
        self.first = self.first.or(Some(character));
        self.holds_a_space |= character == b' ';
        self.characters = self.characters.saturating_add(1);
    }

    const fn is_the_end(self) -> bool {
        self.like_the_end == END_LINE.len()
    }

    fn bytes_encoded(self) -> Option<u64> {
        let uuencoded = self.bytes_encoded_in(Alphabet::Uuencoding, self.in_uuencoding);
        let xxencoded = self.bytes_encoded_in(Alphabet::Xxencoding, self.in_xxencoding);
        uuencoded.max(xxencoded)
    }

    fn bytes_encoded_in(self, alphabet: Alphabet, in_the_alphabet: u64) -> Option<u64> {
        let first = self.first.unwrap_or(NOTHING_ENCODED);
        let bytes = alphabet.value(first)?;
        let whole = bytes.div_ceil(3).saturating_mul(4).saturating_add(1);
        let fits = (whole.saturating_sub(alphabet.may_lack(bytes))..=whole.saturating_add(1))
            .contains(&self.characters);
        let has_a_tail = self.characters > whole
            && self.characters <= CHARACTERS_OF_THE_LONGEST_LINE_TOLD_BY_ITS_END
            && !alphabet.is_first_of_a_full_line(first)
            && !self.holds_a_space;
        let encoded = in_the_alphabet >= whole.min(self.characters);
        ((fits || has_a_tail) && encoded).then_some(bytes)
    }
}

#[derive(Debug, Default)]
pub(super) struct DecodableLines {
    line: Line,
    lines_together: u64,
    lengths_before: [u64; 3],
    bytes_together: u64,
    found_without_an_end: bool,
}

impl DecodableLines {
    pub(super) fn take(&mut self, character: u8) {
        self.line.take(character);
    }

    pub(super) fn are_shown_once_the_line_ends(&mut self) -> bool {
        let line = std::mem::take(&mut self.line);
        if line.is_the_end()
            && self.lines_together > 0
            && (self.found_without_an_end || self.bytes_together > 0)
        {
            return true;
        }
        let Some(bytes) = line.bytes_encoded() else {
            self.lines_together = 0;
            self.bytes_together = 0;
            return false;
        };
        self.lines_together = self.lines_together.saturating_add(1);
        self.bytes_together = self.bytes_together.saturating_add(bytes);
        let [first, second, third] = self.lengths_before;
        self.lengths_before = [second, third, line.characters];
        let enough = self.lines_together >= FEWEST_LINES_WITHOUT_AN_END && self.bytes_together > 0;
        self.found_without_an_end |= enough;
        enough && first == second && second == third && line.characters <= third
    }
}
