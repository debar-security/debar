use crate::pdf::searchable::Searchable;
use crate::pdf::tokens::{hex_pair, is_digit, is_structure_space};

const BYTES_READ_AHEAD: u64 = 128;
const NAME_BYTES_KEPT: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Word {
    bytes: [u8; NAME_BYTES_KEPT],
    length: usize,
}

impl Word {
    const EMPTY: Self = Self {
        bytes: [0; NAME_BYTES_KEPT],
        length: 0,
    };

    pub fn is(&self, text: &[u8]) -> bool {
        self.length == text.len() && self.bytes.get(..self.length) == Some(text)
    }

    fn push(&mut self, byte: u8) {
        if let Some(slot) = self.bytes.get_mut(self.length) {
            *slot = byte;
        }
        self.length = self.length.saturating_add(1);
    }

    fn as_a_count(&self) -> Option<u64> {
        let digits = self.bytes.get(..self.length)?;
        let unsigned = digits.strip_prefix(b"+").unwrap_or(digits);
        if unsigned.is_empty() {
            return None;
        }
        unsigned.iter().try_fold(0u64, |count, digit| {
            is_digit(*digit)
                .then(|| digit.saturating_sub(b'0'))
                .and_then(|digit| count.checked_mul(10)?.checked_add(u64::from(digit)))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token {
    DictionaryOpen,
    DictionaryClose,
    ArrayOpen,
    ArrayClose,
    Name(Word),
    Count(u64),
    Keyword(Word),
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndsInsideAToken;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NamesSeen {
    pub of_a_script: bool,
    pub of_an_action: bool,
}

impl NamesSeen {
    fn note(&mut self, name: &Word) {
        self.of_a_script |= name.is(b"JS") || name.is(b"JavaScript");
        self.of_an_action |= name.is(b"Launch") || name.is(b"OpenAction");
    }
}

pub struct Lexer<'t, T: Searchable + ?Sized> {
    text: &'t T,
    names_seen: NamesSeen,
    at: u64,
    end: u64,
    ahead: Vec<u8>,
    ahead_from: u64,
}

const fn is_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

impl<'t, T: Searchable + ?Sized> Lexer<'t, T> {
    pub fn within(text: &'t T, from: u64, end: u64) -> Self {
        Self {
            text,
            names_seen: NamesSeen::default(),
            at: from,
            end: end.min(text.length()),
            ahead: Vec::new(),
            ahead_from: 0,
        }
    }

    pub const fn at(&self) -> u64 {
        self.at
    }

    pub const fn names_seen(&self) -> NamesSeen {
        self.names_seen
    }

    pub const fn go_back_to(&mut self, at: u64) {
        self.at = at;
    }

    pub fn next(&mut self) -> Result<Option<Token>, EndsInsideAToken> {
        self.skip_white_space_and_comments();
        let Some(byte) = self.peek() else {
            return Ok(None);
        };
        self.step();
        let token = match byte {
            b'[' => Token::ArrayOpen,
            b']' => Token::ArrayClose,
            b'/' => {
                let name = self.name();
                self.names_seen.note(&name);
                Token::Name(name)
            }
            b'(' => self.literal_string()?,
            b'<' if self.taken(b'<') => Token::DictionaryOpen,
            b'<' => self.hex_string()?,
            b'>' if self.taken(b'>') => Token::DictionaryClose,
            b')' | b'>' | b'{' | b'}' => Token::Text,
            _ => self.word_from(byte),
        };
        Ok(Some(token))
    }

    pub fn skip_white_space_and_comments(&mut self) {
        while let Some(byte) = self.peek() {
            if byte == b'%' {
                while self
                    .peek()
                    .is_some_and(|byte| !matches!(byte, b'\r' | b'\n'))
                {
                    self.step();
                }
            } else if is_structure_space(byte) {
                self.step();
            } else {
                return;
            }
        }
    }

    pub fn takes(&mut self, keyword: &[u8]) -> bool {
        let from = self.at;
        for expected in keyword {
            if !self.taken(*expected) {
                self.at = from;
                return false;
            }
        }
        true
    }

    pub fn taken(&mut self, expected: u8) -> bool {
        let found = self.peek() == Some(expected);
        if found {
            self.step();
        }
        found
    }

    pub fn peek(&mut self) -> Option<u8> {
        if self.at >= self.end {
            return None;
        }
        if let Some(byte) = self.held_ahead() {
            return Some(byte);
        }
        self.ahead.clear();
        self.ahead_from = self.at;
        let length = self.end.saturating_sub(self.at).min(BYTES_READ_AHEAD);
        self.text.copy(self.at, length, &mut self.ahead);
        self.text.count_bytes_examined(length);
        self.held_ahead()
    }

    fn held_ahead(&self) -> Option<u8> {
        let within = self.at.checked_sub(self.ahead_from)?;
        self.ahead.get(usize::try_from(within).ok()?).copied()
    }

    const fn step(&mut self) {
        self.at = self.at.saturating_add(1);
    }

    fn name(&mut self) -> Word {
        let mut name = Word::EMPTY;
        while let Some(byte) = self.regular() {
            let after = self.at;
            let escaped = (byte == b'#')
                .then(|| Some((self.regular()?, self.regular()?)))
                .flatten()
                .and_then(|(high, low)| hex_pair(high, low));
            if escaped.is_none() {
                self.at = after;
            }
            name.push(escaped.unwrap_or(byte));
        }
        name
    }

    fn word_from(&mut self, first: u8) -> Token {
        let mut word = Word::EMPTY;
        word.push(first);
        while let Some(byte) = self.regular() {
            word.push(byte);
        }
        word.as_a_count().map_or(Token::Keyword(word), Token::Count)
    }

    fn regular(&mut self) -> Option<u8> {
        let byte = self
            .peek()
            .filter(|byte| !is_structure_space(*byte) && !is_delimiter(*byte))?;
        self.step();
        Some(byte)
    }

    fn literal_string(&mut self) -> Result<Token, EndsInsideAToken> {
        let mut open = 1u64;
        while open > 0 {
            let byte = self.peek().ok_or(EndsInsideAToken)?;
            self.step();
            match byte {
                b'\\' => self.step(),
                b'(' => open = open.saturating_add(1),
                b')' => open = open.saturating_sub(1),
                _ => {}
            }
        }
        Ok(Token::Text)
    }

    fn hex_string(&mut self) -> Result<Token, EndsInsideAToken> {
        while self.peek().ok_or(EndsInsideAToken)? != b'>' {
            self.step();
        }
        self.step();
        Ok(Token::Text)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn tokens(text: &[u8]) -> Vec<Token> {
        let mut lexer = Lexer::within(text, 0, text.length());
        std::iter::from_fn(|| lexer.next().unwrap()).collect()
    }

    fn word(text: &[u8]) -> Word {
        let mut word = Word::EMPTY;
        for byte in text {
            word.push(*byte);
        }
        word
    }

    #[test]
    fn a_text_is_read_as_the_tokens_the_format_defines() {
        let name = |text| Token::Name(word(text));
        for (text, expected) in [
            (
                &b"<</A(b >> \\) (c) \\\\)/D<3E 3E>>>"[..],
                vec![
                    Token::DictionaryOpen,
                    name(b"A"),
                    Token::Text,
                    name(b"D"),
                    Token::Text,
                    Token::DictionaryClose,
                ],
            ),
            (
                b"/F#69lter % /Not >>\r/Fl#6 [6 0 R]",
                vec![
                    name(b"Filter"),
                    name(b"Fl#6"),
                    Token::ArrayOpen,
                    Token::Count(6),
                    Token::Count(0),
                    Token::Keyword(word(b"R")),
                    Token::ArrayClose,
                ],
            ),
            (
                b"+5 -5 1.5 true 99999999999999999999",
                vec![
                    Token::Count(5),
                    Token::Keyword(word(b"-5")),
                    Token::Keyword(word(b"1.5")),
                    Token::Keyword(word(b"true")),
                    Token::Keyword(word(b"99999999999999999999")),
                ],
            ),
            (b"\0\x0c\t", vec![]),
        ] {
            assert_eq!(
                tokens(text),
                expected,
                "{:?}",
                String::from_utf8_lossy(text)
            );
        }
    }

    #[test]
    fn a_name_longer_than_any_the_format_gives_meaning_is_no_other_name() {
        let long = [b"/".as_slice(), &[b'a'; NAME_BYTES_KEPT + 1]].concat();
        for length in [NAME_BYTES_KEPT, NAME_BYTES_KEPT + 1] {
            let is_the_name = matches!(
                tokens(&long).first(),
                Some(Token::Name(name)) if name.is(&vec![b'a'; length])
            );
            assert!(!is_the_name, "{length}");
        }
    }

    #[test]
    fn a_string_that_never_closes_ends_the_reading() {
        for text in [&b"(a (b)"[..], b"<41", b"(a\\)"] {
            let mut lexer = Lexer::within(text, 0, text.length());
            assert_eq!(lexer.next(), Err(EndsInsideAToken));
        }
    }
}
