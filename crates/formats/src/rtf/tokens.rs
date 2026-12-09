pub const WINDOW_BYTES: usize = 8192;

const LONGEST_CONTROL_WORD: usize = 32;
const OBJECT_WORD: &[u8] = b"object";
const OBJECT_DATA_WORD: &[u8] = b"objdata";
const OBJECT_DATA_DELIMITER: u8 = b' ';
const DESTINATIONS_LEFT_UNEXTRACTED: [&[u8]; 11] = [
    b"pict",
    b"bin",
    b"datastore",
    b"result",
    b"datafield",
    b"fontemb",
    b"fontfile",
    b"themedata",
    b"colorschememapping",
    b"objalias",
    b"objsect",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token {
    GroupOpened,
    GroupClosed,
    ObjectWord,
    ObjectDataWord,
    ControlWordDropped,
    DestinationLeftUnextracted,
    Text { start: usize, end: usize },
}

#[derive(Debug, Default)]
pub struct Tokeniser {
    reading: Reading,
    letters: [u8; LONGEST_CONTROL_WORD],
    letters_read: usize,
    parameter: i64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Reading {
    #[default]
    Between,
    AfterBackslash,
    ControlSymbol,
    ControlWord,
    Parameter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WordEnd {
    WhiteSpace(u8),
    Other,
}

impl Tokeniser {
    pub fn next_token(&mut self, window: &[u8], read: &mut usize) -> Option<Token> {
        while let Some(&byte) = window.get(*read) {
            if let Some(token) = self.step(window, read, byte) {
                return Some(token);
            }
        }
        None
    }

    fn step(&mut self, window: &[u8], read: &mut usize, byte: u8) -> Option<Token> {
        match self.reading {
            Reading::Between => Self::between(window, read, byte, &mut self.reading),
            Reading::AfterBackslash => {
                self.reading = if byte.is_ascii_alphabetic() {
                    self.letters_read = 0;
                    Reading::ControlWord
                } else {
                    Reading::ControlSymbol
                };
                None
            }
            Reading::ControlSymbol => {
                *read = read.saturating_add(1);
                self.reading = Reading::Between;
                None
            }
            Reading::ControlWord => self.in_a_control_word(read, byte),
            Reading::Parameter => self.in_a_parameter(read, byte),
        }
    }

    fn between(window: &[u8], read: &mut usize, byte: u8, reading: &mut Reading) -> Option<Token> {
        let start = *read;
        *read = start.saturating_add(1);
        match byte {
            b'{' => Some(Token::GroupOpened),
            b'}' => Some(Token::GroupClosed),
            b'\\' => {
                *reading = Reading::AfterBackslash;
                None
            }
            _ => {
                let rest = window.get(*read..).unwrap_or_default();
                let run = rest
                    .iter()
                    .position(|&byte| matches!(byte, b'{' | b'}' | b'\\'))
                    .unwrap_or(rest.len());
                *read = read.saturating_add(run);
                Some(Token::Text { start, end: *read })
            }
        }
    }

    fn in_a_control_word(&mut self, read: &mut usize, byte: u8) -> Option<Token> {
        if self.letters_read == LONGEST_CONTROL_WORD {
            self.reading = Reading::Between;
            return continues_the_word(byte).then_some(Token::ControlWordDropped);
        }
        if byte.is_ascii_alphabetic() {
            if let Some(letter) = self.letters.get_mut(self.letters_read) {
                *letter = byte;
            }
            self.letters_read = self.letters_read.saturating_add(1);
            *read = read.saturating_add(1);
            return None;
        }
        if is_white_space(byte) {
            *read = read.saturating_add(1);
            return self.interpreted(WordEnd::WhiteSpace(byte));
        }
        if byte.is_ascii_digit() {
            self.reading = Reading::Parameter;
            self.parameter = 0;
            return None;
        }
        if byte == b'-' {
            *read = read.saturating_add(1);
            self.reading = Reading::Parameter;
            self.parameter = 0;
            return None;
        }
        self.interpreted(WordEnd::Other)
    }

    fn in_a_parameter(&mut self, read: &mut usize, byte: u8) -> Option<Token> {
        if byte.is_ascii_digit() {
            let digit = i64::from(byte.saturating_sub(b'0'));
            let Some(parameter) = self
                .parameter
                .checked_mul(10)
                .and_then(|tens| tens.checked_add(digit))
            else {
                self.reading = Reading::Between;
                return Some(Token::ControlWordDropped);
            };
            self.parameter = parameter;
            *read = read.saturating_add(1);
            return None;
        }
        if byte.is_ascii_alphabetic() {
            *read = read.saturating_add(1);
            return None;
        }
        self.interpreted(WordEnd::Other)
    }

    fn interpreted(&mut self, end: WordEnd) -> Option<Token> {
        self.reading = Reading::Between;
        let word = self.letters.get(..self.letters_read).unwrap_or_default();
        if word.eq_ignore_ascii_case(OBJECT_WORD) && end == WordEnd::Other {
            return Some(Token::ObjectWord);
        }
        if word.eq_ignore_ascii_case(OBJECT_DATA_WORD) {
            return Some(if end == WordEnd::WhiteSpace(OBJECT_DATA_DELIMITER) {
                Token::ObjectDataWord
            } else {
                Token::DestinationLeftUnextracted
            });
        }
        DESTINATIONS_LEFT_UNEXTRACTED
            .iter()
            .any(|destination| word.eq_ignore_ascii_case(destination))
            .then_some(Token::DestinationLeftUnextracted)
    }
}

fn continues_the_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-'
}

fn is_white_space(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b' ')
}
