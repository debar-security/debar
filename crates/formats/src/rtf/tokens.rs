use debar_matching::{RichTextWork, SetupWork, WorkMeter};
use debar_platform::input::InputError;

pub const WINDOW_BYTES: usize = 8192;

const STEPS_READ_BEFORE_THEY_ARE_PAID: usize = 256;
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

#[derive(Debug)]
pub struct Tokeniser {
    reading: Reading,
    letters: [u8; LONGEST_CONTROL_WORD],
    letters_read: usize,
    parameter: i64,
    steps_unpaid: usize,
    letters_among_them: usize,
    braces_among_them: usize,
    work: WorkMeter,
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
    pub fn paid_through(work: WorkMeter) -> Self {
        Self {
            reading: Reading::default(),
            letters: [0; LONGEST_CONTROL_WORD],
            letters_read: 0,
            parameter: 0,
            letters_among_them: 0,
            braces_among_them: 0,
            steps_unpaid: 0,
            work,
        }
    }

    pub fn next_token(
        &mut self,
        window: &[u8],
        read: &mut usize,
    ) -> Result<Option<Token>, InputError> {
        while let Some(&byte) = window.get(*read) {
            if self.steps_unpaid >= STEPS_READ_BEFORE_THEY_ARE_PAID {
                self.pay_for_the_steps()?;
            }
            if let Some(token) = self.step(window, read, byte) {
                return Ok(Some(token));
            }
        }
        self.pay_for_the_steps()?;
        Ok(None)
    }

    fn pay_for_the_steps(&mut self) -> Result<(), InputError> {
        let letters = std::mem::take(&mut self.letters_among_them);
        let braces = std::mem::take(&mut self.braces_among_them);
        let steps = std::mem::take(&mut self.steps_unpaid);
        self.work
            .charge_setup_within_the_budget(SetupWork::RichText(RichTextWork::Read {
                letters,
                braces,
                other_steps: steps.saturating_sub(letters).saturating_sub(braces),
            }))
    }

    fn step(&mut self, window: &[u8], read: &mut usize, byte: u8) -> Option<Token> {
        self.steps_unpaid = self.steps_unpaid.saturating_add(1);
        match self.reading {
            Reading::Between => self.between(window, read, byte),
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

    fn between(&mut self, window: &[u8], read: &mut usize, byte: u8) -> Option<Token> {
        let start = *read;
        *read = start.saturating_add(1);
        match byte {
            b'{' => Some(self.at_a_brace(Token::GroupOpened)),
            b'}' => Some(self.at_a_brace(Token::GroupClosed)),
            b'\\' => {
                self.reading = Reading::AfterBackslash;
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

    fn at_a_brace(&mut self, token: Token) -> Token {
        self.braces_among_them = self.braces_among_them.saturating_add(1);
        token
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
            self.letters_among_them = self.letters_among_them.saturating_add(1);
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
            self.letters_among_them = self.letters_among_them.saturating_add(1);
            *read = read.saturating_add(1);
            return None;
        }
        if byte.is_ascii_alphabetic() {
            self.letters_among_them = self.letters_among_them.saturating_add(1);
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
