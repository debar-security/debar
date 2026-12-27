use debar_matching::{RichTextWork, SetupWork, WorkMeter};
use debar_platform::input::InputError;
use memchr::memchr3;

pub const WINDOW_BYTES: usize = 8192;

const STEPS_READ_BEFORE_THEY_ARE_PAID: usize = 256;
const LONGEST_CONTROL_WORD: usize = 32;
const OBJECT_DATA_DELIMITER: u8 = b' ';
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
            Reading::AfterBackslash => self.after_a_backslash(window, read, byte),
            Reading::ControlWord => self.in_a_control_word(window, read),
            Reading::Parameter => self.in_a_parameter(window, read),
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
                let next = *window.get(*read)?;
                self.after_a_backslash(window, read, next)
            }
            _ => {
                let rest = window.get(*read..).unwrap_or_default();
                let run = memchr3(b'{', b'}', b'\\', rest).unwrap_or(rest.len());
                *read = read.saturating_add(run);
                Some(Token::Text { start, end: *read })
            }
        }
    }

    fn after_a_backslash(&mut self, window: &[u8], read: &mut usize, byte: u8) -> Option<Token> {
        if byte.is_ascii_alphabetic() {
            self.letters_read = 0;
            self.reading = Reading::ControlWord;
            return self.in_a_control_word(window, read);
        }
        *read = read.saturating_add(1);
        self.reading = Reading::Between;
        None
    }

    fn at_a_brace(&mut self, token: Token) -> Token {
        self.braces_among_them = self.braces_among_them.saturating_add(1);
        token
    }

    fn in_a_control_word(&mut self, window: &[u8], read: &mut usize) -> Option<Token> {
        self.take_the_letters(window, read);
        let byte = *window.get(*read)?;
        if self.letters_read == LONGEST_CONTROL_WORD {
            self.reading = Reading::Between;
            return continues_the_word(byte).then_some(Token::ControlWordDropped);
        }
        if is_white_space(byte) {
            *read = read.saturating_add(1);
            return self.interpreted(WordEnd::WhiteSpace(byte));
        }
        if byte == b'-' {
            *read = read.saturating_add(1);
        } else if !byte.is_ascii_digit() {
            return self.interpreted(WordEnd::Other);
        }
        self.parameter = 0;
        self.reading = Reading::Parameter;
        self.in_a_parameter(window, read)
    }

    fn take_the_letters(&mut self, window: &[u8], read: &mut usize) {
        let rest = window.get(*read..).unwrap_or_default();
        let room = self
            .letters
            .get_mut(self.letters_read..)
            .unwrap_or_default();
        let mut taken = 0usize;
        for (letter, &byte) in room.iter_mut().zip(rest) {
            if !byte.is_ascii_alphabetic() {
                break;
            }
            *letter = byte.to_ascii_lowercase();
            taken = taken.saturating_add(1);
        }
        self.letters_read = self.letters_read.saturating_add(taken);
        self.count_letters(taken);
        *read = read.saturating_add(taken);
    }

    fn in_a_parameter(&mut self, window: &[u8], read: &mut usize) -> Option<Token> {
        let rest = window.get(*read..).unwrap_or_default();
        let mut taken = 0usize;
        let mut is_too_large = false;
        for &byte in rest {
            if byte.is_ascii_digit() {
                let digit = i64::from(byte.saturating_sub(b'0'));
                let Some(parameter) = self
                    .parameter
                    .checked_mul(10)
                    .and_then(|tens| tens.checked_add(digit))
                else {
                    is_too_large = true;
                    break;
                };
                self.parameter = parameter;
            } else if !byte.is_ascii_alphabetic() {
                break;
            }
            taken = taken.saturating_add(1);
        }
        self.count_letters(taken);
        *read = read.saturating_add(taken);
        if is_too_large {
            self.reading = Reading::Between;
            return Some(Token::ControlWordDropped);
        }
        if taken == rest.len() {
            return None;
        }
        self.interpreted(WordEnd::Other)
    }

    const fn count_letters(&mut self, letters: usize) {
        self.letters_among_them = self.letters_among_them.saturating_add(letters);
        self.steps_unpaid = self.steps_unpaid.saturating_add(letters);
    }

    fn interpreted(&mut self, end: WordEnd) -> Option<Token> {
        self.reading = Reading::Between;
        match self.letters.get(..self.letters_read).unwrap_or_default() {
            b"object" if end == WordEnd::Other => Some(Token::ObjectWord),
            b"objdata" if end == WordEnd::WhiteSpace(OBJECT_DATA_DELIMITER) => {
                Some(Token::ObjectDataWord)
            }
            b"objdata"
            | b"pict"
            | b"bin"
            | b"datastore"
            | b"result"
            | b"datafield"
            | b"fontemb"
            | b"fontfile"
            | b"themedata"
            | b"colorschememapping"
            | b"objalias"
            | b"objsect" => Some(Token::DestinationLeftUnextracted),
            _ => None,
        }
    }
}

fn continues_the_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-'
}

fn is_white_space(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b' ')
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    const EVERY_KIND_OF_WORD: &[u8] = b"{\\rtf1\\ansi prose \\'e9\\\\\\{\\~ \\OBJECT\\object{\\*\\objdata \
0105}\\objdata\r02\\objdata3 \\object4\\object \\b-12x9 \\bin5 \\pict\\pictures\\Datastore \
\\abcdefghijklmnopqrstuvwxyzabcdef \\abcdefghijklmnopqrstuvwxyzabcdefg \\abcdefghijklmnopqrstuvwxyzabcdef-1 \
\\b9223372036854775807 \\b9223372036854775808 }\\";

    #[derive(Debug, PartialEq, Eq)]
    enum Told {
        Text(Vec<u8>),
        Other(Token),
    }

    fn told_in_windows_of(bytes: usize) -> Vec<Told> {
        let mut tokeniser = Tokeniser::paid_through(WorkMeter::unlimited());
        let mut told = Vec::new();
        for window in EVERY_KIND_OF_WORD.chunks(bytes) {
            let mut read = 0;
            while let Some(token) = tokeniser.next_token(window, &mut read).unwrap() {
                match (token, told.last_mut()) {
                    (Token::Text { start, end }, Some(Told::Text(text))) => {
                        text.extend_from_slice(&window[start..end]);
                    }
                    (Token::Text { start, end }, _) => {
                        told.push(Told::Text(window[start..end].to_vec()));
                    }
                    (token, _) => told.push(Told::Other(token)),
                }
            }
            assert_eq!(read, window.len());
        }
        told
    }

    #[test]
    fn a_document_reads_the_same_wherever_the_ends_of_its_windows_cut_it() {
        let whole = told_in_windows_of(EVERY_KIND_OF_WORD.len());

        for token in [
            Token::ObjectWord,
            Token::ObjectDataWord,
            Token::DestinationLeftUnextracted,
            Token::ControlWordDropped,
        ] {
            assert!(whole.contains(&Told::Other(token)), "{token:?}");
        }
        for bytes in 1..EVERY_KIND_OF_WORD.len() {
            assert_eq!(told_in_windows_of(bytes), whole, "in windows of {bytes}");
        }
    }
}
