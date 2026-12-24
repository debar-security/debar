use debar_matching::PageStep;

use crate::html::output::Output;
use crate::html::script_memory::widened;
use crate::html::script_numbers::{
    float_text, integer_text, most_bytes_of_a_float, most_bytes_of_an_integer,
};
use crate::html::script_scopes::{NamesInView, Scopes};
use crate::html::script_token_list::TokensInOrder;
use crate::html::script_tokens::{NameId, ScriptText, TextRef, Token};
use crate::html::view_work::{Exchanged, ToWriteAToken, ViewWork};

const SCRIPT_START: &[u8] = b"<script>";
const SCRIPT_END: &[u8] = b"</script>";
const SCRIPT_SEPARATOR: u8 = b'\n';
const WRITE_BUFFER_BYTES: usize = 64 * 1024;
const NAME_STANDING_FOR_LETTERS: u8 = b'a';
const NUMBER_STANDING_FOR_DIGITS: u8 = b'0';
const NUMBERED_NAME_START: u8 = b'n';
const NUMBERED_NAME_DIGITS: usize = 3;

pub struct ScriptWriter {
    tokens: TokensInOrder,
    text: ScriptText,
    names: NamesInView,
    last_edge: Option<u8>,
    being_written: Option<LongText>,
    piece: Vec<u8>,
    written: usize,
    started: bool,
    work: ViewWork,
}

#[derive(Clone, Copy)]
enum StoredText {
    Name(NameId),
    Text(TextRef),
}

impl StoredText {
    const fn of(token: Token) -> Option<Self> {
        match token {
            Token::Name(name) => Some(Self::Name(name)),
            Token::MemberName(text) | Token::String(text) => Some(Self::Text(text)),
            _ => None,
        }
    }

    fn bytes(self, text: &ScriptText) -> &[u8] {
        match self {
            Self::Name(name) => text.name_text(name),
            Self::Text(stored) => text.text(stored),
        }
    }
}

#[derive(Clone, Copy)]
struct LongText {
    text: StoredText,
    written: usize,
    quoted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    InPart,
    Whole,
}

impl ScriptWriter {
    pub const fn new(
        tokens: TokensInOrder,
        text: ScriptText,
        names: NamesInView,
        work: ViewWork,
    ) -> Self {
        Self {
            tokens,
            text,
            names,
            last_edge: None,
            being_written: None,
            piece: Vec::new(),
            written: 0,
            started: false,
            work,
        }
    }

    pub fn write_a_piece(&mut self, into: &mut Output) -> Written {
        if !self.started {
            self.started = true;
            if into.length() > 0 {
                self.piece.push(SCRIPT_SEPARATOR);
            }
            self.piece.extend_from_slice(SCRIPT_START);
        }
        while self.piece.len() < WRITE_BUFFER_BYTES {
            if let Some(long) = self.being_written.take() {
                self.write_more_of(long);
                continue;
            }
            let Some(token) = self.tokens.next() else {
                if self.needs_a_closing_tag() {
                    self.piece.extend_from_slice(SCRIPT_END);
                }
                into.write_all(&self.piece);
                return Written::Whole;
            };
            self.write(token);
        }
        let kept = self.piece.len().saturating_sub(SCRIPT_END.len());
        into.write_all(self.piece.get(..kept).unwrap_or_default());
        self.written = self.written.saturating_add(kept);
        self.piece.drain(..kept);
        self.piece.shrink_to(WRITE_BUFFER_BYTES.saturating_mul(2));
        Written::InPart
    }

    pub fn bytes_written(&self) -> u64 {
        widened(self.written.saturating_add(self.piece.len()))
    }

    fn needs_a_closing_tag(&self) -> bool {
        let still_buffered = self.written.saturating_add(self.piece.len()) % WRITE_BUFFER_BYTES;
        still_buffered < SCRIPT_END.len() || !self.piece.ends_with(SCRIPT_END)
    }

    fn write_more_of(&mut self, long: LongText) {
        let unwritten = long
            .text
            .bytes(&self.text)
            .get(long.written..)
            .unwrap_or_default();
        let now = unwritten
            .get(..unwritten.len().min(WRITE_BUFFER_BYTES))
            .unwrap_or_default();
        write_filtered(now, &mut self.piece);
        if now.len() < unwritten.len() {
            self.being_written = Some(LongText {
                written: long.written.saturating_add(now.len()),
                ..long
            });
        } else if long.quoted {
            self.piece.push(b'"');
        }
    }

    fn write(&mut self, token: Token) {
        match token {
            Token::FunctionEnd => {
                self.names.leave_the_function();
                return;
            }
            Token::Function(function) => self.names.move_to(function),
            _ => {}
        }
        let written_as = match token {
            Token::FunctionEnd => return,
            Token::Function(_) => WrittenAs::Name(b"function"),
            Token::Name(name) => self.names.number_of(name).map_or_else(
                || WrittenAs::Name(self.text.name_text(name)),
                WrittenAs::Numbered,
            ),
            Token::String(content) => WrittenAs::Quoted(self.text.text(content)),
            Token::Integer(value) => {
                self.work.take(PageStep::IntegerConverted, 1);
                WrittenAs::Number(integer_text(value))
            }
            Token::Float(value) => {
                self.work.take(PageStep::FloatConverted, 1);
                WrittenAs::Number(float_text(value))
            }
            Token::MemberName(name) => WrittenAs::Itself(self.text.text(name)),
            Token::Keyword(keyword) => WrittenAs::Itself(keyword.text()),
            Token::Var => WrittenAs::Itself(b"var"),
            Token::Operator(operator) => WrittenAs::Itself(operator.text()),
            Token::Punctuation(ref byte) => WrittenAs::Itself(std::slice::from_ref(byte)),
        };
        if self
            .last_edge
            .is_some_and(|edge| edge.is_ascii_alphanumeric())
            && written_as
                .first_edge()
                .is_some_and(|edge| edge.is_ascii_alphanumeric())
        {
            self.piece.push(b' ');
        }
        self.last_edge = written_as.last_edge();
        match StoredText::of(token) {
            Some(text) if written_as.stored_length() > WRITE_BUFFER_BYTES => {
                let quoted = matches!(written_as, WrittenAs::Quoted(_));
                if quoted {
                    self.piece.push(b'"');
                }
                self.being_written = Some(LongText {
                    text,
                    written: 0,
                    quoted,
                });
            }
            _ => written_as.write_into(&mut self.piece),
        }
    }
}

enum WrittenAs<'t> {
    Name(&'t [u8]),
    Numbered(u32),
    Quoted(&'t [u8]),
    Number(Vec<u8>),
    Itself(&'t [u8]),
}

impl WrittenAs<'_> {
    const fn stored_length(&self) -> usize {
        match self {
            Self::Name(bytes) | Self::Quoted(bytes) | Self::Itself(bytes) => bytes.len(),
            Self::Numbered(_) | Self::Number(_) => 0,
        }
    }

    fn first_edge(&self) -> Option<u8> {
        match self {
            Self::Name(_) | Self::Numbered(_) => Some(NAME_STANDING_FOR_LETTERS),
            Self::Quoted(_) => Some(b'"'),
            Self::Number(_) => Some(NUMBER_STANDING_FOR_DIGITS),
            Self::Itself(bytes) => bytes.first().copied(),
        }
    }

    fn last_edge(&self) -> Option<u8> {
        match self {
            Self::Itself(bytes) => bytes.last().copied(),
            _ => self.first_edge(),
        }
    }

    fn write_into(&self, written: &mut Vec<u8>) {
        match self {
            Self::Name(bytes) | Self::Itself(bytes) => write_filtered(bytes, written),
            Self::Number(bytes) => write_filtered(bytes, written),
            Self::Quoted(bytes) => {
                written.push(b'"');
                write_filtered(bytes, written);
                written.push(b'"');
            }
            Self::Numbered(number) => {
                written.push(NUMBERED_NAME_START);
                write_padded_decimal(*number, written);
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Rewritten {
    pub most_bytes_of_the_tokens_as_they_stood: u64,
    pub exchanged: Exchanged,
}

impl Rewritten {
    pub fn most_bytes_as_it_stood(self, written: u64) -> u64 {
        let around_the_tokens = [
            SCRIPT_START.len(),
            SCRIPT_END.len(),
            size_of_val(&SCRIPT_SEPARATOR),
        ];
        let by_its_tokens = around_the_tokens.into_iter().map(widened).fold(
            self.most_bytes_of_the_tokens_as_they_stood,
            u64::saturating_add,
        );
        let by_what_was_exchanged = written
            .saturating_add(self.exchanged.most_bytes_taken_out)
            .saturating_sub(self.exchanged.least_bytes_put_in);
        by_its_tokens.min(by_what_was_exchanged)
    }
}

pub fn to_write(token: Token, text: &ScriptText, scopes: &Scopes) -> ToWriteAToken {
    const QUOTES: usize = 2;
    const SPACE_BEFORE: usize = 1;
    const FEWEST_BYTES_OF_A_NUMBERED_NAME: usize = 1 + NUMBERED_NAME_DIGITS;
    let taking = |converting, least_bytes: usize, most_bytes: usize| ToWriteAToken {
        converting,
        least_bytes,
        most_bytes,
    };
    let with_a_space = |bytes: usize| taking(None, bytes, bytes.saturating_add(SPACE_BEFORE));
    match token {
        Token::Name(name) => {
            let bytes = text.name_text(name).len();
            taking(
                None,
                bytes.min(FEWEST_BYTES_OF_A_NUMBERED_NAME),
                bytes
                    .max(scopes.most_bytes_of_a_numbered_name())
                    .saturating_add(SPACE_BEFORE),
            )
        }
        Token::String(content) => {
            let bytes = text.text(content).len().saturating_add(QUOTES);
            taking(None, bytes, bytes)
        }
        Token::Integer(value) => taking(
            Some(PageStep::IntegerConverted),
            1,
            most_bytes_of_an_integer(value).saturating_add(SPACE_BEFORE),
        ),
        Token::Float(value) => taking(
            Some(PageStep::FloatConverted),
            1,
            most_bytes_of_a_float(value).saturating_add(SPACE_BEFORE),
        ),
        Token::MemberName(name) => with_a_space(text.text(name).len()),
        Token::Keyword(keyword) => with_a_space(keyword.text().len()),
        Token::Operator(operator) => with_a_space(operator.text().len()),
        Token::Var => with_a_space(b"var".len()),
        Token::Function(_) => with_a_space(b"function".len()),
        Token::Punctuation(_) => taking(None, 1, 1),
        Token::FunctionEnd => taking(None, 0, 0),
    }
}

fn write_padded_decimal(number: u32, written: &mut Vec<u8>) {
    let mut digits = [b'0'; 10];
    let mut left = number;
    let mut used = 0usize;
    for digit in digits.iter_mut().rev() {
        *digit = b'0'.saturating_add(u8::try_from(left % 10).unwrap_or(0));
        left /= 10;
        used = used.saturating_add(1);
        if left == 0 && used >= NUMBERED_NAME_DIGITS {
            break;
        }
    }
    written.extend_from_slice(
        digits
            .get(digits.len().saturating_sub(used)..)
            .unwrap_or_default(),
    );
}

fn write_filtered(bytes: &[u8], written: &mut Vec<u8>) {
    written.extend(bytes.iter().map(|&byte| as_written(byte)));
}

const fn as_written(byte: u8) -> u8 {
    match byte {
        0x09..=0x0d | b' ' => b' ',
        _ => byte.to_ascii_lowercase(),
    }
}
