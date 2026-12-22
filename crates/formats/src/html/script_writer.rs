use crate::html::output::Output;
use crate::html::script_numbers::{float_text, integer_text};
use crate::html::script_scopes::NamesInView;
use crate::html::script_token_list::TokensInOrder;
use crate::html::script_tokens::{ScriptText, Token};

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
    piece: Vec<u8>,
    written: usize,
    started: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    InPart,
    Whole,
}

impl ScriptWriter {
    pub const fn new(tokens: TokensInOrder, text: ScriptText, names: NamesInView) -> Self {
        Self {
            tokens,
            text,
            names,
            last_edge: None,
            piece: Vec::new(),
            written: 0,
            started: false,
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

    fn needs_a_closing_tag(&self) -> bool {
        let still_buffered = self.written.saturating_add(self.piece.len()) % WRITE_BUFFER_BYTES;
        still_buffered < SCRIPT_END.len() || !self.piece.ends_with(SCRIPT_END)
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
            Token::Integer(value) => WrittenAs::Number(integer_text(value)),
            Token::Float(value) => WrittenAs::Number(float_text(value)),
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
        written_as.write_into(&mut self.piece);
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
