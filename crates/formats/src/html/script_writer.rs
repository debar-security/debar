use crate::html::script_numbers::{float_text, integer_text};
use crate::html::script_scopes::{GLOBAL, Scopes};
use crate::html::script_tokens::{NameId, ScopeId, ScriptText, Token};

const SCRIPT_START: &[u8] = b"<script>";
const SCRIPT_END: &[u8] = b"</script>";
const SCRIPT_SEPARATOR: u8 = b'\n';
const WRITE_BUFFER_BYTES: usize = 64 * 1024;
const NAME_STANDING_FOR_LETTERS: u8 = b'a';
const NUMBER_STANDING_FOR_DIGITS: u8 = b'0';
const NUMBERED_NAME_START: u8 = b'n';
const NUMBERED_NAME_DIGITS: usize = 3;

pub fn write_tokens(
    tokens: &[Token],
    text: &ScriptText,
    scopes: &Scopes,
    written_before: bool,
) -> Vec<u8> {
    let mut written = Vec::with_capacity(tokens.len().saturating_mul(4));
    if written_before {
        written.push(SCRIPT_SEPARATOR);
    }
    written.extend_from_slice(SCRIPT_START);
    let mut numbers = scopes
        .numbers_of(&uses_of_names(tokens, scopes), text.distinct_names())
        .into_iter();
    let mut last_edge: Option<u8> = None;
    for token in tokens {
        let written_as = match token {
            Token::FunctionEnd => continue,
            Token::Function(_) => WrittenAs::Name(b"function"),
            Token::Name(name) => numbers.next().flatten().map_or_else(
                || WrittenAs::Name(text.name_text(*name)),
                WrittenAs::Numbered,
            ),
            Token::String(content) => WrittenAs::Quoted(text.text(*content)),
            Token::Integer(value) => WrittenAs::Number(integer_text(*value)),
            Token::Float(value) => WrittenAs::Number(float_text(*value)),
            Token::MemberName(name) => WrittenAs::Itself(text.text(*name)),
            Token::Keyword(keyword) => WrittenAs::Itself(keyword.text()),
            Token::Var => WrittenAs::Itself(b"var"),
            Token::Operator(operator) => WrittenAs::Itself(operator.text()),
            Token::Punctuation(byte) => WrittenAs::Itself(std::slice::from_ref(byte)),
        };
        if last_edge.is_some_and(|edge| edge.is_ascii_alphanumeric())
            && written_as
                .first_edge()
                .is_some_and(|edge| edge.is_ascii_alphanumeric())
        {
            written.push(b' ');
        }
        last_edge = written_as.last_edge();
        written_as.write_into(&mut written);
    }
    if needs_a_closing_tag(&written) {
        written.extend_from_slice(SCRIPT_END);
    }
    written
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

fn uses_of_names(tokens: &[Token], scopes: &Scopes) -> Vec<(ScopeId, NameId)> {
    let mut scope = GLOBAL;
    let mut uses = Vec::new();
    for token in tokens {
        match token {
            Token::Function(function) => scope = *function,
            Token::FunctionEnd => {
                if let Some(parent) = scopes.parent(scope) {
                    scope = parent;
                }
            }
            Token::Name(name) => uses.push((scope, *name)),
            _ => {}
        }
    }
    uses
}

const fn as_written(byte: u8) -> u8 {
    match byte {
        0x09..=0x0d | b' ' => b' ',
        _ => byte.to_ascii_lowercase(),
    }
}

fn needs_a_closing_tag(written: &[u8]) -> bool {
    let still_buffered = written.len() % WRITE_BUFFER_BYTES;
    still_buffered < SCRIPT_END.len() || !written.ends_with(SCRIPT_END)
}
