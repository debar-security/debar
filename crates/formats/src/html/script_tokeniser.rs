use std::ops::Range;

use crate::html::script_escapes::{BYTES_OF_A_UNICODE_ESCAPE, decode_string_part};
use crate::html::script_numbers::{float_value, integer_value};

pub const KEYWORDS_FROM_THE_SHORTEST: [&[u8]; 57] = [
    b"do",
    b"if",
    b"in",
    b"for",
    b"new",
    b"try",
    b"int",
    b"case",
    b"else",
    b"this",
    b"void",
    b"with",
    b"byte",
    b"char",
    b"enum",
    b"goto",
    b"long",
    b"null",
    b"true",
    b"break",
    b"catch",
    b"throw",
    b"while",
    b"class",
    b"const",
    b"final",
    b"float",
    b"short",
    b"super",
    b"false",
    b"delete",
    b"return",
    b"switch",
    b"typeof",
    b"double",
    b"export",
    b"import",
    b"native",
    b"public",
    b"static",
    b"throws",
    b"default",
    b"finally",
    b"boolean",
    b"extends",
    b"package",
    b"private",
    b"continue",
    b"abstract",
    b"debugger",
    b"volatile",
    b"interface",
    b"protected",
    b"transient",
    b"instanceof",
    b"implements",
    b"synchronized",
];

pub const OPERATORS: [&[u8]; 39] = [
    b"=", b"+", b"===", b">>>", b"!==", b"<<", b"<=", b"==", b">=", b">>", b"||", b"--", b"!=",
    b"&&", b"++", b"*=", b"/=", b"%=", b"+=", b"-=", b"<<=", b">>=", b">>>=", b"&=", b"^=", b"|=",
    b"&", b":", b"/", b"!", b">", b"<", b"-", b"*", b"|", b"%", b"?", b"~", b"^",
];

pub const PLUS: Operator = Operator(1);
pub const BYTES_LOOKED_AT_BEHIND_A_PIECE: usize = 8;
const BYTES_OF_AN_ASSIGNING_UNSIGNED_SHIFT: usize = b">>>=".len();
const _: () = assert!(
    BYTES_LOOKED_AT_BEHIND_A_PIECE > BYTES_OF_A_UNICODE_ESCAPE
        && BYTES_LOOKED_AT_BEHIND_A_PIECE > BYTES_OF_AN_ASSIGNING_UNSIGNED_SHIFT
);
const CAPACITY_KEPT_BETWEEN_TOKENS: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keyword(pub u8);

impl Keyword {
    fn named(name: &[u8]) -> Option<Self> {
        let shorter =
            KEYWORDS_FROM_THE_SHORTEST.partition_point(|keyword| keyword.len() < name.len());
        let among_its_length = KEYWORDS_FROM_THE_SHORTEST
            .get(shorter..)?
            .iter()
            .take_while(|keyword| keyword.len() == name.len())
            .position(|keyword| keyword.first() == name.first() && *keyword == name)?;
        u8::try_from(shorter.saturating_add(among_its_length))
            .ok()
            .map(Self)
    }

    pub fn text(self) -> &'static [u8] {
        KEYWORDS_FROM_THE_SHORTEST
            .get(usize::from(self.0))
            .copied()
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Operator(pub u8);

impl Operator {
    pub fn text(self) -> &'static [u8] {
        OPERATORS
            .get(usize::from(self.0))
            .copied()
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Lexeme<'t> {
    Name(&'t [u8]),
    Var,
    Function,
    Keyword(Keyword),
    String(&'t [u8]),
    Integer(i64),
    Float(f64),
    Punctuation(u8),
    Operator(Operator),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteClass {
    Skipped,
    NameStart,
    Digit,
    Quote,
    Slash,
    Operator,
    Punctuation,
}

const fn byte_class(byte: u8) -> ByteClass {
    match byte {
        b'$' | b'A'..=b'Z' | b'\\' | b'_' | b'a'..=b'z' => ByteClass::NameStart,
        b'0'..=b'9' => ByteClass::Digit,
        b'"' | b'\'' => ByteClass::Quote,
        b'/' => ByteClass::Slash,
        b'!' | b'%' | b'&' | b'*' | b'+' | b'-' | b':' | b'<' | b'=' | b'>' | b'?' | b'^'
        | b'|' | b'~' => ByteClass::Operator,
        b'[' | b']' | b',' | b'{' | b'}' | b'(' | b')' | b'.' | b';' => ByteClass::Punctuation,
        _ => ByteClass::Skipped,
    }
}

const fn continues_a_name(byte: u8) -> bool {
    matches!(byte, b'$' | b'0'..=b'9' | b'A'..=b'Z' | b'_' | b'a'..=b'z')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    BetweenTokens,
    BlockComment,
    LineComment,
    Number { float: bool },
    String { quote: u8 },
    Name,
}

pub struct Tokeniser {
    reading: Reading,
    text: Vec<u8>,
}

impl Tokeniser {
    pub const fn new() -> Self {
        Self {
            reading: Reading::BetweenTokens,
            text: Vec::new(),
        }
    }

    pub const fn open_quote(&self) -> Option<u8> {
        match self.reading {
            Reading::String { quote } => Some(quote),
            _ => None,
        }
    }

    pub const fn token_text_held(&self) -> usize {
        self.text.capacity()
    }

    pub const fn token_text_read(&self) -> usize {
        self.text.len()
    }

    fn start_a_token(&mut self, reading: Reading) {
        self.text.clear();
        self.text.shrink_to(CAPACITY_KEPT_BETWEEN_TOKENS);
        self.reading = reading;
    }

    pub fn read(
        &mut self,
        text: &[u8],
        slice: Range<usize>,
        lexemes: &mut dyn FnMut(Lexeme<'_>),
    ) -> usize {
        let Range { start: mut at, end } = slice;
        while at < end {
            at = match self.reading {
                Reading::BetweenTokens => self.between_tokens(text, at, lexemes),
                Reading::BlockComment => self.block_comment(text, at..end),
                Reading::LineComment => self.line_comment(text, at..end),
                Reading::Number { float } => self.number(float, text, at..end, lexemes),
                Reading::String { quote } => self.string(quote, text, at..end, lexemes),
                Reading::Name => self.name(text, at..end, lexemes),
            };
        }
        at
    }

    fn between_tokens(
        &mut self,
        text: &[u8],
        at: usize,
        lexemes: &mut dyn FnMut(Lexeme<'_>),
    ) -> usize {
        let Some(&byte) = text.get(at) else {
            return at;
        };
        let next = at.saturating_add(1);
        match byte_class(byte) {
            ByteClass::Skipped => next,
            ByteClass::NameStart => {
                self.start_a_token(Reading::Name);
                at
            }
            ByteClass::Digit => {
                self.start_a_token(Reading::Number { float: false });
                at
            }
            ByteClass::Quote => {
                self.start_a_token(Reading::String { quote: byte });
                next
            }
            ByteClass::Slash => match text.get(next) {
                Some(b'*') => {
                    self.reading = Reading::BlockComment;
                    next.saturating_add(1)
                }
                Some(b'/') => {
                    self.reading = Reading::LineComment;
                    next.saturating_add(1)
                }
                _ => operator(text, at, lexemes),
            },
            ByteClass::Operator => operator(text, at, lexemes),
            ByteClass::Punctuation => {
                lexemes(Lexeme::Punctuation(byte));
                next
            }
        }
    }

    fn block_comment(&mut self, text: &[u8], slice: Range<usize>) -> usize {
        let Range { start: at, end } = slice;
        let closing_may_end_at = end.saturating_add(1).min(text.len());
        let rest = text.get(at..closing_may_end_at).unwrap_or_default();
        match rest.windows(2).position(|pair| pair == b"*/") {
            Some(start) => {
                self.reading = Reading::BetweenTokens;
                at.saturating_add(start).saturating_add(2)
            }
            None => end,
        }
    }

    fn line_comment(&mut self, text: &[u8], slice: Range<usize>) -> usize {
        let Range { start: at, end } = slice;
        let rest = text.get(at..end).unwrap_or_default();
        let closing = rest.iter().position(|&byte| byte == b' ' || byte == b'\n');
        if closing.is_some() || end >= text.len() {
            self.reading = Reading::BetweenTokens;
        }
        closing.map_or(end, |closing| at.saturating_add(closing))
    }

    fn number(
        &mut self,
        mut float: bool,
        text: &[u8],
        slice: Range<usize>,
        lexemes: &mut dyn FnMut(Lexeme<'_>),
    ) -> usize {
        let Range { start: mut at, end } = slice;
        while at < end
            && let Some(&byte) = text.get(at)
        {
            if byte.is_ascii_digit() || (byte == b'.' && !float) {
                float |= byte == b'.';
                self.text.push(byte);
                at = at.saturating_add(1);
                continue;
            }
            if matches!(byte, b'e' | b'E') && float {
                self.text.push(byte);
                match text.get(at.saturating_add(1)) {
                    None => {
                        self.finish_number(true, lexemes);
                        self.start_a_token(Reading::Name);
                        return at;
                    }
                    Some(&sign_or_digit @ (b'+' | b'-' | b'0'..=b'9')) => {
                        self.text.push(sign_or_digit);
                        at = at.saturating_add(2);
                        continue;
                    }
                    Some(_) => {
                        self.finish_number(true, lexemes);
                        self.reading = Reading::BetweenTokens;
                        return at.saturating_add(1);
                    }
                }
            }
            self.finish_number(float, lexemes);
            self.reading = Reading::BetweenTokens;
            return at;
        }
        self.reading = Reading::Number {
            float: float && at < text.len(),
        };
        at
    }

    fn finish_number(&self, float: bool, lexemes: &mut dyn FnMut(Lexeme<'_>)) {
        lexemes(if float {
            Lexeme::Float(float_value(&self.text))
        } else {
            Lexeme::Integer(integer_value(&self.text))
        });
    }

    fn string(
        &mut self,
        quote: u8,
        text: &[u8],
        slice: Range<usize>,
        lexemes: &mut dyn FnMut(Lexeme<'_>),
    ) -> usize {
        let Range { start: at, end } = slice;
        let escapes_end_by = end
            .saturating_add(BYTES_OF_A_UNICODE_ESCAPE)
            .min(text.len());
        let closing = (at..escapes_end_by).find(|&index| {
            text.get(index) == Some(&quote)
                && index
                    .checked_sub(1)
                    .and_then(|before| text.get(before))
                    .is_none_or(|&before| before != b'\\')
        });
        let Some(closing) = closing else {
            let part = text.get(at..escapes_end_by).unwrap_or_default();
            let decoded = decode_string_part(part, end.saturating_sub(at), &mut self.text);
            return at.saturating_add(decoded);
        };
        let part = text.get(at..closing).unwrap_or_default();
        decode_string_part(part, part.len(), &mut self.text);
        self.reading = Reading::BetweenTokens;
        lexemes(Lexeme::String(&self.text));
        closing.saturating_add(1)
    }

    fn name(
        &mut self,
        text: &[u8],
        slice: Range<usize>,
        lexemes: &mut dyn FnMut(Lexeme<'_>),
    ) -> usize {
        let Range { start: mut at, end } = slice;
        while at < end
            && let Some(&byte) = text.get(at)
        {
            if continues_a_name(byte) {
                self.text.push(byte);
                at = at.saturating_add(1);
                continue;
            }
            if byte == b'\\' {
                let after = at.saturating_add(1);
                match text.get(after) {
                    Some(b'u') => {
                        self.text.push(b'\\');
                        at = after.saturating_add(1);
                        continue;
                    }
                    Some(_) if after.saturating_add(1) == text.len() => at = text.len(),
                    _ => at = after,
                }
            }
            self.reading = Reading::BetweenTokens;
            lexemes(self.finished_name());
            return at;
        }
        at
    }

    fn finished_name(&self) -> Lexeme<'_> {
        match self.text.as_slice() {
            b"var" => Lexeme::Var,
            b"function" => Lexeme::Function,
            name => Keyword::named(name).map_or(Lexeme::Name(name), Lexeme::Keyword),
        }
    }
}

fn operator(text: &[u8], at: usize, lexemes: &mut dyn FnMut(Lexeme<'_>)) -> usize {
    let rest = text.get(at..).unwrap_or_default();
    let longest = OPERATORS
        .iter()
        .enumerate()
        .filter(|(_, text)| text.first() == rest.first() && rest.starts_with(text))
        .max_by_key(|(_, text)| text.len());
    let Some((index, text)) = longest else {
        return at.saturating_add(1);
    };
    if let Ok(index) = u8::try_from(index) {
        lexemes(Lexeme::Operator(Operator(index)));
    }
    at.saturating_add(text.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(pieces: &[&[u8]]) -> Vec<String> {
        let mut tokeniser = Tokeniser::new();
        let mut read = Vec::new();
        for piece in pieces {
            tokeniser.read(piece, 0..piece.len(), &mut |lexeme| {
                read.push(match lexeme {
                    Lexeme::Name(name) => format!("name {}", String::from_utf8_lossy(name)),
                    Lexeme::Var => "var".to_owned(),
                    Lexeme::Function => "function".to_owned(),
                    Lexeme::Keyword(keyword) => String::from_utf8_lossy(keyword.text()).into(),
                    Lexeme::String(text) => format!("string {}", String::from_utf8_lossy(text)),
                    Lexeme::Integer(value) => format!("integer {value}"),
                    Lexeme::Float(value) => format!("float {value}"),
                    Lexeme::Punctuation(byte) => char::from(byte).to_string(),
                    Lexeme::Operator(operator) => String::from_utf8_lossy(operator.text()).into(),
                });
            });
        }
        read
    }

    #[test]
    fn the_longest_operator_that_fits_is_the_one_read() {
        for operator in OPERATORS {
            let operator = String::from_utf8_lossy(operator);
            assert_eq!(
                texts(&[format!("a{operator}b ").as_bytes()]),
                ["name a", &operator, "name b"]
            );
        }
        assert_eq!(texts(&[b"a>>>==b "]), ["name a", ">>>=", "=", "name b"]);
    }

    #[test]
    fn a_line_comment_ends_at_a_space_and_a_block_comment_runs_to_its_close() {
        assert_eq!(
            texts(&[b"a;//one two;// x;/* x */b;/*/c*/d "]),
            [
                "name a", ";", "name two", ";", "name x", ";", "name b", ";", "name d"
            ]
        );
    }

    #[test]
    fn a_backslash_u_stays_in_a_name_and_another_escape_ends_it() {
        assert_eq!(
            texts(&[b"\\u0041bc q\\=4 "]),
            ["name \\0041bc", "name q", "=", "integer 4"]
        );
    }

    #[test]
    fn an_integer_never_takes_e_or_x_and_a_float_keeps_an_e_without_digits() {
        assert_eq!(
            texts(&[b"1e5 0x1F 1.5ex "]),
            [
                "integer 1",
                "name e5",
                "integer 0",
                "name x1F",
                "float 1.5",
                "name x"
            ]
        );
    }

    #[test]
    fn a_string_ends_only_at_a_quote_not_preceded_by_a_backslash_in_its_piece() {
        assert_eq!(texts(&[br#""x\\";b="y""#]), [r#"string x\";b="#, "name y"]);
        assert_eq!(texts(&[br#""ab\"#, br#""c""#]), [r"string ab\", "name c"]);
    }

    #[test]
    fn tokens_continue_across_pieces() {
        assert_eq!(
            texts(&[b"abc", b"def 12", b"34 "]),
            ["name abcdef", "integer 1234"]
        );
    }

    #[test]
    fn every_keyword_is_read_as_the_keyword_it_is() {
        for keyword in KEYWORDS_FROM_THE_SHORTEST {
            let mut read = Vec::new();
            let text = [keyword, b" "].concat();
            Tokeniser::new().read(&text, 0..text.len(), &mut |lexeme| {
                read.push(matches!(lexeme, Lexeme::Keyword(found) if found.text() == keyword));
            });
            assert_eq!(read, [true], "{}", String::from_utf8_lossy(keyword));
        }
    }

    #[test]
    fn keywords_are_matched_whole_and_case_sensitively() {
        assert_eq!(
            texts(&[b"VAR var Function function null "]),
            ["name VAR", "var", "name Function", "function", "null"]
        );
    }
}
