use std::fmt;

use regex_syntax::hir::{Hir, Look, Repetition};

use crate::posix_character_names::posix_character_named;
use crate::regular_expression_classes::{
    ByteClass, any_byte, class_hir, folded_literal, posix_class_named,
};

const CASELESS_PREFIX: &[u8] = b"(?i)";
const LARGEST_BOUND: u32 = 255;
pub const DEEPEST_NESTING: usize = 250;
const CLASSES_POSIX_DOES_NOT_NAME: [&[u8]; 2] = [b"ascii", b"word"];
const WORD_EDGES_WRITTEN_AS_CLASSES: [(&[u8], Look); 2] = [
    (b"[:<:]]", Look::WordStartAscii),
    (b"[:>:]]", Look::WordEndAscii),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MalformedPosixExpression {
    UnmatchedParenthesis,
    EmptySubexpression,
    NothingToRepeat,
    MalformedBound,
    UnterminatedBracket,
    RangeOutOfOrder,
    UnknownClass,
    TrailingBackslash,
    TooDeep,
}

impl fmt::Display for MalformedPosixExpression {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnmatchedParenthesis => "a parenthesis does not match",
            Self::EmptySubexpression => "a subexpression is empty",
            Self::NothingToRepeat => "a repetition follows nothing",
            Self::MalformedBound => "a repetition bound is malformed",
            Self::UnterminatedBracket => "a bracket expression is not closed",
            Self::RangeOutOfOrder => "a bracket range is out of order",
            Self::UnknownClass => "a character class name is unknown",
            Self::TrailingBackslash => "the expression ends in a backslash",
            Self::TooDeep => "parentheses nest too deep",
        })
    }
}

pub fn translate_posix(text: &[u8]) -> Result<Hir, MalformedPosixExpression> {
    let (caseless, text) = match text.strip_prefix(CASELESS_PREFIX) {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let mut parser = Parser {
        text,
        at: 0,
        caseless,
    };
    parser.alternation(0)
}

pub fn class_after_its_bracket(text: &[u8]) -> Option<(ByteClass, usize)> {
    if WORD_EDGES_WRITTEN_AS_CLASSES
        .iter()
        .any(|(written, _)| text.starts_with(written))
    {
        return None;
    }
    let mut parser = Parser {
        text,
        at: 0,
        caseless: false,
    };
    let class = parser.bracket().ok()?;
    Some((class, parser.at))
}

struct Parser<'t> {
    text: &'t [u8],
    at: usize,
    caseless: bool,
}

impl<'t> Parser<'t> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at = self.at.saturating_add(1);
        Some(byte)
    }

    fn alternation(&mut self, depth: usize) -> Result<Hir, MalformedPosixExpression> {
        let mut branches = vec![self.concatenation(depth)?];
        while self.peek() == Some(b'|') {
            self.at = self.at.saturating_add(1);
            branches.push(self.concatenation(depth)?);
        }
        Ok(Hir::alternation(branches))
    }

    fn concatenation(&mut self, depth: usize) -> Result<Hir, MalformedPosixExpression> {
        let mut items = Vec::new();
        while let Some(byte) = self.peek() {
            if byte == b'|' || (byte == b')' && depth > 0) {
                break;
            }
            let atom = self.atom(depth)?;
            items.extend(self.repeated_if_asked(atom, byte)?);
        }
        if items.is_empty() {
            return Err(MalformedPosixExpression::EmptySubexpression);
        }
        Ok(Hir::concat(items))
    }

    fn atom(&mut self, depth: usize) -> Result<Hir, MalformedPosixExpression> {
        if self.a_repetition_follows() {
            return Err(MalformedPosixExpression::NothingToRepeat);
        }
        let Some(byte) = self.next() else {
            return Err(MalformedPosixExpression::EmptySubexpression);
        };
        match byte {
            b'(' => self.group(depth.saturating_add(1)),
            b'[' => {
                for (written, edge) in WORD_EDGES_WRITTEN_AS_CLASSES {
                    if self.rest().starts_with(written) {
                        self.at = self.at.saturating_add(written.len());
                        return Ok(Hir::look(edge));
                    }
                }
                self.bracket().map(|class| class_hir(&class))
            }
            b'.' => Ok(any_byte()),
            b'^' => Ok(Hir::look(Look::Start)),
            b'$' => Ok(Hir::look(Look::End)),
            b'\\' => match self.next() {
                None => Err(MalformedPosixExpression::TrailingBackslash),
                Some(b'<') => Ok(Hir::look(Look::WordStartAscii)),
                Some(b'>') => Ok(Hir::look(Look::WordEndAscii)),
                Some(escaped) => Ok(folded_literal(escaped, self.caseless)),
            },
            literal => Ok(folded_literal(literal, self.caseless)),
        }
    }

    fn group(&mut self, depth: usize) -> Result<Hir, MalformedPosixExpression> {
        if depth > DEEPEST_NESTING {
            return Err(MalformedPosixExpression::TooDeep);
        }
        let inner = if self.peek() == Some(b')') {
            Hir::empty()
        } else {
            self.alternation(depth)?
        };
        if self.next() != Some(b')') {
            return Err(MalformedPosixExpression::UnmatchedParenthesis);
        }
        Ok(inner)
    }

    fn rest(&self) -> &[u8] {
        self.text.get(self.at..).unwrap_or_default()
    }

    fn a_repetition_follows(&self) -> bool {
        match self.rest() {
            [b'*' | b'+' | b'?', ..] => true,
            [b'{', digit, ..] => digit.is_ascii_digit(),
            _ => false,
        }
    }

    fn repeated_if_asked(
        &mut self,
        item: Hir,
        written_from: u8,
    ) -> Result<Option<Hir>, MalformedPosixExpression> {
        if !self.a_repetition_follows() {
            return Ok(Some(item));
        }
        if written_from == b'^' {
            return Err(MalformedPosixExpression::NothingToRepeat);
        }
        let (min, max) = match self.next() {
            Some(b'*') => (0, None),
            Some(b'+') => (1, None),
            Some(b'?') => (0, Some(1)),
            _ => self.bound()?,
        };
        if self.a_repetition_follows() {
            return Err(MalformedPosixExpression::NothingToRepeat);
        }
        if max == Some(0) {
            return Ok(None);
        }
        Ok(Some(Hir::repetition(Repetition {
            min,
            max,
            greedy: true,
            sub: Box::new(item),
        })))
    }

    fn number(&mut self) -> Result<u32, MalformedPosixExpression> {
        let mut value: u32 = 0;
        let mut digits = 0usize;
        while let Some(digit) = self.peek().filter(u8::is_ascii_digit) {
            value = value
                .saturating_mul(10)
                .saturating_add(u32::from(digit.saturating_sub(b'0')));
            digits = digits.saturating_add(1);
            self.at = self.at.saturating_add(1);
        }
        if digits == 0 || value > LARGEST_BOUND {
            return Err(MalformedPosixExpression::MalformedBound);
        }
        Ok(value)
    }

    fn bound(&mut self) -> Result<(u32, Option<u32>), MalformedPosixExpression> {
        let min = self.number()?;
        let max = if self.peek() == Some(b',') {
            self.at = self.at.saturating_add(1);
            if self.peek() == Some(b'}') {
                None
            } else {
                Some(self.number()?)
            }
        } else {
            Some(min)
        };
        if self.next() != Some(b'}') || max.is_some_and(|max| max < min) {
            return Err(MalformedPosixExpression::MalformedBound);
        }
        Ok((min, max))
    }

    fn bracket(&mut self) -> Result<ByteClass, MalformedPosixExpression> {
        let negated = self.peek() == Some(b'^');
        if negated {
            self.at = self.at.saturating_add(1);
        }
        let mut class = ByteClass::default();
        if let Some(first @ (b']' | b'-')) = self.peek() {
            self.at = self.at.saturating_add(1);
            class.insert(first);
        }
        loop {
            match self.rest() {
                [] => return Err(MalformedPosixExpression::UnterminatedBracket),
                [b']', ..] => break,
                [b'-', b']', ..] => {
                    self.at = self.at.saturating_add(1);
                    class.insert(b'-');
                }
                [b'-', ..] => return Err(MalformedPosixExpression::RangeOutOfOrder),
                [b'[', b':', ..] => {
                    let name = self.named(b':')?;
                    let set = posix_class_named(name)
                        .filter(|_| !CLASSES_POSIX_DOES_NOT_NAME.contains(&name))
                        .ok_or(MalformedPosixExpression::UnknownClass)?;
                    class.insert_all(&set);
                }
                [b'[', b'=', ..] => class.insert(self.named_character(b'=')?),
                [_, ..] => {
                    let low = self.range_edge()?;
                    match self.rest() {
                        [b'-', after, ..] if *after != b']' => {
                            self.at = self.at.saturating_add(1);
                            let high = self.range_edge()?;
                            insert_signed_range(&mut class, low, high)?;
                        }
                        _ => class.insert(low),
                    }
                }
            }
        }
        self.at = self.at.saturating_add(1);
        if self.caseless {
            class = class.case_folded();
        }
        if negated {
            class = class.complement();
        }
        Ok(class)
    }

    fn range_edge(&mut self) -> Result<u8, MalformedPosixExpression> {
        if self.rest().starts_with(b"[.") {
            return self.named_character(b'.');
        }
        self.next()
            .ok_or(MalformedPosixExpression::UnterminatedBracket)
    }

    fn named_character(&mut self, delimiter: u8) -> Result<u8, MalformedPosixExpression> {
        let name = self.named(delimiter)?;
        if delimiter == b'=' && matches!(name.first(), Some(b'-' | b']')) {
            return Err(MalformedPosixExpression::UnknownClass);
        }
        if let [only] = name {
            return Ok(*only);
        }
        posix_character_named(name).ok_or(MalformedPosixExpression::UnknownClass)
    }

    fn named(&mut self, delimiter: u8) -> Result<&'t [u8], MalformedPosixExpression> {
        let start = self.at.saturating_add(2);
        let text = self.text.get(start..).unwrap_or_default();
        let length = text
            .windows(2)
            .position(|pair| pair == [delimiter, b']'])
            .ok_or(MalformedPosixExpression::UnterminatedBracket)?;
        self.at = start.saturating_add(length).saturating_add(2);
        Ok(text.get(..length).unwrap_or_default())
    }
}

fn insert_signed_range(
    class: &mut ByteClass,
    low: u8,
    high: u8,
) -> Result<(), MalformedPosixExpression> {
    let (low, high) = (low.cast_signed(), high.cast_signed());
    if high < low {
        return Err(MalformedPosixExpression::RangeOutOfOrder);
    }
    for byte in low..=high {
        class.insert(byte.cast_unsigned());
    }
    Ok(())
}
