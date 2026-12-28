use std::fmt;

use crate::numbers::{scanned_number, scanned_range, scanned_wide_number, whole_number};
use debar_image::{ByteBeside, ByteSet, ContextTest, MaskedByte, Pattern, PatternElement, Side};

const BEFORE_A_WORD: &[u8] = b" -./_<@";
const AFTER_A_WORD: &[u8] = b"\n\r \"'-/=>_";
const LINE_FEED: u8 = b'\n';
const CARRIAGE_RETURN: u8 = b'\r';
const LARGEST_EXPANDED_GAP: u32 = 127;
const LARGEST_LONE_BYTE_DISTANCE: u32 = 32;
const DEEPEST_ALTERNATIVES: usize = 16;
const MOST_EXPANDED_ALTERNATIVES: usize = 4096;
const PREFILTERED_TARGETS: [u32; 4] = [0, 1, 4, 7];
const ELEMENTS_A_PREFILTER_NEEDS: usize = 2;
const SHORTEST_PART: usize = 2;
const SHORTEST_FIXED_RUN: usize = 2;
const LOW_NIBBLE: u8 = 0x0f;
const LONGEST_RUN_SEARCHED_BY: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MalformedBody {
    Empty,
    UnexpectedCharacter { at: usize },
    UnfinishedByte { at: usize },
    UnclosedGroup { at: usize },
    MalformedRange { at: usize },
    EmptyPart,
    PartTooShort,
    NoFixedPairInPart,
    PlainBodyTooShort { shortest: usize },
    MisplacedLoneByteDistance { at: usize },
    NestedTooDeep { at: usize },
    NegatedGenericAlternatives { at: usize },
    UnsupportedInsideAlternatives { at: usize },
    TooManyAlternatives { at: usize },
    NoPrefilterInPart,
}

impl fmt::Display for MalformedBody {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(formatter, "the body is empty"),
            Self::UnexpectedCharacter { at } => {
                write!(formatter, "the body has an unexpected character at {at}")
            }
            Self::UnfinishedByte { at } => write!(formatter, "the body ends inside a byte at {at}"),
            Self::UnclosedGroup { at } => {
                write!(formatter, "the group opened at {at} is not closed")
            }
            Self::MalformedRange { at } => write!(formatter, "the range at {at} is malformed"),
            Self::EmptyPart => write!(formatter, "a part of the body is empty"),
            Self::PartTooShort => {
                write!(formatter, "a part of the body is shorter than two elements")
            }
            Self::NoFixedPairInPart => {
                write!(
                    formatter,
                    "a part of the body has no two fixed bytes in a row"
                )
            }
            Self::PlainBodyTooShort { shortest } => {
                write!(
                    formatter,
                    "a body of plain bytes is shorter than {shortest} bytes"
                )
            }
            Self::MisplacedLoneByteDistance { at } => write!(
                formatter,
                "the distance at {at} is not beside a lone byte at the edge of its part, or exceeds 32"
            ),
            Self::NestedTooDeep { at } => {
                write!(
                    formatter,
                    "the alternatives at {at} are nested more than 16 deep"
                )
            }
            Self::NegatedGenericAlternatives { at } => write!(
                formatter,
                "the negated alternatives at {at} are not single bytes or strings of one length"
            ),
            Self::UnsupportedInsideAlternatives { at } => write!(
                formatter,
                "the alternatives at {at} hold a range, a long gap, a star or a class"
            ),
            Self::TooManyAlternatives { at } => write!(
                formatter,
                "the alternatives at {at} expand to more than {MOST_EXPANDED_ALTERNATIVES} strings"
            ),
            Self::NoPrefilterInPart => write!(
                formatter,
                "a part of the body does not begin with two elements a prefilter can be made from"
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadBody {
    pub pattern: Pattern,
    pub plain_bytes: bool,
    pub longest_part: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClassName {
    Boundary,
    LineBreak,
    NonAlphanumeric,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Byte(MaskedByte),
    Star,
    AnyBytes(u32),
    Gap {
        minimum: u32,
        maximum: Option<u32>,
    },
    LoneByteDistance {
        minimum: u32,
        maximum: u32,
        at: usize,
    },
    Choice {
        strings: Vec<Vec<MaskedByte>>,
        of_exact_bytes: bool,
    },
    NoneOf {
        width: u32,
        excluded: Vec<Vec<MaskedByte>>,
    },
    Class {
        name: ClassName,
        negated: bool,
    },
}

impl Token {
    const fn lone_byte_distance_at(&self) -> Option<usize> {
        match self {
            Self::LoneByteDistance { at, .. } => Some(*at),
            Self::Byte(_)
            | Self::Star
            | Self::AnyBytes(_)
            | Self::Gap { .. }
            | Self::Choice { .. }
            | Self::NoneOf { .. }
            | Self::Class { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShortestPlainBody {
    OfTwoBytes,
    OfThreeBytes,
}

impl ShortestPlainBody {
    const fn length(self) -> usize {
        match self {
            Self::OfTwoBytes => 2,
            Self::OfThreeBytes => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrittenWith {
    NoModifiers,
    ModifiersForLettersAsWritten,
    ModifiersForLettersInEitherCase,
}

pub fn read_body(
    text: &[u8],
    target: u32,
    shortest: ShortestPlainBody,
) -> Result<ReadBody, MalformedBody> {
    read_body_at_least(
        text,
        ByteWidth::Narrow,
        shortest,
        PREFILTERED_TARGETS.contains(&target),
        WrittenWith::NoModifiers,
    )
}

pub fn read_subsignature_body(
    text: &[u8],
    width: ByteWidth,
    target: u32,
    written_with: WrittenWith,
) -> Result<ReadBody, MalformedBody> {
    read_body_at_least(
        text,
        width,
        ShortestPlainBody::OfTwoBytes,
        PREFILTERED_TARGETS.contains(&target),
        written_with,
    )
}

pub fn read_type_recognition_body(text: &[u8]) -> Result<ReadBody, MalformedBody> {
    read_body_at_least(
        text,
        ByteWidth::Narrow,
        ShortestPlainBody::OfTwoBytes,
        false,
        WrittenWith::NoModifiers,
    )
}

fn read_body_at_least(
    text: &[u8],
    width: ByteWidth,
    shortest_plain_body: ShortestPlainBody,
    prefiltered: bool,
    written_with: WrittenWith,
) -> Result<ReadBody, MalformedBody> {
    let mut reader = Reader::over(text);
    let mut tokens = Vec::new();
    while reader.peek().is_some() {
        tokens.push(reader.token()?);
    }
    if tokens.is_empty() {
        return Err(MalformedBody::Empty);
    }
    let plain_bytes = text.iter().all(u8::is_ascii_hexdigit);
    let shortest = shortest_plain_body.length();
    if plain_bytes && tokens.len() < shortest {
        return Err(MalformedBody::PlainBodyTooShort { shortest });
    }
    let longest_part = longest_part_as_the_reference_counts(&tokens, ByteWidth::Narrow);
    let mut elements = Vec::new();
    for part in split_into_parts(with_its_any_bytes_written_out(tokens))? {
        let mut edges = PartWithItsEdges::of(part.tokens, width);
        validate_part(&edges.inner)?;
        if prefiltered && !a_prefilter_is_made_from(&edges.inner, written_with) {
            return Err(MalformedBody::NoPrefilterInPart);
        }
        hold_no_bytes_only_behind_the_run(&mut edges.inner, written_with);
        elements.extend(part.gap_before);
        elements.extend(edges.into_elements()?);
    }
    Ok(ReadBody {
        pattern: Pattern {
            before: None,
            elements,
            after: None,
        },
        plain_bytes,
        longest_part,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteWidth {
    Narrow,
    Wide,
}

pub fn longest_part_of_body(text: &[u8], width: ByteWidth) -> Result<u32, MalformedBody> {
    let mut reader = Reader::over(text);
    let mut tokens = Vec::new();
    while reader.peek().is_some() {
        tokens.push(reader.token()?);
    }
    Ok(longest_part_as_the_reference_counts(&tokens, width))
}

fn longest_part_as_the_reference_counts(tokens: &[Token], width: ByteWidth) -> u32 {
    let byte_length: u32 = match width {
        ByteWidth::Narrow => 1,
        ByteWidth::Wide => 2,
    };
    let widened = |length: u32| length.saturating_mul(byte_length);
    let mut longest: u32 = 0;
    let mut current: u32 = 0;
    let mut part_tokens: u32 = 0;
    let mut skip_next_byte = false;
    for token in tokens {
        let length = match token {
            Token::AnyBytes(count) => Some(*count),
            Token::Star | Token::Gap { .. } => None,
            Token::Byte(_) if skip_next_byte => {
                skip_next_byte = false;
                Some(0)
            }
            Token::Byte(_) => Some(byte_length),
            Token::Choice { strings, .. } => Some(widened(
                strings
                    .iter()
                    .map(|alternative| u32::try_from(alternative.len()).unwrap_or(u32::MAX))
                    .max()
                    .unwrap_or(0),
            )),
            Token::NoneOf { width, .. } => Some(widened(*width)),
            Token::Class { .. } => Some(0),
            Token::LoneByteDistance { .. } => {
                if part_tokens == 1 {
                    current = current.saturating_sub(byte_length);
                } else {
                    skip_next_byte = true;
                }
                Some(0)
            }
        };
        if let Some(length) = length {
            current = current.saturating_add(length);
            part_tokens = part_tokens.saturating_add(1);
            longest = longest.max(current);
        } else {
            current = 0;
            part_tokens = 0;
            skip_next_byte = false;
        }
    }
    longest
}

fn with_its_any_bytes_written_out(tokens: Vec<Token>) -> Vec<Token> {
    let mut written_out = Vec::with_capacity(tokens.len());
    for token in tokens {
        match token {
            Token::AnyBytes(count) => {
                written_out.extend((0..count).map(|_| Token::Byte(MaskedByte::ANY)));
            }
            other => written_out.push(other),
        }
    }
    written_out
}

struct Part {
    gap_before: Option<PatternElement>,
    tokens: Vec<Token>,
}

fn split_into_parts(tokens: Vec<Token>) -> Result<Vec<Part>, MalformedBody> {
    let mut parts = vec![Part {
        gap_before: None,
        tokens: Vec::new(),
    }];
    for token in tokens {
        let gap = match token {
            Token::Star => Some((0, None)),
            Token::Gap { minimum, maximum } => {
                Some((minimum, maximum.filter(|maximum| *maximum != 0)))
            }
            _ => None,
        };
        match (gap, token) {
            (Some((minimum, maximum)), _) => {
                parts.push(Part {
                    gap_before: Some(PatternElement::PartBreak { minimum, maximum }),
                    tokens: Vec::new(),
                });
            }
            (None, other) => {
                if let Some(part) = parts.last_mut() {
                    part.tokens.push(other);
                }
            }
        }
    }
    if parts.iter().any(|part| part.tokens.is_empty()) {
        return Err(MalformedBody::EmptyPart);
    }
    Ok(parts)
}

fn a_prefilter_is_made_from(part: &[Token], written_with: WrittenWith) -> bool {
    part.iter()
        .skip_while(|token| !a_prefilter_can_use(token, written_with))
        .take_while(|token| a_prefilter_can_use(token, written_with))
        .count()
        >= ELEMENTS_A_PREFILTER_NEEDS
}

fn a_prefilter_can_use(token: &Token, written_with: WrittenWith) -> bool {
    match token {
        Token::Byte(_) => true,
        Token::Choice { of_exact_bytes, .. } => {
            *of_exact_bytes && written_with == WrittenWith::NoModifiers
        }
        Token::NoneOf { width, .. } => *width == 1,
        Token::Class { .. }
        | Token::Star
        | Token::AnyBytes(_)
        | Token::Gap { .. }
        | Token::LoneByteDistance { .. } => false,
    }
}

fn validate_part(inner: &[Token]) -> Result<(), MalformedBody> {
    if let Some(at) = inner.iter().find_map(Token::lone_byte_distance_at) {
        return Err(MalformedBody::MisplacedLoneByteDistance { at });
    }
    if inner.len() < SHORTEST_PART {
        return Err(MalformedBody::PartTooShort);
    }
    let mut run = 0usize;
    let mut longest_run = 0usize;
    for token in inner {
        run = match token {
            Token::Byte(byte) if byte.is_exact() => run.saturating_add(1),
            _ => 0,
        };
        longest_run = longest_run.max(run);
    }
    if longest_run < SHORTEST_FIXED_RUN {
        return Err(MalformedBody::NoFixedPairInPart);
    }
    Ok(())
}

fn hold_no_bytes_only_behind_the_run(inner: &mut [Token], written_with: WrittenWith) {
    let run_at = start_of_the_run_searched_by(inner, written_with);
    for (index, token) in inner.iter_mut().enumerate() {
        if let Token::Choice { strings, .. } = token
            && (index < run_at || strings.iter().all(Vec::is_empty))
        {
            strings.retain(|string| !string.is_empty());
        }
    }
}

fn start_of_the_run_searched_by(inner: &[Token], written_with: WrittenWith) -> usize {
    let zeros_begin_it = written_with == WrittenWith::ModifiersForLettersInEitherCase;
    let fixed = |token: &Token| match token {
        Token::Byte(byte) if byte.is_exact() => Some(byte.value),
        _ => None,
    };
    let first: Vec<u8> = inner
        .iter()
        .take(LONGEST_RUN_SEARCHED_BY)
        .map_while(fixed)
        .collect();
    if first.len() == LONGEST_RUN_SEARCHED_BY.min(inner.len())
        && (zeros_begin_it || first.iter().any(|byte| *byte != 0))
    {
        return 0;
    }
    let mut longest = SHORTEST_FIXED_RUN;
    let mut last_longest = (0, false);
    let mut first_pair = None;
    for start in 0..inner.len() {
        let run: Vec<u8> = inner
            .iter()
            .skip(start)
            .take(LONGEST_RUN_SEARCHED_BY)
            .map_while(fixed)
            .collect();
        if run.len() < longest {
            continue;
        }
        let begins_with_zeros = !zeros_begin_it && run.starts_with(&[0; SHORTEST_FIXED_RUN]);
        if !begins_with_zeros {
            if run.len() == LONGEST_RUN_SEARCHED_BY {
                return start;
            }
            first_pair.get_or_insert(start);
        }
        longest = run.len();
        last_longest = (start, begins_with_zeros);
    }
    match (last_longest, first_pair) {
        ((_, true), Some(pair)) => pair,
        ((start, _), _) => start,
    }
}

struct PartWithItsEdges {
    byte_before: Option<ByteBeside>,
    preceded_by: Option<ContextTest>,
    inner: Vec<Token>,
    followed_by: Option<ContextTest>,
    byte_after: Option<ByteBeside>,
}

impl PartWithItsEdges {
    fn of(mut inner: Vec<Token>, width: ByteWidth) -> Self {
        let byte_before = match inner.as_slice() {
            [
                Token::Byte(byte),
                Token::LoneByteDistance {
                    minimum, maximum, ..
                },
                ..,
            ] => Some(ByteBeside {
                side: Side::Before,
                byte: *byte,
                nearest: *minimum,
                farthest: *maximum,
            }),
            _ => None,
        };
        if byte_before.is_some() {
            inner.drain(..2);
        }
        let byte_after = match inner.as_slice() {
            [
                ..,
                Token::LoneByteDistance {
                    minimum, maximum, ..
                },
                Token::Byte(byte),
            ] => Some(ByteBeside {
                side: Side::After,
                byte: *byte,
                nearest: *minimum,
                farthest: *maximum,
            }),
            _ => None,
        };
        if byte_after.is_some() {
            inner.truncate(inner.len().saturating_sub(2));
        }
        let followed_by = match inner.last() {
            Some(Token::Class { name, negated }) => {
                Some(edge_test(*name, *negated, Edge::After, width))
            }
            _ => None,
        };
        if followed_by.is_some() {
            inner.pop();
        }
        let preceded_by = match inner.first() {
            Some(Token::Class {
                name,
                negated: false,
            }) => Some(edge_test(*name, false, Edge::Before, width)),
            _ => None,
        };
        if preceded_by.is_some() {
            inner.remove(0);
        }
        Self {
            byte_before,
            preceded_by,
            inner,
            followed_by,
            byte_after,
        }
    }

    fn into_elements(self) -> Result<Vec<PatternElement>, MalformedBody> {
        let mut elements = Vec::with_capacity(self.inner.len().saturating_add(6));
        elements.extend(tested(self.byte_before));
        elements.extend(self.preceded_by.map(PatternElement::PrecededBy));
        for token in self.inner {
            elements.push(match token {
                Token::Class { name, negated } => {
                    elements.extend(middle_class(name, negated));
                    continue;
                }
                Token::Byte(byte) => PatternElement::Byte(byte),
                Token::Choice { strings, .. } => PatternElement::Choice(strings),
                Token::NoneOf { width, excluded } => PatternElement::NoneOf { width, excluded },
                Token::LoneByteDistance { at, .. } => {
                    return Err(MalformedBody::MisplacedLoneByteDistance { at });
                }
                Token::Gap { .. } | Token::AnyBytes(_) | Token::Star => {
                    return Err(MalformedBody::EmptyPart);
                }
            });
        }
        elements.extend(self.followed_by.map(PatternElement::FollowedBy));
        elements.extend(tested(self.byte_after));
        Ok(elements)
    }
}

fn tested(beside: Option<ByteBeside>) -> Option<PatternElement> {
    beside
        .filter(|beside| beside.byte.mask & LOW_NIBBLE != 0)
        .map(PatternElement::ByteBeside)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Edge {
    Before,
    After,
}

fn edge_test(name: ClassName, negated: bool, edge: Edge, width: ByteWidth) -> ContextTest {
    if (name, width) == (ClassName::NonAlphanumeric, ByteWidth::Wide) {
        return ContextTest {
            sequences: vec![vec![alphanumeric(), ByteSet::of([0])]],
            negated: !negated,
            satisfied_at_object_edge: !negated,
            seen_where_the_object_ends_inside_it: edge == Edge::After,
        };
    }
    let sequences = match (name, edge) {
        (ClassName::Boundary, Edge::Before) => {
            vec![vec![ByteSet::of(BEFORE_A_WORD.iter().copied())]]
        }
        (ClassName::Boundary, Edge::After) => vec![vec![ByteSet::of(AFTER_A_WORD.iter().copied())]],
        (ClassName::LineBreak, Edge::Before) => vec![vec![ByteSet::of([LINE_FEED])]],
        (ClassName::LineBreak, Edge::After) => vec![
            vec![ByteSet::of([LINE_FEED])],
            vec![ByteSet::of([CARRIAGE_RETURN]), ByteSet::of([LINE_FEED])],
        ],
        (ClassName::NonAlphanumeric, _) => vec![vec![non_alphanumeric()]],
    };
    ContextTest {
        sequences,
        negated,
        satisfied_at_object_edge: !negated,
        seen_where_the_object_ends_inside_it: false,
    }
}

fn any_byte() -> ByteSet {
    ByteSet::of(0..=u8::MAX)
}

fn alphanumeric() -> ByteSet {
    ByteSet::of((0..=u8::MAX).filter(u8::is_ascii_alphanumeric))
}

fn non_alphanumeric() -> ByteSet {
    ByteSet::of((0..=u8::MAX).filter(|byte| !byte.is_ascii_alphanumeric()))
}

fn middle_class(name: ClassName, negated: bool) -> Vec<PatternElement> {
    let set = match name {
        ClassName::Boundary => ByteSet::of(BEFORE_A_WORD.iter().chain(AFTER_A_WORD).copied()),
        ClassName::LineBreak if negated => {
            return vec![
                PatternElement::FollowedBy(edge_test(
                    name,
                    negated,
                    Edge::After,
                    ByteWidth::Narrow,
                )),
                PatternElement::OneOf(any_byte()),
            ];
        }
        ClassName::LineBreak => {
            return vec![PatternElement::Choice(vec![
                vec![MaskedByte::exactly(LINE_FEED)],
                vec![
                    MaskedByte::exactly(CARRIAGE_RETURN),
                    MaskedByte::exactly(LINE_FEED),
                ],
            ])];
        }
        ClassName::NonAlphanumeric => non_alphanumeric(),
    };
    vec![PatternElement::OneOf(if negated {
        ByteSet::of((0..=u8::MAX).filter(|byte| !set.contains(*byte)))
    } else {
        set
    })]
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Branch {
    Byte(MaskedByte),
    Group(Vec<Vec<Branch>>),
}

struct Reader<'t> {
    text: &'t [u8],
    at: usize,
    past_a_gap_not_expanded: bool,
}

impl<'t> Reader<'t> {
    const fn over(text: &'t [u8]) -> Self {
        Self {
            text,
            at: 0,
            past_a_gap_not_expanded: false,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn advance(&mut self) {
        self.at = self.at.saturating_add(1);
    }

    fn unexpected(&self) -> MalformedBody {
        if self.peek().is_some() {
            MalformedBody::UnexpectedCharacter { at: self.at }
        } else {
            MalformedBody::UnfinishedByte { at: self.at }
        }
    }

    fn token(&mut self) -> Result<Token, MalformedBody> {
        let started = self.at;
        match self.peek() {
            Some(b'*') => {
                self.advance();
                Ok(Token::Star)
            }
            Some(b'{') => self.gap(),
            Some(b'[') => {
                let (minimum, maximum) = self.lone_byte_distance()?;
                match maximum {
                    maximum if minimum <= maximum && maximum <= LARGEST_LONE_BYTE_DISTANCE => {
                        Ok(Token::LoneByteDistance {
                            minimum,
                            maximum,
                            at: started,
                        })
                    }
                    _ => Err(MalformedBody::MisplacedLoneByteDistance { at: started }),
                }
            }
            Some(b'!') => {
                self.advance();
                if self.peek() != Some(b'(') {
                    return Err(self.unexpected());
                }
                self.group(true, started)
            }
            Some(b'(') => self.group(false, started),
            Some(_) => self.masked_byte().map(Token::Byte),
            None => Err(self.unexpected()),
        }
    }

    fn group(&mut self, negated: bool, started: usize) -> Result<Token, MalformedBody> {
        self.advance();
        if let Some(name) = self.class_name() {
            return Ok(Token::Class { name, negated });
        }
        let branches = self.branches(started, 1)?;
        if matches!(branches.as_slice(), [only] if only.is_empty()) {
            return Err(MalformedBody::Empty);
        }
        let has_nested = branches
            .iter()
            .flatten()
            .any(|branch| matches!(branch, Branch::Group(_)));
        let strings = expand(&branches, started)?;
        if !negated {
            return Ok(Token::Choice {
                strings,
                of_exact_bytes: branches.iter().all(
                    |branch| matches!(branch.as_slice(), [Branch::Byte(byte)] if byte.is_exact()),
                ),
            });
        }
        let width = strings.first().map_or(0, Vec::len);
        let generic = has_nested
            || width == 0
            || strings.iter().any(|string| string.len() != width)
            || strings.iter().flatten().any(|byte| !byte.is_exact());
        if generic {
            return Err(MalformedBody::NegatedGenericAlternatives { at: started });
        }
        Ok(Token::NoneOf {
            width: u32::try_from(width)
                .map_err(|_| MalformedBody::MalformedRange { at: started })?,
            excluded: strings,
        })
    }

    fn branches(
        &mut self,
        started: usize,
        depth: usize,
    ) -> Result<Vec<Vec<Branch>>, MalformedBody> {
        if depth > DEEPEST_ALTERNATIVES {
            return Err(MalformedBody::NestedTooDeep { at: started });
        }
        let mut branches: Vec<Vec<Branch>> = vec![Vec::new()];
        loop {
            match self.peek() {
                Some(b'|') => {
                    self.advance();
                    branches.push(Vec::new());
                }
                Some(b')') => {
                    self.advance();
                    return Ok(branches);
                }
                Some(b'(') => {
                    let nested_at = self.at;
                    self.advance();
                    if self.class_name().is_some() {
                        return Err(MalformedBody::UnsupportedInsideAlternatives { at: nested_at });
                    }
                    let nested = self.branches(nested_at, depth.saturating_add(1))?;
                    if let Some(current) = branches.last_mut() {
                        current.push(Branch::Group(nested));
                    }
                }
                Some(b'{') => {
                    let gap_at = self.at;
                    let Token::AnyBytes(count) = self.gap()? else {
                        return Err(MalformedBody::UnsupportedInsideAlternatives { at: gap_at });
                    };
                    if let Some(current) = branches.last_mut() {
                        current.extend((0..count).map(|_| Branch::Byte(MaskedByte::ANY)));
                    }
                }
                Some(b'*' | b'[' | b'!') => {
                    return Err(MalformedBody::UnsupportedInsideAlternatives { at: self.at });
                }
                Some(_) => {
                    let byte = self.masked_byte()?;
                    if let Some(current) = branches.last_mut() {
                        current.push(Branch::Byte(byte));
                    }
                }
                None => return Err(MalformedBody::UnclosedGroup { at: started }),
            }
        }
    }

    fn class_name(&mut self) -> Option<ClassName> {
        let name = match self.text.get(self.at..self.at.checked_add(2)?)? {
            b"B)" => ClassName::Boundary,
            b"L)" => ClassName::LineBreak,
            b"W)" => ClassName::NonAlphanumeric,
            _ => return None,
        };
        self.advance();
        self.advance();
        Some(name)
    }

    fn between_brackets(&mut self, closing: u8) -> Result<&'t [u8], MalformedBody> {
        let started = self.at;
        self.advance();
        let from = self.at;
        while self.peek().is_some_and(|byte| byte != closing) {
            self.advance();
        }
        if self.peek().is_none() {
            return Err(MalformedBody::UnclosedGroup { at: started });
        }
        let to = self.at;
        self.advance();
        Ok(self.text.get(from..to).unwrap_or_default())
    }

    fn gap(&mut self) -> Result<Token, MalformedBody> {
        let at = self.at;
        let expandable = !self.past_a_gap_not_expanded;
        let text = self.between_brackets(b'}')?;
        if expandable && let Some(length) = expanded_gap(text) {
            return Ok(Token::AnyBytes(length));
        }
        let (minimum, maximum) = gap_from(text).ok_or(MalformedBody::MalformedRange { at })?;
        self.past_a_gap_not_expanded = true;
        Ok(Token::Gap { minimum, maximum })
    }

    fn lone_byte_distance(&mut self) -> Result<(u32, u32), MalformedBody> {
        let at = self.at;
        let text = self.between_brackets(b']')?;
        scanned_range(text)
            .or_else(|| scanned_number(text).map(|(distance, _)| (distance, distance)))
            .ok_or(MalformedBody::MalformedRange { at })
    }

    fn masked_byte(&mut self) -> Result<MaskedByte, MalformedBody> {
        let at = self.at;
        let high = self.peek().ok_or(MalformedBody::UnfinishedByte { at })?;
        self.advance();
        let low = self.peek().ok_or(MalformedBody::UnfinishedByte { at })?;
        self.advance();
        Ok(match (nibble(high), nibble(low)) {
            (Some(Nibble::Any), Some(Nibble::Any)) => MaskedByte::ANY,
            (Some(Nibble::Known(high)), Some(Nibble::Known(low))) => {
                MaskedByte::exactly(high << 4 | low)
            }
            (Some(Nibble::Known(high)), Some(Nibble::Any)) => MaskedByte {
                value: high << 4,
                mask: 0xf0,
            },
            (Some(Nibble::Any), Some(Nibble::Known(low))) => MaskedByte {
                value: low,
                mask: 0x0f,
            },
            _ => return Err(MalformedBody::UnexpectedCharacter { at }),
        })
    }
}

fn expand(branches: &[Vec<Branch>], at: usize) -> Result<Vec<Vec<MaskedByte>>, MalformedBody> {
    let mut strings = Vec::new();
    for branch in branches {
        let mut partial: Vec<Vec<MaskedByte>> = vec![Vec::new()];
        for item in branch {
            match item {
                Branch::Byte(byte) => {
                    for string in &mut partial {
                        string.push(*byte);
                    }
                }
                Branch::Group(nested) => {
                    let options = expand(nested, at)?;
                    let grown_count = partial.len().saturating_mul(options.len());
                    if grown_count > MOST_EXPANDED_ALTERNATIVES {
                        return Err(MalformedBody::TooManyAlternatives { at });
                    }
                    let mut grown = Vec::with_capacity(grown_count);
                    for prefix in &partial {
                        for option in &options {
                            let mut string = prefix.clone();
                            string.extend_from_slice(option);
                            grown.push(string);
                        }
                    }
                    partial = grown;
                }
            }
        }
        strings.extend(partial);
        if strings.len() > MOST_EXPANDED_ALTERNATIVES {
            return Err(MalformedBody::TooManyAlternatives { at });
        }
    }
    Ok(strings)
}

enum Nibble {
    Known(u8),
    Any,
}

fn nibble(character: u8) -> Option<Nibble> {
    if character == b'?' {
        return Some(Nibble::Any);
    }
    char::from(character)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
        .map(Nibble::Known)
}

fn expanded_gap(text: &[u8]) -> Option<u32> {
    let (length, after) = scanned_wide_number(text)?;
    let length = u32::try_from(length).ok()?;
    (after.is_empty() && (1..=LARGEST_EXPANDED_GAP).contains(&length)).then_some(length)
}

fn gap_from(text: &[u8]) -> Option<(u32, Option<u32>)> {
    let length =
        |digits: &[u8]| whole_number(digits).filter(|length| i32::try_from(*length).is_ok());
    let Some(hyphen) = text.iter().position(|byte| *byte == b'-') else {
        let exact = length(text)?;
        return Some((exact, Some(exact)));
    };
    let lowest = text.get(..hyphen)?;
    let after = text.get(hyphen..)?;
    let hyphens = after.iter().take_while(|byte| **byte == b'-').count();
    let highest = after.get(hyphens..)?;
    let highest = highest
        .iter()
        .rposition(|byte| *byte != b'-')
        .and_then(|last| highest.get(..=last))
        .unwrap_or_default();
    let highest = if highest.is_empty() {
        None
    } else {
        Some(length(highest)?)
    };
    Some((length(lowest)?, highest))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn gaps(body: &str) -> Option<Vec<(u32, Option<u32>)>> {
        let mut reader = Reader::over(body.as_bytes());
        let mut gaps = Vec::new();
        while reader.peek().is_some() {
            match reader.token().ok()? {
                Token::AnyBytes(count) => gaps.push((count, Some(count))),
                Token::Gap { minimum, maximum } => gaps.push((minimum, maximum)),
                _ => {}
            }
        }
        Some(gaps)
    }

    #[test]
    fn a_gap_is_one_length_or_two_around_hyphens_and_none_reaches_31_bits() {
        for (gap, read) in [
            ("{6}", Some((6, Some(6)))),
            ("{006}", Some((6, Some(6)))),
            ("{6-9}", Some((6, Some(9)))),
            ("{6--9}", Some((6, Some(9)))),
            ("{6-9--}", Some((6, Some(9)))),
            ("{-9}", Some((0, Some(9)))),
            ("{--9-}", Some((0, Some(9)))),
            ("{6-}", Some((6, None))),
            ("{6--}", Some((6, None))),
            ("{2147483647}", Some((2_147_483_647, Some(2_147_483_647)))),
            ("{-2147483647}", Some((0, Some(2_147_483_647)))),
            ("{4294967302}", Some((6, Some(6)))),
            ("{6-4294967305}", Some((6, Some(9)))),
            ("{2147483648}", None),
            ("{-2147483648}", None),
            ("{2147483648-}", None),
            ("{6-7-9}", None),
            ("{6-9x}", None),
            ("{6x}", None),
            ("{ 6-9}", None),
            ("{6-+9}", None),
        ] {
            assert_eq!(gaps(gap), read.map(|gap| vec![gap]), "{gap}");
        }
    }

    #[test]
    fn a_gap_of_1_to_127_may_carry_a_sign_or_spaces_until_a_longer_gap_comes() {
        for signed in ["{+1}", "{ 1}", "{+127}", "{  127}"] {
            assert!(gaps(signed).is_some(), "{signed}");
            assert!(gaps(&format!("{{5}}{signed}")).is_some(), "{signed}");
            for longer in ["{5-7}", "{128}", "{0}", "{5-}"] {
                assert_eq!(gaps(&format!("{longer}{signed}")), None, "{longer}{signed}");
                assert!(gaps(&format!("{signed}{longer}")).is_some(), "{signed}");
            }
        }
        for signed in ["{+0}", "{+128}", "{ 128}"] {
            assert_eq!(gaps(signed), None, "{signed}");
        }
        assert_eq!(
            gaps("{5-7}{6}").unwrap(),
            [(5, Some(7)), (6, Some(6))],
            "a plain number stays a gap after a range"
        );
    }

    fn may_hold_no_bytes(body: &str, written_with: WrittenWith) -> Vec<bool> {
        let read =
            read_subsignature_body(body.as_bytes(), ByteWidth::Narrow, u32::MAX, written_with)
                .unwrap();
        read.pattern
            .elements
            .iter()
            .filter_map(|element| match element {
                PatternElement::Choice(strings) => Some(strings.iter().any(Vec::is_empty)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn alternatives_may_hold_no_bytes_only_behind_the_run_a_part_is_found_by() {
        let (kept, asked) = (true, false);
        for (body, as_written, in_either_case) in [
            ("616263(|)6465", vec![asked], vec![asked]),
            ("616263(())6465", vec![asked], vec![asked]),
            ("616263(||)6465", vec![asked], vec![asked]),
            ("616263((|))6465", vec![asked], vec![asked]),
            (
                "6162(63|)6465(66|)0000",
                vec![kept, kept],
                vec![asked, asked],
            ),
            ("000061(62|)636465", vec![kept], vec![kept]),
            (
                "6162(63|)646566(67|)68696a",
                vec![asked, kept],
                vec![asked, kept],
            ),
            ("616263(64|)65", vec![kept], vec![kept]),
            ("6162(63|)646566", vec![asked], vec![asked]),
            ("6162(63|)6465", vec![asked], vec![asked]),
            ("6162(63|)64", vec![kept], vec![kept]),
            ("6162(63|)6465(66|)67", vec![asked, kept], vec![asked, kept]),
            ("6162??(63|)64(65|)6667", vec![asked; 2], vec![asked; 2]),
            ("61(6263|)6465", vec![asked], vec![asked]),
            (
                "616263(64|)*6162(63|)646566",
                vec![kept, asked],
                vec![kept, asked],
            ),
            ("61[1-2]6263(64|)6566", vec![asked], vec![asked]),
            ("000061(62|)63", vec![kept], vec![kept]),
            ("000000(62|)6364", vec![kept], vec![kept]),
            ("000000(62|)636465", vec![asked], vec![kept]),
            ("6162(63|)000064", vec![kept], vec![asked]),
            ("6162(63|)0000", vec![kept], vec![asked]),
            ("0000(63|)6162(64|)65", vec![asked, kept], vec![asked, kept]),
            (
                "6162(63|)00000061(64|)",
                vec![kept, kept],
                vec![asked, kept],
            ),
        ] {
            assert_eq!(
                may_hold_no_bytes(body, WrittenWith::NoModifiers),
                as_written,
                "{body}"
            );
            assert_eq!(
                may_hold_no_bytes(body, WrittenWith::ModifiersForLettersInEitherCase),
                in_either_case,
                "{body}::i"
            );
        }
    }
}
