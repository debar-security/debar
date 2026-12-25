use std::fmt;

use debar_image::{UrlList, UrlPattern, UrlRule, UrlVerdict};

use crate::ignore_list::hex_value;
use crate::numbers::{outside_the_functionality_level, whole_number};
use crate::posix_expression_syntax::{MalformedPosixExpression, translate_posix};

const COMMENT_MARK: u8 = b'#';
const FIELD_SEPARATOR: u8 = b':';
const LEVEL_SEPARATOR: u8 = b'-';
const PATTERN_END: u8 = b'/';
const LONGEST_LINE: usize = 8_188;
const OPTIONAL_PATH_TAIL: &[u8] = b"([/?].*)?/";
const PATH_TAIL: &[u8] = b"([/?].*)/";
const SHORTEST_SUFFIX: usize = 2;
const LARGEST_EXPANDED_CLASS: usize = 16;
const ALLOWED_DIGEST_TYPE: u8 = b'W';
const FULL_DIGEST_TYPE: u8 = b'F';
const DIGEST_PREFIX_TYPE: u8 = b'P';

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UrlFile {
    Monitored,
    Allowed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MalformedUrlLine {
    NoSeparator,
    TooLong,
    KindNotAccepted(u8),
    Expression(MalformedPosixExpression),
    PatternTooShort,
    NoTextToLookUp,
    DigestType(u8),
    DigestNotHexadecimal,
}

impl fmt::Display for MalformedUrlLine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSeparator => formatter.write_str("the line has no ':'"),
            Self::TooLong => write!(formatter, "the line is longer than {LONGEST_LINE} bytes"),
            Self::KindNotAccepted(kind) => write!(
                formatter,
                "the line kind {:?} is not accepted in this file",
                char::from(*kind)
            ),
            Self::Expression(reason) => write!(formatter, "the regular expression: {reason}"),
            Self::PatternTooShort => formatter
                .write_str("the pattern leaves less than two bytes of fixed text at its end"),
            Self::NoTextToLookUp => {
                formatter.write_str("the pattern starts with no text to look up")
            }
            Self::DigestType(kind) => {
                write!(
                    formatter,
                    "the digest type {:?} is unknown",
                    char::from(*kind)
                )
            }
            Self::DigestNotHexadecimal => {
                formatter.write_str("the digest is empty, of odd length or not hexadecimal")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadUrlLine {
    Comment,
    OutsideFunctionalityLevel,
    Rule(UrlRule),
}

pub fn read_line(
    file: UrlFile,
    line_without_ending: &[u8],
) -> Result<ReadUrlLine, MalformedUrlLine> {
    if line_without_ending.is_empty() || line_without_ending.first() == Some(&COMMENT_MARK) {
        return Ok(ReadUrlLine::Comment);
    }
    let Some(line) = within_functionality_level(line_without_ending) else {
        return Ok(ReadUrlLine::OutsideFunctionalityLevel);
    };
    let separator = line
        .iter()
        .position(|byte| *byte == FIELD_SEPARATOR)
        .ok_or(MalformedUrlLine::NoSeparator)?;
    if line.len() > LONGEST_LINE {
        return Err(MalformedUrlLine::TooLong);
    }
    let kind = line.first().copied().unwrap_or_default();
    let field = line.get(separator.saturating_add(1)..).unwrap_or_default();
    let mut pattern = field.to_vec();
    pattern.push(PATTERN_END);
    let list = match file {
        UrlFile::Monitored => UrlList::Monitored,
        UrlFile::Allowed => UrlList::Allowed,
    };
    let rule = match (file, kind) {
        (UrlFile::Monitored, b'R') | (UrlFile::Allowed, b'X' | b'Y') => {
            expression_rule(list, pattern)?
        }
        (UrlFile::Monitored, b'H') | (UrlFile::Allowed, b'M') => {
            if pattern.len() < SHORTEST_SUFFIX {
                return Err(MalformedUrlLine::PatternTooShort);
            }
            UrlRule {
                list,
                pattern: UrlPattern::Host(pattern),
                never_matches: false,
            }
        }
        (_, b'S') => {
            let verdict_byte = line.get(1).copied().unwrap_or(FIELD_SEPARATOR);
            digest_rule(file, list, verdict_byte, field)?
        }
        (_, other) => return Err(MalformedUrlLine::KindNotAccepted(other)),
    };
    Ok(ReadUrlLine::Rule(rule))
}

fn within_functionality_level(line: &[u8]) -> Option<&[u8]> {
    let Some(last) = line.iter().rposition(|byte| *byte == FIELD_SEPARATOR) else {
        return Some(line);
    };
    let level = line.get(last.saturating_add(1)..).unwrap_or_default();
    let Some(dash) = level.iter().position(|byte| *byte == LEVEL_SEPARATOR) else {
        return Some(line);
    };
    let lowest = level.get(..dash).unwrap_or_default();
    let highest = level.get(dash.saturating_add(1)..).unwrap_or_default();
    let (Some(lowest), Some(highest)) = (
        whole_number(lowest),
        whole_number(highest).map(|number| if highest.is_empty() { u32::MAX } else { number }),
    ) else {
        return Some(line);
    };
    if outside_the_functionality_level(Some(lowest), Some(highest)) {
        return None;
    }
    line.get(..last)
}

fn expression_rule(list: UrlList, mut pattern: Vec<u8>) -> Result<UrlRule, MalformedUrlLine> {
    for tail in [OPTIONAL_PATH_TAIL, PATH_TAIL] {
        if pattern.len() > tail.len() && pattern.ends_with(tail) {
            pattern.truncate(pattern.len().saturating_sub(tail.len()));
            pattern.push(PATTERN_END);
        }
    }
    let expression = translate_posix(&pattern).map_err(MalformedUrlLine::Expression)?;
    let tails = fixed_tails(&pattern).ok_or(MalformedUrlLine::NoTextToLookUp)?;
    if tails
        .shortest
        .is_some_and(|length| length < SHORTEST_SUFFIX)
    {
        return Err(MalformedUrlLine::PatternTooShort);
    }
    let never_matches = !tails.some_an_address_can_hold;
    Ok(UrlRule {
        list,
        pattern: UrlPattern::Expression {
            text: pattern,
            expression,
        },
        never_matches,
    })
}

#[derive(Clone, Copy)]
struct TailSummary {
    shortest: Option<usize>,
    some_an_address_can_hold: bool,
}

impl TailSummary {
    const NONE: Self = Self {
        shortest: None,
        some_an_address_can_hold: false,
    };
    const EMPTY_TAIL: Self = Self {
        shortest: Some(0),
        some_an_address_can_hold: true,
    };

    fn extended_by_one_of(self, members: &[u8]) -> Self {
        Self {
            shortest: if members.is_empty() {
                None
            } else {
                self.shortest.map(|length| length.saturating_add(1))
            },
            some_an_address_can_hold: self.some_an_address_can_hold
                && members.iter().any(|member| !is_brace(*member)),
        }
    }

    fn extended_by_a_byte_no_address_holds(self) -> Self {
        Self {
            shortest: self.shortest.map(|length| length.saturating_add(1)),
            some_an_address_can_hold: false,
        }
    }

    fn extended_by_each_of(self, continuations: Self) -> Self {
        Self {
            shortest: self
                .shortest
                .zip(continuations.shortest)
                .map(|(before, after)| before.saturating_add(after)),
            some_an_address_can_hold: self.some_an_address_can_hold
                && continuations.some_an_address_can_hold,
        }
    }

    fn or_any_of(self, other: Self) -> Self {
        Self {
            shortest: match (self.shortest, other.shortest) {
                (Some(left), Some(right)) => Some(left.min(right)),
                (left, right) => left.or(right),
            },
            some_an_address_can_hold: self.some_an_address_can_hold
                || other.some_an_address_can_hold,
        }
    }
}

fn is_brace(byte: u8) -> bool {
    matches!(byte, b'{' | b'}')
}

enum Token {
    Fixed(u8),
    NeverInAnAddress,
    Class(Vec<u8>),
    Group(Vec<Vec<Token>>),
    Stop,
}

const DEEPEST_GROUP: usize = 32;
const END_OF_TEXT: u8 = b'$';

fn fixed_tails(pattern: &[u8]) -> Option<TailSummary> {
    let body = pattern.strip_prefix(b"(?i)").unwrap_or(pattern);
    let mut position = 0;
    let branches = branches_of(body, &mut position, 0)?;
    let collected = tails_of_branches(&branches, 0);
    let all = collected.ended.or_any_of(collected.open);
    Some(TailSummary {
        some_an_address_can_hold: all.some_an_address_can_hold
            && body.get(position) != Some(&END_OF_TEXT),
        ..all
    })
}

#[derive(Clone, Copy)]
struct CollectedTails {
    open: TailSummary,
    ended: TailSummary,
}

impl CollectedTails {
    fn all_ended(self) -> Self {
        Self {
            open: TailSummary::NONE,
            ended: self.ended.or_any_of(self.open),
        }
    }
}

fn tails_of_branches(branches: &[Vec<Token>], depth: usize) -> CollectedTails {
    let none = CollectedTails {
        open: TailSummary::NONE,
        ended: TailSummary::NONE,
    };
    branches.iter().fold(none, |sum, branch| {
        let of_branch = branch_tails(branch, depth);
        CollectedTails {
            open: sum.open.or_any_of(of_branch.open),
            ended: sum.ended.or_any_of(of_branch.ended),
        }
    })
}

fn branch_tails(tokens: &[Token], depth: usize) -> CollectedTails {
    let mut collected = CollectedTails {
        open: TailSummary::EMPTY_TAIL,
        ended: TailSummary::NONE,
    };
    for token in tokens.iter().rev() {
        match token {
            Token::Fixed(byte) => collected.open = collected.open.extended_by_one_of(&[*byte]),
            Token::NeverInAnAddress => {
                collected.open = collected.open.extended_by_a_byte_no_address_holds();
            }
            Token::Class(members) if members.len() <= LARGEST_EXPANDED_CLASS => {
                collected.open = collected.open.extended_by_one_of(members);
            }
            Token::Group(branches) if depth < DEEPEST_GROUP => {
                let inner = tails_of_branches(branches, depth.saturating_add(1));
                collected = CollectedTails {
                    open: collected.open.extended_by_each_of(inner.open),
                    ended: collected
                        .ended
                        .or_any_of(collected.open.extended_by_each_of(inner.ended)),
                };
            }
            Token::Class(_) | Token::Group(_) | Token::Stop => return collected.all_ended(),
        }
    }
    collected
}

fn branches_of(text: &[u8], position: &mut usize, depth: usize) -> Option<Vec<Vec<Token>>> {
    let mut branches = Vec::new();
    let mut tokens = Vec::new();
    let mut a_named_class_was_cut_short = false;
    while let Some(byte) = text.get(*position) {
        if matches!(*byte, b')' | END_OF_TEXT) {
            break;
        }
        *position = position.saturating_add(1);
        match byte {
            b'\\' => {
                if let Some(escaped) = text.get(*position) {
                    tokens.push(match escaped {
                        b'<' | b'>' => Token::NeverInAnAddress,
                        other => Token::Fixed(*other),
                    });
                    *position = position.saturating_add(1);
                }
            }
            b'|' => branches.push(std::mem::take(&mut tokens)),
            b'(' => {
                let Some(inner) = branches_of(text, position, depth.saturating_add(1)) else {
                    tokens.clear();
                    break;
                };
                *position = position.saturating_add(1);
                tokens.push(if depth < DEEPEST_GROUP {
                    Token::Group(inner)
                } else {
                    Token::Stop
                });
            }
            b'*' | b'?' => tokens = vec![Token::Stop],
            b'+' if matches!(tokens.first(), Some(Token::Stop)) => {}
            b'+' => tokens.insert(0, Token::Stop),
            b'.' => tokens.push(Token::Stop),
            b'[' => {
                let class = text.get(*position..).unwrap_or_default();
                let (members, length) = bracket_members(class);
                a_named_class_was_cut_short = class.get(..length).is_some_and(names_a_class);
                *position = position.saturating_add(length);
                tokens.push(members.map_or(Token::Stop, Token::Class));
            }
            b']' if a_named_class_was_cut_short => {
                a_named_class_was_cut_short = false;
                tokens.push(Token::NeverInAnAddress);
            }
            other => tokens.push(Token::Fixed(*other)),
        }
    }
    if !tokens.is_empty() {
        branches.push(tokens);
    }
    (!branches.is_empty()).then_some(branches)
}

fn names_a_class(text: &[u8]) -> bool {
    text.windows(2).any(|pair| matches!(pair, b"[:" | b"[="))
}

fn bracket_members(text: &[u8]) -> (Option<Vec<u8>>, usize) {
    let at = |position: usize| text.get(position).copied();
    let negated = at(0) == Some(b'^');
    let mut position = usize::from(negated);
    let mut members = [negated; 256];
    let mut flip = |byte: u8| {
        if let Some(member) = members.get_mut(usize::from(byte)) {
            *member = !*member;
        }
    };
    let mut before = None;
    while let Some(byte) = at(position) {
        match before.take() {
            Some(low) if byte == b'-' => {
                position = position.saturating_add(1);
                let high = at(position).unwrap_or(low);
                if high == b'[' && at(position.saturating_add(1)) == Some(b'.') {
                    return (None, past_a_named_range_end(text, position));
                }
                for between in low.saturating_add(1)..=high {
                    flip(between);
                }
            }
            _ => {
                flip(byte);
                before = Some(byte);
                position = position.saturating_add(1);
            }
        }
        if at(position) == Some(b']') {
            break;
        }
    }
    let members = (0..u8::MAX)
        .filter(|byte| members.get(usize::from(*byte)) == Some(&true))
        .collect();
    (Some(members), position.saturating_add(1))
}

fn past_a_named_range_end(text: &[u8], position: usize) -> usize {
    text.iter()
        .enumerate()
        .skip(position)
        .filter(|(_, byte)| **byte == b']')
        .nth(1)
        .map_or(text.len(), |(end, _)| end.saturating_add(1))
}

fn digest_rule(
    file: UrlFile,
    list: UrlList,
    verdict_byte: u8,
    field: &[u8],
) -> Result<UrlRule, MalformedUrlLine> {
    let digest_type = field.first().copied().unwrap_or_default();
    let accepted = match file {
        UrlFile::Monitored => matches!(
            digest_type,
            ALLOWED_DIGEST_TYPE | FULL_DIGEST_TYPE | DIGEST_PREFIX_TYPE
        ),
        UrlFile::Allowed => digest_type == ALLOWED_DIGEST_TYPE,
    };
    if file == UrlFile::Allowed && !accepted {
        return Err(MalformedUrlLine::KindNotAccepted(b'S'));
    }
    if !accepted || field.get(1) != Some(&FIELD_SEPARATOR) {
        return Err(MalformedUrlLine::DigestType(digest_type));
    }
    let hex = field.get(2..).unwrap_or_default();
    if hex.is_empty() || hex.len() % 2 == 1 {
        return Err(MalformedUrlLine::DigestNotHexadecimal);
    }
    let (pairs, _) = hex.as_chunks::<2>();
    let digest = pairs
        .iter()
        .map(|[high, low]| {
            hex_value(*high)
                .zip(hex_value(*low))
                .map(|(high, low)| high.wrapping_shl(4) | low)
        })
        .collect::<Option<Vec<u8>>>()
        .ok_or(MalformedUrlLine::DigestNotHexadecimal)?;
    let verdict = if digest_type == ALLOWED_DIGEST_TYPE {
        UrlVerdict::Allowed
    } else {
        match verdict_byte {
            b'1' => UrlVerdict::Blocked,
            b'2' => UrlVerdict::SuspectedPhishing,
            _ => UrlVerdict::SuspectedMalware,
        }
    };
    let pattern = if digest_type == DIGEST_PREFIX_TYPE {
        UrlPattern::DigestPrefix {
            prefix: digest,
            verdict,
        }
    } else {
        UrlPattern::Digest { digest, verdict }
    };
    Ok(UrlRule {
        list,
        never_matches: digest_type == DIGEST_PREFIX_TYPE || file == UrlFile::Allowed,
        pattern,
    })
}

#[must_use]
pub fn shadowed_by_an_allowed_digest(stored: &[UrlRule], rule: &UrlRule) -> bool {
    let UrlPattern::Digest { digest, verdict } = &rule.pattern else {
        return false;
    };
    *verdict != UrlVerdict::Allowed
        && stored.iter().any(|existing| {
            existing.list == rule.list
                && matches!(
                    &existing.pattern,
                    UrlPattern::Digest { digest: known, verdict: UrlVerdict::Allowed } if known == digest
                )
        })
}
