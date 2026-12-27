use std::collections::BTreeSet;
use std::fmt;

use debar_image::{UrlList, UrlPattern, UrlRule, UrlVerdict};

use crate::address_endings::{NoTextLookedUp, text_looked_up_by};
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
const FEWEST_BYTES_BEFORE_A_PATH_TAIL: usize = 2;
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
        let before_the_tail = pattern
            .strip_suffix(tail)
            .filter(|before| before.len() >= FEWEST_BYTES_BEFORE_A_PATH_TAIL)
            .map(<[u8]>::len);
        if let Some(length) = before_the_tail {
            pattern.truncate(length);
            pattern.push(PATTERN_END);
        }
    }
    let expression = translate_posix(&pattern).map_err(MalformedUrlLine::Expression)?;
    let looked_up_by = text_looked_up_by(&pattern).map_err(|reason| match reason {
        NoTextLookedUp::NoneIsWritten => MalformedUrlLine::NoTextToLookUp,
        NoTextLookedUp::ParenthesesNestTooDeep => {
            MalformedUrlLine::Expression(MalformedPosixExpression::TooDeep)
        }
    })?;
    let shortest = looked_up_by
        .ending
        .as_ref()
        .and_then(|ending| ending.properties().minimum_len());
    if shortest.is_some_and(|length| length < SHORTEST_SUFFIX) {
        return Err(MalformedUrlLine::PatternTooShort);
    }
    Ok(UrlRule {
        list,
        never_matches: looked_up_by.ending.is_none(),
        pattern: UrlPattern::Expression {
            text: pattern,
            expression,
            ending: looked_up_by
                .ending
                .filter(|_| looked_up_by.is_read_otherwise),
        },
    })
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

#[derive(Default)]
pub struct UrlRulesInForce {
    rules: Vec<UrlRule>,
    allowed_digests: BTreeSet<(UrlList, Vec<u8>)>,
}

impl UrlRulesInForce {
    pub fn add_unless_its_digest_is_allowed(&mut self, rule: UrlRule) -> bool {
        if let UrlPattern::Digest { digest, verdict } = &rule.pattern {
            let named = (rule.list, digest.clone());
            if *verdict == UrlVerdict::Allowed {
                self.allowed_digests.insert(named);
            } else if self.allowed_digests.contains(&named) {
                return false;
            }
        }
        self.rules.push(rule);
        true
    }

    pub fn into_rules(self) -> Vec<UrlRule> {
        self.rules
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_allowed_digest_keeps_out_only_later_verdicts_on_it_in_its_own_list() {
        let rule = |list, digest, verdict| UrlRule {
            list,
            pattern: UrlPattern::Digest {
                digest: vec![digest],
                verdict,
            },
            never_matches: false,
        };
        let mut in_force = UrlRulesInForce::default();
        let added: Vec<bool> = [
            rule(UrlList::Monitored, 1, UrlVerdict::Blocked),
            rule(UrlList::Monitored, 1, UrlVerdict::Allowed),
            rule(UrlList::Monitored, 1, UrlVerdict::Allowed),
            rule(UrlList::Monitored, 1, UrlVerdict::Blocked),
            rule(UrlList::Monitored, 1, UrlVerdict::SuspectedPhishing),
            rule(UrlList::Monitored, 2, UrlVerdict::Blocked),
            rule(UrlList::Allowed, 1, UrlVerdict::Blocked),
        ]
        .into_iter()
        .map(|rule| in_force.add_unless_its_digest_is_allowed(rule))
        .collect();
        assert_eq!(added, [true, true, true, false, false, true, true]);
        assert_eq!(in_force.into_rules().len(), 5);
    }
}
