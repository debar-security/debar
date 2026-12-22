use std::fmt;

use debar_image::{CountComparison, CountTest, Expression};

use crate::numbers::scanned_number;

const DEEPEST_NESTING: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MalformedExpression {
    Empty,
    UnbalancedParentheses,
    MissingOperand,
    NotASubsignatureIndex,
    ModifierWithoutNumber,
    ModifierOnAGroupWithoutOperator,
    TooDeep,
}

impl fmt::Display for MalformedExpression {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            Self::Empty => "the logical expression is empty",
            Self::UnbalancedParentheses => "the logical expression's parentheses do not balance",
            Self::MissingOperand => "an operator in the logical expression lacks an operand",
            Self::NotASubsignatureIndex => {
                "the logical expression names something that is not a subsignature index"
            }
            Self::ModifierWithoutNumber => {
                "a count modifier in the logical expression has no number"
            }
            Self::ModifierOnAGroupWithoutOperator => {
                "a count modifier follows parentheses that hold no operator"
            }
            Self::TooDeep => "the logical expression nests more than 256 deep",
        };
        formatter.write_str(reason)
    }
}

pub struct ParsedExpression {
    pub expression: Expression,
    pub highest_index: u32,
}

pub fn parse_expression(text: &[u8]) -> Result<ParsedExpression, MalformedExpression> {
    let compact = without_spaces_outside_counts(text);
    if compact.is_empty() {
        return Err(MalformedExpression::Empty);
    }
    let mut highest_index = 0;
    let expression = expression(&compact, 0, &mut highest_index)?;
    Ok(ParsedExpression {
        expression,
        highest_index,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OperatorChoice {
    First,
    Last,
}

fn expression(
    text: &[u8],
    depth: usize,
    highest_index: &mut u32,
) -> Result<Expression, MalformedExpression> {
    if depth > DEEPEST_NESTING {
        return Err(MalformedExpression::TooDeep);
    }
    let deeper = depth.saturating_add(1);
    if let Some(at) = top_level_operator(text, OperatorChoice::First) {
        return joined(text, at, deeper, highest_index);
    }
    if text.first() == Some(&b'(') {
        let closing = matching_parenthesis(text)?;
        let inner = text
            .get(1..closing)
            .ok_or(MalformedExpression::UnbalancedParentheses)?;
        let rest = text.get(closing.saturating_add(1)..).unwrap_or_default();
        if rest.is_empty() {
            return group(inner, deeper, highest_index);
        }
        if top_level_operator(inner, OperatorChoice::Last).is_none() {
            return Err(MalformedExpression::ModifierOnAGroupWithoutOperator);
        }
        let inner = group(inner, deeper, highest_index)?;
        return Ok(Expression::Block {
            inner: Box::new(inner),
            count: count_test(rest)?,
        });
    }
    leaf(text, highest_index)
}

fn group(
    inner: &[u8],
    depth: usize,
    highest_index: &mut u32,
) -> Result<Expression, MalformedExpression> {
    match top_level_operator(inner, OperatorChoice::Last) {
        Some(at) => joined(inner, at, depth, highest_index),
        None => expression(inner, depth, highest_index),
    }
}

fn joined(
    text: &[u8],
    at: usize,
    depth: usize,
    highest_index: &mut u32,
) -> Result<Expression, MalformedExpression> {
    let left_text = text.get(..at).unwrap_or_default();
    let right_text = text.get(at.saturating_add(1)..).unwrap_or_default();
    if left_text.is_empty() || right_text.is_empty() {
        return Err(MalformedExpression::MissingOperand);
    }
    let left = Box::new(expression(left_text, depth, highest_index)?);
    let right = Box::new(expression(right_text, depth, highest_index)?);
    Ok(match text.get(at) {
        Some(b'&') => Expression::All(left, right),
        _ => Expression::Any(left, right),
    })
}

fn leaf(text: &[u8], highest_index: &mut u32) -> Result<Expression, MalformedExpression> {
    let index = number_at_the_start_of(text).ok_or(MalformedExpression::NotASubsignatureIndex)?;
    let count = match text
        .iter()
        .rposition(|byte| matches!(byte, b'<' | b'>' | b'='))
    {
        None => None,
        Some(at) => {
            let threshold =
                number_at_the_start_of(text.get(at.saturating_add(1)..).unwrap_or_default())
                    .ok_or(MalformedExpression::ModifierWithoutNumber)?;
            let comparison = match text.get(at) {
                Some(b'=') => CountComparison::Exactly(threshold),
                Some(b'>') => CountComparison::MoreThan(threshold),
                _ => CountComparison::FewerThan(threshold),
            };
            Some(CountTest {
                comparison,
                distinct_at_least: 0,
            })
        }
    };
    *highest_index = (*highest_index).max(index);
    Ok(Expression::Subsignature {
        index: u16::try_from(index).unwrap_or(u16::MAX),
        count,
    })
}

fn count_test(text: &[u8]) -> Result<CountTest, MalformedExpression> {
    let (symbol, numbers) = text
        .split_first()
        .ok_or(MalformedExpression::ModifierWithoutNumber)?;
    let (threshold, after) =
        scanned_number(numbers).ok_or(MalformedExpression::ModifierWithoutNumber)?;
    let ends_the_group = numbers
        .iter()
        .skip(1)
        .all(|byte| byte.is_ascii_digit() || *byte == b',');
    if !ends_the_group {
        return Err(MalformedExpression::ModifierWithoutNumber);
    }
    let distinct_at_least = after
        .strip_prefix(b",")
        .and_then(number_at_the_start_of)
        .unwrap_or(0);
    let comparison = match symbol {
        b'=' => CountComparison::Exactly(threshold),
        b'>' => CountComparison::MoreThan(threshold),
        b'<' => CountComparison::FewerThan(threshold),
        _ => return Err(MalformedExpression::NotASubsignatureIndex),
    };
    Ok(CountTest {
        comparison,
        distinct_at_least,
    })
}

fn number_at_the_start_of(text: &[u8]) -> Option<u32> {
    scanned_number(text).map(|(number, _ignored_by_the_format)| number)
}

fn without_spaces_outside_counts(text: &[u8]) -> Vec<u8> {
    let mut in_a_count = false;
    text.iter()
        .copied()
        .filter(|byte| {
            if byte.is_ascii_whitespace() {
                return in_a_count;
            }
            in_a_count = match byte {
                b'<' | b'>' | b'=' => true,
                b'&' | b'|' | b'(' | b')' => false,
                _ => in_a_count,
            };
            true
        })
        .collect()
}

fn top_level_operator(text: &[u8], choice: OperatorChoice) -> Option<usize> {
    let mut depth: usize = 0;
    let mut found = None;
    for (position, byte) in text.iter().enumerate() {
        match byte {
            b'(' => depth = depth.saturating_add(1),
            b')' => depth = depth.saturating_sub(1),
            b'&' | b'|' if depth == 0 => {
                found = Some(position);
                if choice == OperatorChoice::First {
                    return found;
                }
            }
            _ => {}
        }
    }
    found
}

fn matching_parenthesis(text: &[u8]) -> Result<usize, MalformedExpression> {
    let mut depth: usize = 0;
    for (position, byte) in text.iter().enumerate() {
        match byte {
            b'(' => depth = depth.saturating_add(1),
            b')' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or(MalformedExpression::UnbalancedParentheses)?;
                if depth == 0 {
                    return Ok(position);
                }
            }
            _ => {}
        }
    }
    Err(MalformedExpression::UnbalancedParentheses)
}
