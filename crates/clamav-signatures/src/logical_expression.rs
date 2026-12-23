use std::fmt;

use debar_image::{CountComparison, CountTest, Expression};

use crate::numbers::scanned_number;

const DEEPEST_NESTING: usize = 256;
const NO_COUNT_PASSES: CountComparison = CountComparison::FewerThan(0);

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
    if text.trim_ascii().is_empty() {
        return Err(MalformedExpression::Empty);
    }
    let mut highest_index = 0;
    let expression = expression(text, 0, &mut highest_index)?;
    Ok(ParsedExpression {
        expression,
        highest_index,
    })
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
    let operators = Operators::of(text)?;
    if let Some(at) = operators.first_outside_parentheses {
        return joined(text, at, deeper, highest_index);
    }
    let Some(inside) = text.strip_prefix(b"(") else {
        return match operators.last_inside_one_pair {
            Some(_) => Err(MalformedExpression::NotASubsignatureIndex),
            None => leaf(text, highest_index),
        };
    };
    let Some(at) = operators.last_inside_one_pair else {
        let inside = inside
            .strip_suffix(b")")
            .ok_or(MalformedExpression::ModifierOnAGroupWithoutOperator)?;
        return expression(inside, deeper, highest_index);
    };
    let closing = operators
        .last_closing
        .ok_or(MalformedExpression::UnbalancedParentheses)?;
    let group = text.get(1..closing).unwrap_or_default();
    let after = text.get(closing.saturating_add(1)..).unwrap_or_default();
    let inner = joined(group, at.saturating_sub(1), deeper, highest_index)?;
    if after.is_empty() {
        return Ok(inner);
    }
    Ok(Expression::Block {
        inner: Box::new(inner),
        count: count_of_a_group(after)?,
    })
}

#[derive(Default)]
struct Operators {
    first_outside_parentheses: Option<usize>,
    last_inside_one_pair: Option<usize>,
    last_closing: Option<usize>,
}

impl Operators {
    fn of(text: &[u8]) -> Result<Self, MalformedExpression> {
        let mut found = Self::default();
        let mut depth: usize = 0;
        for (position, byte) in text.iter().enumerate() {
            match (byte, depth) {
                (b'(', _) => depth = depth.saturating_add(1),
                (b')', _) => {
                    depth = depth
                        .checked_sub(1)
                        .ok_or(MalformedExpression::UnbalancedParentheses)?;
                    found.last_closing = Some(position);
                }
                (b'&' | b'|', 0) => {
                    found.first_outside_parentheses = Some(position);
                    return Ok(found);
                }
                (b'&' | b'|', 1) => found.last_inside_one_pair = Some(position),
                _ => {}
            }
        }
        if depth == 0 {
            Ok(found)
        } else {
            Err(MalformedExpression::UnbalancedParentheses)
        }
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
    let count = text
        .iter()
        .rposition(|byte| matches!(byte, b'<' | b'>' | b'=' | b')'))
        .map(|at| count_of_a_leaf(text.get(at..).unwrap_or_default()))
        .transpose()?;
    *highest_index = (*highest_index).max(index);
    Ok(Expression::Subsignature {
        index: u16::try_from(index).unwrap_or(u16::MAX),
        count,
    })
}

fn count_of_a_leaf(text: &[u8]) -> Result<CountTest, MalformedExpression> {
    let (symbol, number) = text
        .split_first()
        .ok_or(MalformedExpression::ModifierWithoutNumber)?;
    let threshold =
        number_at_the_start_of(number).ok_or(MalformedExpression::ModifierWithoutNumber)?;
    Ok(CountTest {
        comparison: match symbol {
            b')' => NO_COUNT_PASSES,
            symbol => comparison(*symbol, threshold)?,
        },
        distinct_at_least: 0,
    })
}

fn count_of_a_group(text: &[u8]) -> Result<CountTest, MalformedExpression> {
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
    Ok(CountTest {
        comparison: comparison(*symbol, threshold)?,
        distinct_at_least: after
            .strip_prefix(b",")
            .and_then(number_at_the_start_of)
            .unwrap_or(0),
    })
}

fn comparison(symbol: u8, threshold: u32) -> Result<CountComparison, MalformedExpression> {
    match symbol {
        b'=' => Ok(CountComparison::Exactly(threshold)),
        b'>' => Ok(CountComparison::MoreThan(threshold)),
        b'<' => Ok(CountComparison::FewerThan(threshold)),
        _ => Err(MalformedExpression::NotASubsignatureIndex),
    }
}

fn number_at_the_start_of(text: &[u8]) -> Option<u32> {
    scanned_number(text).map(|(number, _ignored_by_the_format)| number)
}
