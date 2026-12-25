use crate::regular_expression_syntax::MalformedRegularExpression;

pub const LARGEST_REPETITION: u32 = 65_535;
pub const LARGEST_GROUP_NUMBER: u32 = 65_535;

pub struct CountedRepetition {
    pub length: usize,
    pub min: u32,
    pub max: Option<u32>,
}

#[must_use]
pub fn blanks_at_the_start(text: &[u8]) -> usize {
    text.iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count()
}

fn digits_at_the_start(text: &[u8]) -> (&[u8], &[u8]) {
    let digits = text.iter().take_while(|byte| byte.is_ascii_digit()).count();
    text.split_at(digits)
}

#[must_use]
pub fn number_at_the_start(text: &[u8], largest: u32) -> (Option<u32>, usize) {
    let (digits, _) = digits_at_the_start(text);
    let value = digits
        .iter()
        .try_fold(0u32, |value, digit| {
            value
                .checked_mul(10)?
                .checked_add(char::from(*digit).to_digit(10)?)
        })
        .filter(|value| *value <= largest);
    (value, digits.len())
}

fn without_blanks(text: &[u8]) -> &[u8] {
    text.get(blanks_at_the_start(text)..).unwrap_or_default()
}

pub fn counted_repetition(
    text: &[u8],
) -> Result<Option<CountedRepetition>, MalformedRegularExpression> {
    let Some(inner) = text.strip_prefix(b"{") else {
        return Ok(None);
    };
    let (low, rest) = digits_at_the_start(without_blanks(inner));
    let rest = without_blanks(rest);
    let (high, rest) = match rest.split_first() {
        Some((b',', rest)) => {
            let (high, rest) = digits_at_the_start(without_blanks(rest));
            (Some(high), without_blanks(rest))
        }
        _ => (None, rest),
    };
    let Some(rest) = rest.strip_prefix(b"}") else {
        return Ok(None);
    };
    if low.is_empty() && high.is_none_or(<[u8]>::is_empty) {
        return Ok(None);
    }
    let bound = |digits: &[u8]| {
        number_at_the_start(digits, LARGEST_REPETITION)
            .0
            .ok_or(MalformedRegularExpression::RepetitionTooLarge)
    };
    let min = if low.is_empty() { 0 } else { bound(low)? };
    let max = match high {
        None => Some(min),
        Some([]) => None,
        Some(high) => Some(bound(high)?),
    };
    if max.is_some_and(|max| max < min) {
        return Err(MalformedRegularExpression::RepetitionOutOfOrder);
    }
    Ok(Some(CountedRepetition {
        length: text.len().saturating_sub(rest.len()),
        min,
        max,
    }))
}
