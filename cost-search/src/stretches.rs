use std::ops::Range;

use crate::random_choices::RandomChoices;

const LARGEST_POWER_OF_TWO: usize = 10;
const RECORD_LENGTHS: [usize; 9] = [2, 4, 8, 16, 20, 32, 64, 128, 512];
const FIELD_LENGTHS: [usize; 3] = [1, 2, 4];
const MOST_UNITS_TOGETHER: usize = 3;
const PAIRS: [(u8, u8); 4] = [(b'<', b'>'), (b'(', b')'), (b'[', b']'), (b'{', b'}')];

pub fn some_stretch(bytes: &[u8], random: &mut RandomChoices) -> Range<usize> {
    match random.below(8) {
        0 | 1 => between_delimiters(bytes, random),
        2 => token(bytes, random),
        3 => from_a_token_to_another(bytes, random),
        4 => paired(bytes, random),
        5 => record(bytes, random, &RECORD_LENGTHS),
        6 => one_byte(bytes, random),
        _ => of_random_length(bytes, random),
    }
}

pub fn some_field(bytes: &[u8], random: &mut RandomChoices) -> Range<usize> {
    if random.one_in(3) {
        record(bytes, random, &FIELD_LENGTHS)
    } else {
        token(bytes, random)
    }
}

pub fn token(bytes: &[u8], random: &mut RandomChoices) -> Range<usize> {
    let near = random.below(bytes.len());
    let kind = if random.one_in(2) {
        u8::is_ascii_alphanumeric
    } else {
        u8::is_ascii_digit
    };
    let Some(first) = (near..bytes.len())
        .chain(0..near)
        .find(|at| bytes.get(*at).is_some_and(kind))
    else {
        return one_byte(bytes, random);
    };
    let start = (0..first)
        .rev()
        .find(|at| !bytes.get(*at).is_some_and(kind))
        .map_or(0, |at| at.saturating_add(1));
    let end = (first..bytes.len())
        .find(|at| !bytes.get(*at).is_some_and(kind))
        .unwrap_or(bytes.len());
    start..end
}

fn one_byte(bytes: &[u8], random: &mut RandomChoices) -> Range<usize> {
    let at = random.below(bytes.len());
    at..at.saturating_add(1).min(bytes.len())
}

fn between_delimiters(bytes: &[u8], random: &mut RandomChoices) -> Range<usize> {
    let near = random.below(bytes.len());
    let is_a_mark = |byte: &u8| !byte.is_ascii_alphanumeric();
    let Some(delimiter) = (near..bytes.len())
        .chain(0..near)
        .filter_map(|at| bytes.get(at))
        .find(|byte| is_a_mark(byte))
        .copied()
    else {
        return of_random_length(bytes, random);
    };
    let start = (0..near)
        .rev()
        .find(|at| bytes.get(*at) == Some(&delimiter))
        .map_or(0, |at| at.saturating_add(1));
    let units = random.between(1, MOST_UNITS_TOGETHER);
    let end = (start..bytes.len())
        .filter(|at| bytes.get(*at) == Some(&delimiter))
        .nth(units.saturating_sub(1))
        .map_or(bytes.len(), |at| at.saturating_add(1));
    if random.one_in(2) {
        start.saturating_sub(1)..end.saturating_sub(1).max(start)
    } else {
        start..end
    }
}

fn from_a_token_to_another(bytes: &[u8], random: &mut RandomChoices) -> Range<usize> {
    let one = token(bytes, random);
    let other = token(bytes, random);
    one.start.min(other.start)..one.end.max(other.end)
}

fn paired(bytes: &[u8], random: &mut RandomChoices) -> Range<usize> {
    let near = random.below(bytes.len());
    let opened = (near..bytes.len()).chain(0..near).find_map(|at| {
        let byte = bytes.get(at)?;
        PAIRS
            .iter()
            .find(|(open, _)| open == byte)
            .map(|(_, close)| (at, *close))
    });
    let Some((start, close)) = opened else {
        return between_delimiters(bytes, random);
    };
    let end = (start..bytes.len())
        .find(|at| bytes.get(*at) == Some(&close))
        .map_or(bytes.len(), |at| at.saturating_add(1));
    start..end
}

fn record(bytes: &[u8], random: &mut RandomChoices, lengths: &[usize]) -> Range<usize> {
    let length = random.one_of(lengths).copied().unwrap_or(1);
    let records = bytes.len().checked_div(length).unwrap_or(0);
    let start = random.below(records).saturating_mul(length);
    start..start.saturating_add(length).min(bytes.len())
}

fn of_random_length(bytes: &[u8], random: &mut RandomChoices) -> Range<usize> {
    let start = random.below(bytes.len());
    let length = 1usize << random.below(LARGEST_POWER_OF_TWO);
    start..start.saturating_add(length).min(bytes.len())
}
