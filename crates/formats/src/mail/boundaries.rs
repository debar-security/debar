use debar_platform::input::InputError;

use crate::encoded_lines::lines::charge_work_on;
use crate::mail::header_text::without_comments_or_as_is;
use crate::object::Object;
use crate::text_search::{contains, starts_with_ignoring_case};

const WORK_OF_COMPARING_WITH_A_BOUNDARY_IN_BYTES: usize = 160;
const TIMES_A_LINE_IS_COMPARED_WITH_A_BOUNDARY: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delimits {
    StartsAPart,
    EndsTheSection,
}

impl Delimits {
    pub const fn starts_a_part(self) -> bool {
        matches!(self, Self::StartsAPart)
    }
}

pub fn may_be_a_delimiter(line: &[u8]) -> bool {
    matches!(line.first(), Some(b'-' | b'(')) && line.contains(&b'-')
}

pub fn delimits(
    object: &Object<'_>,
    line: &[u8],
    boundary: &[u8],
) -> Result<Option<Delimits>, InputError> {
    if !may_be_a_delimiter(line) {
        return Ok(None);
    }
    charge_a_comparison(object, line, boundary)?;
    Ok(if is_boundary_end(line, boundary) {
        Some(Delimits::EndsTheSection)
    } else if is_boundary_start(line, Some(boundary)) {
        Some(Delimits::StartsAPart)
    } else {
        None
    })
}

pub fn starts_a_part(
    object: &Object<'_>,
    line: &[u8],
    boundary: &[u8],
) -> Result<bool, InputError> {
    if !may_be_a_delimiter(line) {
        return Ok(false);
    }
    charge_a_comparison(object, line, boundary)?;
    Ok(is_boundary_start(line, Some(boundary)))
}

fn charge_a_comparison(
    object: &Object<'_>,
    line: &[u8],
    boundary: &[u8],
) -> Result<(), InputError> {
    let work = line
        .len()
        .saturating_mul(TIMES_A_LINE_IS_COMPARED_WITH_A_BOUNDARY)
        .saturating_add(boundary.len().min(line.len()))
        .saturating_add(WORK_OF_COMPARING_WITH_A_BOUNDARY_IN_BYTES);
    charge_work_on(object, work)
}

pub fn is_boundary_start(line: &[u8], boundary: Option<&[u8]>) -> bool {
    let Some(boundary) = boundary else {
        return false;
    };
    let trimmed = without_trailing_spaces(line);
    if !may_be_a_delimiter(trimmed) {
        return false;
    }
    let cleaned = without_comments_or_as_is(trimmed);
    if cleaned.first() != Some(&b'-') || cleaned.len() < 2 {
        return false;
    }
    let after_the_first_dash = cleaned.get(1..).unwrap_or_default();
    let mentioned = contains(after_the_first_dash.get(1..).unwrap_or_default(), boundary)
        || contains(trimmed, boundary);
    if mentioned {
        return ends_in_the_boundary_after_dashes(&cleaned, boundary)
            || ends_in_the_boundary_after_dashes(line, boundary);
    }
    after_the_first_dash.first() == Some(&b'-')
        && after_the_first_dash
            .get(1..)
            .is_some_and(|rest| rest.eq_ignore_ascii_case(boundary))
}

fn is_boundary_end(line: &[u8], boundary: &[u8]) -> bool {
    let trimmed = without_trailing_spaces(line);
    let Some(after_dashes) = trimmed.strip_prefix(b"--") else {
        return false;
    };
    if !starts_with_ignoring_case(after_dashes, boundary)
        || after_dashes.len() < boundary.len().saturating_add(2)
    {
        return false;
    }
    after_dashes
        .get(boundary.len()..)
        .is_some_and(|rest| rest.starts_with(b"--"))
}

fn ends_in_the_boundary_after_dashes(text: &[u8], boundary: &[u8]) -> bool {
    let mut at = 2usize;
    loop {
        let Some(rest) = text.get(at..) else {
            return false;
        };
        if rest == boundary {
            return true;
        }
        if text.get(at) != Some(&b'-') {
            return false;
        }
        at = at.saturating_add(1);
    }
}

fn without_trailing_spaces(line: &[u8]) -> &[u8] {
    let kept = line
        .iter()
        .rposition(|byte| *byte != b' ')
        .map_or(0, |last| last.saturating_add(1));
    line.get(..kept).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_boundary_line_starts_a_part_even_with_extra_dashes_or_any_second_byte() {
        assert!(is_boundary_start(b"--abc", Some(b"abc")));
        assert!(is_boundary_start(b"----abc  ", Some(b"abc")));
        assert!(is_boundary_start(b"-Xabc", Some(b"abc")));
        assert!(is_boundary_start(b"--ABC", Some(b"abc")));
        assert!(!is_boundary_start(b"--abcd", Some(b"abc")));
        assert!(!is_boundary_start(b"abc", Some(b"abc")));
    }

    #[test]
    fn a_line_of_dashes_both_starts_and_ends_a_section_whose_boundary_is_dashes() {
        let object = Object::held(Vec::new(), debar_matching::WorkMeter::unlimited());
        let starts = starts_a_part(&object, b"------", b"--");
        assert!(starts.is_ok_and(|starts| starts));
        let ends = delimits(&object, b"------", b"--");
        assert!(ends.is_ok_and(|found| found == Some(Delimits::EndsTheSection)));
    }

    #[test]
    fn a_closing_boundary_is_the_boundary_between_two_pairs_of_dashes() {
        assert!(is_boundary_end(b"--abc--", b"abc"));
        assert!(is_boundary_end(b"--ABC-- trailing", b"abc"));
        assert!(!is_boundary_end(b"--abc", b"abc"));
        assert!(!is_boundary_end(b"--abc-", b"abc"));
    }

    #[test]
    fn a_comment_may_come_before_the_dashes_of_a_delimiter() {
        let object = Object::held(Vec::new(), debar_matching::WorkMeter::unlimited());
        let found = delimits(&object, b"(c)--abc", b"abc");
        assert!(found.is_ok_and(|found| found == Some(Delimits::StartsAPart)));
    }
}
