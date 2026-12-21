use std::fs;

use crate::{Failure, Outcome, workspace_root};

pub const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
pub const MOST_WORK_DONE_FOR_THE_WORK_CHARGED: u64 = 2;
pub const EVENT_KINDS_PROVEN_BY_PICTURES: &[&str] = &["PictureFingerprint"];
const WORK_METER: &str = "crates/matching/src/work_meter.rs";
const EVENT_KINDS_START: &str = "pub enum SetupWork {";

#[must_use]
pub fn most_instructions_for(units_charged: u64) -> u64 {
    most_instructions_at(units_charged, MOST_WORK_DONE_FOR_THE_WORK_CHARGED)
}

#[must_use]
pub fn most_instructions_at(units_charged: u64, times_charged: u64) -> u64 {
    units_charged
        .saturating_mul(INSTRUCTIONS_A_UNIT_STANDS_FOR)
        .saturating_mul(times_charged)
}

pub fn fixed_cost_event_kinds() -> Outcome<Vec<String>> {
    let path = workspace_root().join(WORK_METER);
    let source = fs::read_to_string(&path)?;
    let after_start = source
        .split_once(EVENT_KINDS_START)
        .map(|(_, after)| after)
        .ok_or_else(|| {
            Failure(format!(
                "{} declares no `{EVENT_KINDS_START}`",
                path.display()
            ))
        })?;
    let body = after_start
        .split_once("\n}")
        .map(|(body, _)| body)
        .ok_or_else(|| Failure(format!("{}'s event kinds never close", path.display())))?;
    let kinds: Vec<String> = body
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with(|first: char| first.is_ascii_uppercase()))
        .map(|line| {
            line.chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect()
        })
        .collect();
    if kinds.is_empty() {
        return Err(Failure(format!("{} names no event kind", path.display())));
    }
    Ok(kinds)
}

#[cfg(test)]
mod tests {
    use super::fixed_cost_event_kinds;
    use crate::Outcome;

    #[test]
    fn the_event_kinds_are_read_from_the_work_meter() -> Outcome<()> {
        let kinds = fixed_cost_event_kinds()?;
        assert!(kinds.contains(&"InflatedBlock".to_owned()), "{kinds:?}");
        assert!(kinds.contains(&"LzmaModel".to_owned()), "{kinds:?}");
        assert!(
            kinds.contains(&"PictureFingerprint".to_owned()),
            "{kinds:?}"
        );
        Ok(())
    }
}
