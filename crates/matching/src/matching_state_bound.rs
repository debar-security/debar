use debar_image::{Image, ImageError, KindsMalformed, MatchingCounts, SectionKind};

use crate::container_entries::container_tests_held_bytes;
use crate::held_lists::widened;
use crate::macro_turns::matches_waiting_at_most;
use crate::pattern_scan::{
    ARMED_PART_HELD_OUTSIDE_ITS_MAPS, ARMED_PART_MAP_ENTRIES, HELD_PER_POSITIONAL_PROGRAM,
    HELD_PER_PROGRAM_HIT_IN_A_PASS, HITS_HELD_PER_PASS,
};

use crate::text_present::MOST_TEXT_PRESENT_BYTES;

pub const DEFAULT_MATCHING_STATE_BYTES: u64 = 128 * 1024 * 1024;

const BITS_PER_BYTE: u64 = 8;
const MAP_ENTRY_BYTES: u64 = 128;
const COUNTED_START_BYTES: u64 = 16;
const RANGE_OF_PART_ENDS_BYTES: u64 = 48;
const ARMED_IN_ORDER_BYTES: u64 = 8;
const ARMED_CANDIDATE_BYTES: u64 = 8;
const BITSETS_PER_SIGNATURE: u64 = 2;
const TALLIES_OF_A_MACRO: u64 = 2;
const PART_BEFORE_A_MACRO_BYTES: u64 = 256;
const MATCH_WAITING_ITS_TURN_BYTES: u64 = 96;

#[derive(Debug)]
pub enum MatchingStateUnreadable {
    Image(ImageError),
    Kinds(KindsMalformed),
}

impl std::fmt::Display for MatchingStateUnreadable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Image(error) => write!(formatter, "{error:?}"),
            Self::Kinds(error) => write!(formatter, "the image's object kinds: {error:?}"),
        }
    }
}

impl std::error::Error for MatchingStateUnreadable {}

pub fn largest_matching_state_bytes(image: &Image<'_>) -> Result<u64, MatchingStateUnreadable> {
    let searches_for_expressions = image
        .sections()
        .iter()
        .any(|section| section.kind == SectionKind::PlugInSubsignatures);
    let text_present = if searches_for_expressions {
        widened(MOST_TEXT_PRESENT_BYTES)
    } else {
        0
    };
    Ok(largest_of_any_kind(image)?
        .saturating_add(container_tests_of(image)?)
        .saturating_add(text_present))
}

fn largest_of_any_kind(image: &Image<'_>) -> Result<u64, MatchingStateUnreadable> {
    let Some(kinds) = image
        .object_kinds()
        .map_err(MatchingStateUnreadable::Image)?
    else {
        return Ok(0);
    };
    let mut largest = 0u64;
    for kind in kinds.described() {
        let kind = kind.map_err(MatchingStateUnreadable::Kinds)?;
        let Some(description) = kinds
            .describe(kind)
            .map_err(MatchingStateUnreadable::Kinds)?
        else {
            continue;
        };
        largest = largest.max(matching_state_of(description.matching_counts()));
    }
    Ok(largest)
}

fn container_tests_of(image: &Image<'_>) -> Result<u64, MatchingStateUnreadable> {
    let signatures = image
        .container_signatures()
        .map_err(MatchingStateUnreadable::Image)?
        .map_or(0, |signatures| signatures.count());
    Ok(container_tests_held_bytes(
        u64::try_from(signatures).unwrap_or(u64::MAX),
    ))
}

fn matching_state_of(counts: MatchingCounts) -> u64 {
    [
        counts.pattern_signatures / BITS_PER_BYTE,
        held_by_one_pass(counts.programs_at_one_position, counts.positional_programs),
        counts.subsignatures / BITS_PER_BYTE,
        counts
            .logical_signatures
            .saturating_mul(BITSETS_PER_SIGNATURE)
            / BITS_PER_BYTE,
        counts
            .logical_signatures
            .saturating_mul(ARMED_IN_ORDER_BYTES.saturating_add(ARMED_CANDIDATE_BYTES)),
        counts.counted_subsignatures.saturating_mul(MAP_ENTRY_BYTES),
        counts
            .counted_matches_at_most
            .saturating_mul(COUNTED_START_BYTES),
        counts
            .program_trigger_subsignatures
            .saturating_mul(MAP_ENTRY_BYTES),
        counts.program_trigger_place_bytes,
        counts
            .part_ends_in_reach
            .saturating_mul(RANGE_OF_PART_ENDS_BYTES),
        counts.armed_programs.saturating_mul(held_per_armed_part()),
        counts
            .macro_subsignatures
            .saturating_mul(TALLIES_OF_A_MACRO)
            .saturating_mul(MAP_ENTRY_BYTES),
        counts
            .parts_before_macros
            .saturating_mul(PART_BEFORE_A_MACRO_BYTES),
        matches_waiting_at_most(
            counts.macro_matches_at_one_start,
            counts.macro_match_reach,
            counts.window_overlap,
        )
        .saturating_mul(MATCH_WAITING_ITS_TURN_BYTES),
        counts
            .armed_at_one_position
            .saturating_mul(widened(HELD_PER_PROGRAM_HIT_IN_A_PASS)),
    ]
    .into_iter()
    .fold(0u64, u64::saturating_add)
}

#[must_use]
pub fn one_pass_hits_bytes(second_pass_programs: Option<u64>) -> Option<u64> {
    widened(HITS_HELD_PER_PASS)
        .checked_add(second_pass_programs?)?
        .checked_mul(widened(HELD_PER_PROGRAM_HIT_IN_A_PASS))
}

fn held_per_armed_part() -> u64 {
    widened(ARMED_PART_HELD_OUTSIDE_ITS_MAPS)
        .saturating_add(widened(ARMED_PART_MAP_ENTRIES).saturating_mul(MAP_ENTRY_BYTES))
}

fn held_by_one_pass(programs_at_one_position: u64, positional_programs: u64) -> u64 {
    programs_at_one_position
        .saturating_mul(widened(HELD_PER_PROGRAM_HIT_IN_A_PASS))
        .saturating_add(positional_programs.saturating_mul(widened(HELD_PER_POSITIONAL_PROGRAM)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SLOTS_WHILE_A_FULL_QUEUE_GROWS: u64 = 3;

    #[test]
    fn each_range_of_part_ends_an_image_counts_adds_the_memory_it_can_take() {
        let counting = |part_ends_in_reach| {
            matching_state_of(MatchingCounts {
                part_ends_in_reach,
                ..MatchingCounts::default()
            })
        };
        let of_a_range = widened(size_of::<std::ops::Range<u64>>());

        assert!(
            counting(1_000).saturating_sub(counting(0))
                >= of_a_range
                    .saturating_mul(SLOTS_WHILE_A_FULL_QUEUE_GROWS)
                    .saturating_mul(1_000)
        );
    }

    #[test]
    fn the_places_an_image_states_for_its_programs_add_the_memory_they_take() {
        let stating = |program_trigger_place_bytes| {
            matching_state_of(MatchingCounts {
                program_trigger_place_bytes,
                ..MatchingCounts::default()
            })
        };

        assert_eq!(stating(1_000).saturating_sub(stating(0)), 1_000);
    }
}
