use debar_image::{Image, ImageError, KindsMalformed, SignatureGroup};

use crate::pattern_scan::{
    HELD_PER_POSITIONAL_PROGRAM, HELD_PER_PROGRAM_HIT_IN_A_PASS, HITS_HELD_PER_PASS,
};

pub const DEFAULT_MATCHING_STATE_BYTES: u64 = 32 * 1024 * 1024;

const BITS_PER_BYTE: u64 = 8;
const MAP_ENTRY_BYTES: u64 = 128;
const COUNTED_START_BYTES: u64 = 16;
const ARMED_IN_ORDER_BYTES: u64 = 8;
const ARMED_CANDIDATE_BYTES: u64 = 8;
const BITSETS_PER_SIGNATURE: u64 = 2;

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
        let mut of_the_kind = 0u64;
        for group in description.groups() {
            of_the_kind = of_the_kind.saturating_add(
                matching_state_of_a_group(image, group).map_err(MatchingStateUnreadable::Image)?,
            );
        }
        largest = largest.max(of_the_kind);
    }
    Ok(largest)
}

fn matching_state_of_a_group(image: &Image<'_>, group: SignatureGroup) -> Result<u64, ImageError> {
    let widened = |count: usize| u64::try_from(count).unwrap_or(u64::MAX);
    let (patterns, pass) = image.pattern_group(group)?.map_or((0, 0), |view| {
        (
            widened(view.all_signature_count()),
            held_by_one_pass(
                u64::from(view.programs_at_one_position()),
                widened(view.positional_program_count()),
            ),
        )
    });
    let Some(logical) = image.logical_group(group)? else {
        return Ok((patterns / BITS_PER_BYTE).saturating_add(pass));
    };
    let subsignatures = widened(logical.subsignature_count());
    let signatures = widened(logical.signature_count());
    Ok([
        patterns / BITS_PER_BYTE,
        pass,
        subsignatures / BITS_PER_BYTE,
        signatures.saturating_mul(BITSETS_PER_SIGNATURE) / BITS_PER_BYTE,
        signatures.saturating_mul(ARMED_IN_ORDER_BYTES.saturating_add(ARMED_CANDIDATE_BYTES)),
        u64::from(logical.counted_subsignature_count()).saturating_mul(MAP_ENTRY_BYTES),
        logical
            .counted_matches_at_most()
            .saturating_mul(COUNTED_START_BYTES),
        logical
            .program_trigger_subsignature_count()
            .saturating_mul(MAP_ENTRY_BYTES),
    ]
    .into_iter()
    .fold(0u64, u64::saturating_add))
}

#[must_use]
pub fn one_pass_hits_bytes(second_pass_programs: Option<u64>) -> Option<u64> {
    widened(HITS_HELD_PER_PASS)
        .checked_add(second_pass_programs?)?
        .checked_mul(widened(HELD_PER_PROGRAM_HIT_IN_A_PASS))
}

fn held_by_one_pass(programs_at_one_position: u64, positional_programs: u64) -> u64 {
    programs_at_one_position
        .saturating_mul(widened(HELD_PER_PROGRAM_HIT_IN_A_PASS))
        .saturating_add(positional_programs.saturating_mul(widened(HELD_PER_POSITIONAL_PROGRAM)))
}

fn widened(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}
