use crate::verification::{Examined, Kept};

use super::instructions::{as_count, parts_for_instructions};

const INSTRUCTIONS_FOR_A_SIGNATURE_PLACED: u64 = 60;
const INSTRUCTIONS_FOR_A_SIGNATURE_CANDIDATE: u64 = 350;
const INSTRUCTIONS_FOR_A_CANDIDATE_VERIFIED: u64 = 550;
const INSTRUCTIONS_FOR_A_PART_CHAINED: u64 = 900;
const INSTRUCTIONS_FOR_A_PART_END_WEIGHED: u64 = 60;
const INSTRUCTIONS_FOR_A_CANDIDATE_KEPT_WAITING: u64 = 3_000;
const INSTRUCTIONS_FOR_A_PLACE_MOVED_IN_ORDER: u64 = 80;
const INSTRUCTIONS_FOR_A_CONTAINER_SIGNATURE_READ: u64 = 500;
const INSTRUCTIONS_FOR_A_CONTAINER_SIGNATURE_TESTED: u64 = 20;
const INSTRUCTIONS_FOR_AN_AUTOMATON_OPENED: u64 = 6_500;
const INSTRUCTIONS_FOR_AN_EXPRESSION_SEARCH_STARTED: u64 = 250;
const INSTRUCTIONS_FOR_AN_AUTOMATON_STEP: u64 = 12;
const INSTRUCTIONS_FOR_AN_AUTOMATON_LEAP: u64 = 60;
const INSTRUCTIONS_FOR_AN_AUTOMATON_STOP: u64 = 40;
const INSTRUCTIONS_FOR_A_LAZY_AUTOMATON_STEP: u64 = 35;
const INSTRUCTIONS_FOR_A_LAZY_AUTOMATON_STOP: u64 = 80;
const INSTRUCTIONS_FOR_A_STATE_MADE: u64 = 2_000;
const INSTRUCTIONS_FOR_A_BYTE_OF_A_COPIED_AUTOMATON: u64 = 1;
const INSTRUCTIONS_FOR_A_STATE_COMPILED: u64 = 1_000;
const INSTRUCTIONS_FOR_EACH_STATE_IN_A_STATE_MADE: u64 = 75;
const INSTRUCTIONS_FOR_A_TYPE_FOUND: u64 = 3_900;
const INSTRUCTIONS_FOR_A_WORD_SEARCHED: u64 = 10;
const BYTES_IN_A_SEARCHED_WORD: u64 = 8;
const INSTRUCTIONS_FOR_A_BYTE_COMPARED: u64 = 10;
const INSTRUCTIONS_FOR_AN_ANCHOR_SEARCH_STEP: u64 = 16;
const INSTRUCTIONS_FOR_A_LONG_ANCHOR_LOOKUP: u64 = 200;
const INSTRUCTIONS_FOR_A_LONG_ANCHOR_MISMATCHED: u64 = 5;
const INSTRUCTIONS_FOR_A_SHORT_ANCHOR_LOOKUP: u64 = 150;
const INSTRUCTIONS_FOR_A_SECOND_PASS_LOOKUP: u64 = 64;
const INSTRUCTIONS_FOR_A_SECOND_PASS_ANCHOR_COMPARED: u64 = 18;
const INSTRUCTIONS_FOR_A_HIT_TESTED: u64 = 60;
const INSTRUCTIONS_FOR_A_PROGRAM_PASSED_OVER: u64 = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CandidateWork {
    Placed { signatures: u64 },
    Found { candidates: u64 },
    TypeFound,
    Examined(Examined),
    Verified { examined: Examined, kept: Kept },
}

impl Examined {
    fn instructions(self) -> u64 {
        let Self {
            searched,
            compared,
            verified,
        } = self;
        searched
            .saturating_mul(INSTRUCTIONS_FOR_A_WORD_SEARCHED)
            .div_ceil(BYTES_IN_A_SEARCHED_WORD)
            .saturating_add(compared.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_COMPARED))
            .saturating_add(verified.saturating_mul(INSTRUCTIONS_FOR_A_CANDIDATE_VERIFIED))
    }
}

impl Kept {
    fn instructions(self) -> u64 {
        let Self {
            parts_chained,
            part_ends_weighed,
            places_moved,
            waits,
        } = self;
        parts_chained
            .saturating_mul(INSTRUCTIONS_FOR_A_PART_CHAINED)
            .saturating_add(part_ends_weighed.saturating_mul(INSTRUCTIONS_FOR_A_PART_END_WEIGHED))
            .saturating_add(places_moved.saturating_mul(INSTRUCTIONS_FOR_A_PLACE_MOVED_IN_ORDER))
            .saturating_add(waits.saturating_mul(INSTRUCTIONS_FOR_A_CANDIDATE_KEPT_WAITING))
    }
}

impl CandidateWork {
    pub(super) fn parts(self) -> u64 {
        match self {
            Self::Placed { signatures } => parts_for_instructions(
                signatures.saturating_mul(INSTRUCTIONS_FOR_A_SIGNATURE_PLACED),
            ),
            Self::Found { candidates } => parts_for_instructions(
                candidates.saturating_mul(INSTRUCTIONS_FOR_A_SIGNATURE_CANDIDATE),
            ),
            Self::TypeFound => parts_for_instructions(INSTRUCTIONS_FOR_A_TYPE_FOUND),
            Self::Examined(examined) => parts_for_instructions(examined.instructions()),
            Self::Verified { examined, kept } => {
                parts_for_instructions(examined.instructions().saturating_add(kept.instructions()))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryWork {
    SignaturesRead { signatures: usize },
    SignaturesTested { signatures: usize },
}

impl EntryWork {
    pub(super) fn parts(self) -> u64 {
        parts_for_instructions(match self {
            Self::SignaturesRead { signatures } => {
                as_count(signatures).saturating_mul(INSTRUCTIONS_FOR_A_CONTAINER_SIGNATURE_READ)
            }
            Self::SignaturesTested { signatures } => {
                as_count(signatures).saturating_mul(INSTRUCTIONS_FOR_A_CONTAINER_SIGNATURE_TESTED)
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpressionWork {
    AutomatonOpened,
    AutomatonCopied { bytes: usize },
    TextCompiled { states: u32 },
    SearchStarted,
    Walked(Walked),
    StateMade { of_states: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Walked {
    InPlace(StepsWalked),
    Lazily(StepsWalked),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StepsWalked {
    pub stepped: u64,
    pub leaps: u64,
    pub stops: u64,
}

impl ExpressionWork {
    pub(super) fn parts(self) -> u64 {
        parts_for_instructions(match self {
            Self::AutomatonOpened => INSTRUCTIONS_FOR_AN_AUTOMATON_OPENED,
            Self::AutomatonCopied { bytes } => {
                as_count(bytes).saturating_mul(INSTRUCTIONS_FOR_A_BYTE_OF_A_COPIED_AUTOMATON)
            }
            Self::TextCompiled { states } => {
                u64::from(states).saturating_mul(INSTRUCTIONS_FOR_A_STATE_COMPILED)
            }
            Self::SearchStarted => INSTRUCTIONS_FOR_AN_EXPRESSION_SEARCH_STARTED,
            Self::Walked(Walked::InPlace(StepsWalked {
                stepped,
                leaps,
                stops,
            })) => stepped
                .saturating_mul(INSTRUCTIONS_FOR_AN_AUTOMATON_STEP)
                .saturating_add(leaps.saturating_mul(INSTRUCTIONS_FOR_AN_AUTOMATON_LEAP))
                .saturating_add(stops.saturating_mul(INSTRUCTIONS_FOR_AN_AUTOMATON_STOP)),
            Self::Walked(Walked::Lazily(StepsWalked { stepped, stops, .. })) => stepped
                .saturating_mul(INSTRUCTIONS_FOR_A_LAZY_AUTOMATON_STEP)
                .saturating_add(stops.saturating_mul(INSTRUCTIONS_FOR_A_LAZY_AUTOMATON_STOP)),
            Self::StateMade { of_states } => of_states
                .saturating_mul(INSTRUCTIONS_FOR_EACH_STATE_IN_A_STATE_MADE)
                .saturating_add(INSTRUCTIONS_FOR_A_STATE_MADE),
        })
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProbedWork {
    pub long_anchor_lookups: u64,
    pub long_anchors_mismatched: u64,
    pub short_anchor_lookups: u64,
    pub anchor_search_steps: u64,
    pub hits_tested: u64,
    pub programs_passed_over: u64,
    pub second_pass_lookups: u64,
    pub second_pass_anchors_compared: u64,
}

impl ProbedWork {
    pub(super) fn parts(&self) -> u64 {
        parts_for_instructions(
            self.long_anchor_lookups
                .saturating_mul(INSTRUCTIONS_FOR_A_LONG_ANCHOR_LOOKUP)
                .saturating_add(
                    self.long_anchors_mismatched
                        .saturating_mul(INSTRUCTIONS_FOR_A_LONG_ANCHOR_MISMATCHED),
                )
                .saturating_add(
                    self.short_anchor_lookups
                        .saturating_mul(INSTRUCTIONS_FOR_A_SHORT_ANCHOR_LOOKUP),
                )
                .saturating_add(
                    self.anchor_search_steps
                        .saturating_mul(INSTRUCTIONS_FOR_AN_ANCHOR_SEARCH_STEP),
                )
                .saturating_add(
                    self.hits_tested
                        .saturating_mul(INSTRUCTIONS_FOR_A_HIT_TESTED),
                )
                .saturating_add(
                    self.programs_passed_over
                        .saturating_mul(INSTRUCTIONS_FOR_A_PROGRAM_PASSED_OVER),
                )
                .saturating_add(
                    self.second_pass_lookups
                        .saturating_mul(INSTRUCTIONS_FOR_A_SECOND_PASS_LOOKUP),
                )
                .saturating_add(
                    self.second_pass_anchors_compared
                        .saturating_mul(INSTRUCTIONS_FOR_A_SECOND_PASS_ANCHOR_COMPARED),
                ),
        )
    }
}
