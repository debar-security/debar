use crate::macro_turns::TurnsSeen;
use crate::measured_cache::StateMade;
use crate::verification::{Examined, Kept};

use super::instructions::{
    INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS, PARTS_OF_A_UNIT, as_count, parts_for_instructions,
};

const INSTRUCTIONS_FOR_A_SIGNATURE_PLACED: u64 = 60;
const INSTRUCTIONS_FOR_A_SIGNATURE_CANDIDATE: u64 = 350;
const INSTRUCTIONS_FOR_A_CANDIDATE_VERIFIED: u64 = 550;
const INSTRUCTIONS_FOR_A_MATCH_COUNTED: u64 = 1_000;
const INSTRUCTIONS_FOR_A_SUBSIGNATURE_ARMED: u64 = 50;
const INSTRUCTIONS_FOR_A_STEP_OF_A_CONDITION: u64 = 120;
const INSTRUCTIONS_FOR_A_SIGNATURE_JUDGED_UNMATCHED: u64 = 900;
const INSTRUCTIONS_FOR_A_BYTE_COMPARISON: u64 = 800;
const INSTRUCTIONS_FOR_A_PART_CHAINED: u64 = 900;
const INSTRUCTIONS_FOR_A_PART_END_WEIGHED: u64 = 60;
const INSTRUCTIONS_FOR_A_RANGE_OF_PART_ENDS_HELD: u64 = 200;
const INSTRUCTIONS_FOR_A_CANDIDATE_KEPT_WAITING: u64 = 3_000;
const INSTRUCTIONS_FOR_A_PLACE_MOVED_IN_ORDER: u64 = 80;
const INSTRUCTIONS_FOR_A_CONTAINER_SIGNATURE_READ: u64 = 500;
const INSTRUCTIONS_FOR_A_CONTAINER_SIGNATURE_TESTED: u64 = 20;
const INSTRUCTIONS_FOR_AN_AUTOMATON_OPENED: u64 = 17_000;
const INSTRUCTIONS_FOR_AN_EXPRESSION_SEARCH_STARTED: u64 = 250;
const INSTRUCTIONS_FOR_A_LAZY_SEARCH_STARTED: u64 = 450;
const INSTRUCTIONS_FOR_TURNS_BEGUN: u64 = 400;
const INSTRUCTIONS_FOR_AN_AUTOMATON_STEP: u64 = 12;
const INSTRUCTIONS_FOR_AN_AUTOMATON_LEAP: u64 = 60;
const INSTRUCTIONS_FOR_AN_AUTOMATON_STOP: u64 = 40;
const INSTRUCTIONS_FOR_A_LAZY_AUTOMATON_STEP: u64 = 14;
const INSTRUCTIONS_FOR_A_LAZY_AUTOMATON_STOP: u64 = 60;
const INSTRUCTIONS_FOR_A_POSITION_OF_THREADS: u64 = 80;
const INSTRUCTIONS_FOR_A_THREAD_VISITED: u64 = 60;
const INSTRUCTIONS_FOR_A_STATE_MADE: u64 = 2_000;
const INSTRUCTIONS_FOR_A_BYTE_OF_A_COPIED_AUTOMATON: u64 = 1;
const INSTRUCTIONS_FOR_A_BYTE_OF_AN_EXPRESSION_PARSED: u64 = 1_500;
const INSTRUCTIONS_FOR_A_STATE_COMPILED: u64 = 2_000;
const INSTRUCTIONS_FOR_ROOM_FOR_A_STATE: u64 = 10;
const INSTRUCTIONS_FOR_A_RANGE_COMPARED: u64 = 3;
const INSTRUCTIONS_FOR_A_BACKTRACKING_PROGRAM_OPENED: u64 = 2_000;
const INSTRUCTIONS_FOR_EACH_STATE_IN_A_STATE_MADE: u64 = 75;
const INSTRUCTIONS_FOR_A_TURN_TAKEN: u64 = 1_600;
const INSTRUCTIONS_FOR_A_TURN_SEEN_BY_A_GROUP: u64 = 120;
const INSTRUCTIONS_FOR_A_TURN_SEEN_BY_A_CHAIN: u64 = 350;
const INSTRUCTIONS_FOR_A_TURN_COMPLETING_A_BODY: u64 = 1_150;
const INSTRUCTIONS_FOR_A_TYPE_FOUND: u64 = 2_900;
const INSTRUCTIONS_FOR_A_TRIGGER_WEIGHED: u64 = 700;
const INSTRUCTIONS_FOR_AN_EXPRESSION_CONSIDERED: u64 = 700;
const INSTRUCTIONS_FOR_A_REQUIRED_TEXT_LOOKED_FOR: u64 = 30;
const INSTRUCTIONS_FOR_A_BYTE_OF_A_RUN_EXAMINED: u64 = 10;
const INSTRUCTIONS_FOR_A_PLACE_OF_A_RUN_TRIED: u64 = 30;
const INSTRUCTIONS_FOR_A_PLACE_OF_TEXT_TRIED: u64 = 160;
const INSTRUCTIONS_FOR_A_TEXT_COMPARED: u64 = 40;
const INSTRUCTIONS_FOR_A_BYTE_OF_TEXT_COMPARED: u64 = 8;
const INSTRUCTIONS_FOR_A_BYTE_OF_TEXT_LOOKED_AT: u64 = 8;
const INSTRUCTIONS_FOR_AN_ALTERNATIVE_COMPARED: u64 = 2;
const INSTRUCTIONS_FOR_A_BYTE_OF_TEXT_NOTED: u64 = 10;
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
    TurnsOfMacros(TurnsSeen),
    Counted,
    Armed { subsignatures: u32, steps: u32 },
    JudgedUnmatched { steps: u32 },
    BytesCompared,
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
            ranges_of_part_ends,
            places_moved,
            waits,
        } = self;
        parts_chained
            .saturating_mul(INSTRUCTIONS_FOR_A_PART_CHAINED)
            .saturating_add(part_ends_weighed.saturating_mul(INSTRUCTIONS_FOR_A_PART_END_WEIGHED))
            .saturating_add(
                ranges_of_part_ends.saturating_mul(INSTRUCTIONS_FOR_A_RANGE_OF_PART_ENDS_HELD),
            )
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
            Self::TurnsOfMacros(seen) => parts_for_instructions(
                seen.turns
                    .saturating_mul(INSTRUCTIONS_FOR_A_TURN_TAKEN)
                    .saturating_add(
                        seen.by_groups
                            .saturating_mul(INSTRUCTIONS_FOR_A_TURN_SEEN_BY_A_GROUP),
                    )
                    .saturating_add(
                        seen.by_chains
                            .saturating_mul(INSTRUCTIONS_FOR_A_TURN_SEEN_BY_A_CHAIN),
                    )
                    .saturating_add(
                        seen.completing_a_body
                            .saturating_mul(INSTRUCTIONS_FOR_A_TURN_COMPLETING_A_BODY),
                    ),
            ),
            Self::Counted => parts_for_instructions(INSTRUCTIONS_FOR_A_MATCH_COUNTED),
            Self::Armed {
                subsignatures,
                steps,
            } => parts_for_instructions(
                u64::from(subsignatures)
                    .saturating_mul(INSTRUCTIONS_FOR_A_SUBSIGNATURE_ARMED)
                    .saturating_add(
                        u64::from(steps).saturating_mul(INSTRUCTIONS_FOR_A_STEP_OF_A_CONDITION),
                    ),
            ),
            Self::JudgedUnmatched { steps } => parts_for_instructions(
                u64::from(steps)
                    .saturating_mul(INSTRUCTIONS_FOR_A_STEP_OF_A_CONDITION)
                    .saturating_add(INSTRUCTIONS_FOR_A_SIGNATURE_JUDGED_UNMATCHED),
            ),
            Self::BytesCompared => parts_for_instructions(INSTRUCTIONS_FOR_A_BYTE_COMPARISON),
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
    TriggerWeighed,
    TriggerSteps {
        steps: u32,
    },
    Considered {
        alternatives: usize,
    },
    RunLookedFor {
        examined: usize,
        places_tried: usize,
    },
    PieceLookedFor {
        bytes: usize,
        alternatives: usize,
    },
    TextLookedFor {
        units_passing_over: usize,
        places_tried: usize,
    },
    TextsCompared {
        texts: usize,
        bytes: usize,
    },
    TextNoted {
        bytes: usize,
    },
    AutomatonOpened,
    AutomatonCopied {
        bytes: usize,
    },
    TextParsed {
        bytes: usize,
    },
    TextCompiled {
        states: u32,
    },
    SearchStarted,
    RoomMadeForStates {
        states: u32,
    },
    LazySearchStarted,
    TurnsBegun,
    BacktrackingProgramOpened,
    Walked(Walked),
    StateMade(StateMade),
    ThreadsWalked {
        positions: u64,
        visits: u64,
        units_passing_over: u64,
    },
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
    pub(crate) fn units(self) -> u64 {
        self.parts() / PARTS_OF_A_UNIT
    }

    pub(crate) fn parts(self) -> u64 {
        parts_for_instructions(match self {
            Self::TriggerWeighed => INSTRUCTIONS_FOR_A_TRIGGER_WEIGHED,
            Self::TriggerSteps { steps } => {
                u64::from(steps).saturating_mul(INSTRUCTIONS_FOR_A_STEP_OF_A_CONDITION)
            }
            Self::Considered { alternatives } => as_count(alternatives)
                .saturating_mul(INSTRUCTIONS_FOR_A_REQUIRED_TEXT_LOOKED_FOR)
                .saturating_add(INSTRUCTIONS_FOR_AN_EXPRESSION_CONSIDERED),
            Self::RunLookedFor {
                examined,
                places_tried,
            } => as_count(examined)
                .saturating_mul(INSTRUCTIONS_FOR_A_BYTE_OF_A_RUN_EXAMINED)
                .saturating_add(
                    as_count(places_tried).saturating_mul(INSTRUCTIONS_FOR_A_PLACE_OF_A_RUN_TRIED),
                ),
            Self::TextLookedFor {
                units_passing_over,
                places_tried,
            } => as_count(units_passing_over)
                .saturating_mul(INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS)
                .saturating_add(
                    as_count(places_tried).saturating_mul(INSTRUCTIONS_FOR_A_PLACE_OF_TEXT_TRIED),
                ),
            Self::TextsCompared { texts, bytes } => as_count(texts)
                .saturating_mul(INSTRUCTIONS_FOR_A_TEXT_COMPARED)
                .saturating_add(
                    as_count(bytes).saturating_mul(INSTRUCTIONS_FOR_A_BYTE_OF_TEXT_COMPARED),
                ),
            Self::PieceLookedFor {
                bytes,
                alternatives,
            } => as_count(bytes).saturating_mul(
                as_count(alternatives)
                    .saturating_mul(INSTRUCTIONS_FOR_AN_ALTERNATIVE_COMPARED)
                    .saturating_add(INSTRUCTIONS_FOR_A_BYTE_OF_TEXT_LOOKED_AT),
            ),
            Self::TextNoted { bytes } => {
                as_count(bytes).saturating_mul(INSTRUCTIONS_FOR_A_BYTE_OF_TEXT_NOTED)
            }
            Self::AutomatonOpened => INSTRUCTIONS_FOR_AN_AUTOMATON_OPENED,
            Self::AutomatonCopied { bytes } => {
                as_count(bytes).saturating_mul(INSTRUCTIONS_FOR_A_BYTE_OF_A_COPIED_AUTOMATON)
            }
            Self::TextParsed { bytes } => {
                as_count(bytes).saturating_mul(INSTRUCTIONS_FOR_A_BYTE_OF_AN_EXPRESSION_PARSED)
            }
            Self::TextCompiled { states } => {
                u64::from(states).saturating_mul(INSTRUCTIONS_FOR_A_STATE_COMPILED)
            }
            Self::RoomMadeForStates { states } => {
                u64::from(states).saturating_mul(INSTRUCTIONS_FOR_ROOM_FOR_A_STATE)
            }
            Self::SearchStarted => INSTRUCTIONS_FOR_AN_EXPRESSION_SEARCH_STARTED,
            Self::LazySearchStarted => INSTRUCTIONS_FOR_A_LAZY_SEARCH_STARTED,
            Self::TurnsBegun => INSTRUCTIONS_FOR_TURNS_BEGUN,
            Self::BacktrackingProgramOpened => INSTRUCTIONS_FOR_A_BACKTRACKING_PROGRAM_OPENED,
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
            Self::ThreadsWalked {
                positions,
                visits,
                units_passing_over,
            } => positions
                .saturating_mul(INSTRUCTIONS_FOR_A_POSITION_OF_THREADS)
                .saturating_add(
                    units_passing_over.saturating_mul(INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS),
                )
                .saturating_add(visits.saturating_mul(INSTRUCTIONS_FOR_A_THREAD_VISITED)),
            Self::StateMade(StateMade {
                of_states,
                ranges_compared,
            }) => of_states
                .saturating_mul(INSTRUCTIONS_FOR_EACH_STATE_IN_A_STATE_MADE)
                .saturating_add(ranges_compared.saturating_mul(INSTRUCTIONS_FOR_A_RANGE_COMPARED))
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
