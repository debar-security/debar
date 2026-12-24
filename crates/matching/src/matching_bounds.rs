use crate::backtracking_search::BacktrackingBounds;
use crate::pattern_scan::DEFAULT_QUEUED_REACH;
use crate::second_pass_search::DEFAULT_SECOND_PASS_PROGRAMS;
use crate::whole_object::DEFAULT_WHOLE_OBJECT_BYTES;

pub const DEFAULT_WAITING_CANDIDATES: u64 = 32_768;
pub const BYTES_FOR_A_WAITING_CANDIDATE: u64 = 320;
pub const DEFAULT_HELD_TYPE_FINDS: u64 = 131_072;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchingBounds {
    pub backtracking: BacktrackingBounds,
    pub whole_object_bytes: Option<u64>,
    pub second_pass_programs: Option<u64>,
    pub queued_reach: Option<u64>,
    pub waiting_candidates: Option<u64>,
    pub held_type_finds: Option<u64>,
}

impl MatchingBounds {
    pub const DEFAULT: Self = Self {
        backtracking: BacktrackingBounds::DEFAULT,
        whole_object_bytes: Some(DEFAULT_WHOLE_OBJECT_BYTES),
        second_pass_programs: Some(DEFAULT_SECOND_PASS_PROGRAMS),
        queued_reach: Some(DEFAULT_QUEUED_REACH),
        waiting_candidates: Some(DEFAULT_WAITING_CANDIDATES),
        held_type_finds: Some(DEFAULT_HELD_TYPE_FINDS),
    };
}

impl Default for MatchingBounds {
    fn default() -> Self {
        Self::DEFAULT
    }
}
