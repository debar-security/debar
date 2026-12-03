use crate::backtracking_search::BacktrackingBounds;
use crate::second_pass_search::DEFAULT_SECOND_PASS_PROGRAMS;
use crate::whole_object::DEFAULT_WHOLE_OBJECT_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchingBounds {
    pub backtracking: BacktrackingBounds,
    pub whole_object_bytes: Option<u64>,
    pub second_pass_programs: Option<u64>,
}

impl MatchingBounds {
    pub const DEFAULT: Self = Self {
        backtracking: BacktrackingBounds::DEFAULT,
        whole_object_bytes: Some(DEFAULT_WHOLE_OBJECT_BYTES),
        second_pass_programs: Some(DEFAULT_SECOND_PASS_PROGRAMS),
    };
}

impl Default for MatchingBounds {
    fn default() -> Self {
        Self::DEFAULT
    }
}
