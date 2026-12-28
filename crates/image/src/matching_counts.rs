use crate::logical_group::LogicalGroup;
use crate::macro_subsignatures::MacroSubsignatures;
use crate::pattern_group::PatternGroup;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MatchingCounts {
    pub pattern_signatures: u64,
    pub programs_at_one_position: u64,
    pub positional_programs: u64,
    pub subsignatures: u64,
    pub logical_signatures: u64,
    pub counted_subsignatures: u64,
    pub counted_matches_at_most: u64,
    pub program_trigger_subsignatures: u64,
    pub program_trigger_place_bytes: u64,
    pub armed_programs: u64,
    pub armed_at_one_position: u64,
    pub macro_subsignatures: u64,
    pub parts_before_macros: u64,
    pub macro_matches_at_one_start: u64,
    pub macro_match_reach: u64,
    pub window_overlap: u64,
    pub part_ends_in_reach: u64,
}

pub(crate) const COUNTED_FIELDS: usize = 17;

impl MatchingCounts {
    #[must_use]
    pub fn of_a_group(
        pattern: Option<&PatternGroup<'_>>,
        logical: Option<&LogicalGroup<'_>>,
        macros: Option<&MacroSubsignatures<'_>>,
    ) -> Self {
        let widened = |count: usize| u64::try_from(count).unwrap_or(u64::MAX);
        Self {
            pattern_signatures: pattern.map_or(0, |view| widened(view.all_signature_count())),
            programs_at_one_position: pattern
                .map_or(0, |view| u64::from(view.programs_at_one_position())),
            positional_programs: pattern.map_or(0, |view| widened(view.positional_program_count())),
            subsignatures: logical.map_or(0, |view| widened(view.subsignature_count())),
            logical_signatures: logical.map_or(0, |view| widened(view.signature_count())),
            counted_subsignatures: logical
                .map_or(0, |view| u64::from(view.counted_subsignature_count())),
            counted_matches_at_most: logical.map_or(0, LogicalGroup::counted_matches_at_most),
            program_trigger_subsignatures: logical
                .map_or(0, LogicalGroup::program_trigger_subsignature_count),
            program_trigger_place_bytes: logical
                .map_or(0, LogicalGroup::program_trigger_place_bytes),
            armed_programs: pattern.map_or(0, |view| u64::from(view.armed_programs())),
            armed_at_one_position: pattern
                .map_or(0, |view| u64::from(view.armed_at_one_position())),
            macro_subsignatures: macros.map_or(0, |view| widened(view.macro_count())),
            parts_before_macros: macros.map_or(0, |view| widened(view.part_count())),
            macro_matches_at_one_start: macros
                .map_or(0, |view| u64::from(view.matches_at_one_start())),
            macro_match_reach: macros.map_or(0, |view| u64::from(view.match_reach())),
            window_overlap: pattern
                .and_then(PatternGroup::report_windows)
                .map_or(0, |windows| u64::from(windows.overlap)),
            part_ends_in_reach: pattern.map_or(0, PatternGroup::part_ends_in_reach),
        }
    }

    #[must_use]
    pub fn and(self, other: Self) -> Self {
        let fields = self
            .fields()
            .zip(other.fields())
            .map(|(one, another)| one.saturating_add(another));
        Self {
            window_overlap: self.window_overlap.max(other.window_overlap),
            ..Self::from_fields(fields)
        }
    }

    #[must_use]
    pub fn within(self, declared: Self) -> bool {
        self.fields()
            .zip(declared.fields())
            .all(|(held, at_most)| held <= at_most)
    }

    pub(crate) fn fields(self) -> impl Iterator<Item = u64> {
        [
            self.pattern_signatures,
            self.programs_at_one_position,
            self.positional_programs,
            self.subsignatures,
            self.logical_signatures,
            self.counted_subsignatures,
            self.counted_matches_at_most,
            self.program_trigger_subsignatures,
            self.program_trigger_place_bytes,
            self.armed_programs,
            self.armed_at_one_position,
            self.macro_subsignatures,
            self.parts_before_macros,
            self.macro_matches_at_one_start,
            self.macro_match_reach,
            self.window_overlap,
            self.part_ends_in_reach,
        ]
        .into_iter()
    }

    pub(crate) fn from_fields(mut fields: impl Iterator<Item = u64>) -> Self {
        let mut next = || fields.next().unwrap_or(0);
        Self {
            pattern_signatures: next(),
            programs_at_one_position: next(),
            positional_programs: next(),
            subsignatures: next(),
            logical_signatures: next(),
            counted_subsignatures: next(),
            counted_matches_at_most: next(),
            program_trigger_subsignatures: next(),
            program_trigger_place_bytes: next(),
            armed_programs: next(),
            armed_at_one_position: next(),
            macro_subsignatures: next(),
            parts_before_macros: next(),
            macro_matches_at_one_start: next(),
            macro_match_reach: next(),
            window_overlap: next(),
            part_ends_in_reach: next(),
        }
    }
}
