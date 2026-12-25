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
    pub armed_programs: u64,
    pub armed_at_one_position: u64,
    pub macro_subsignatures: u64,
    pub macro_matches_held_at_most: u64,
}

pub(crate) const COUNTED_FIELDS: usize = 12;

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
            armed_programs: pattern.map_or(0, |view| u64::from(view.armed_programs())),
            armed_at_one_position: pattern
                .map_or(0, |view| u64::from(view.armed_at_one_position())),
            macro_subsignatures: macros.map_or(0, |view| widened(view.macro_count())),
            macro_matches_held_at_most: macros.map_or(0, MacroSubsignatures::matches_held_at_most),
        }
    }

    #[must_use]
    pub fn and(self, other: Self) -> Self {
        let fields = self
            .fields()
            .zip(other.fields())
            .map(|(one, another)| one.saturating_add(another));
        Self::from_fields(fields)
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
            self.armed_programs,
            self.armed_at_one_position,
            self.macro_subsignatures,
            self.macro_matches_held_at_most,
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
            armed_programs: next(),
            armed_at_one_position: next(),
            macro_subsignatures: next(),
            macro_matches_held_at_most: next(),
        }
    }
}
