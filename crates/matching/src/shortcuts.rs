use std::ops::ControlFlow;

use debar_image::{ExpressionTexts, LazyExpression};
use debar_platform::input::InputError;

use crate::expression_search::{
    ExpressionSearchFailure, FirstMatch, HeldSubject, OneStartCache, SearchedBytes,
};
use crate::searched_work::SearchedWork;
use crate::starts_around_texts::StartsAroundTexts;
use crate::starts_tried::StartsTried;
use crate::waste_allowance::WasteAllowance;
use crate::work_meter::ExpressionWork;

const SHORTCUTS: u64 = 2;
const BYTES_SEARCHED_BETWEEN_TWO_LOOKS_AT_THE_SHORTCUTS: usize = 1024;

pub(crate) struct Shortcuts<'a> {
    expression: &'a LazyExpression,
    object: &'a [u8],
    cache: OneStartCache,
    around_text: StartsAroundTexts<'a>,
    at_each_start: StartsTried<'a>,
    for_starts: WasteAllowance,
    for_the_text: WasteAllowance,
    parts_at_first: u64,
}

impl<'a> Shortcuts<'a> {
    pub(crate) fn of(
        expression: &'a LazyExpression,
        object: &'a [u8],
        texts: &'a ExpressionTexts,
    ) -> Self {
        let states = expression.forward().get_nfa().states().len();
        let compiling_it = ExpressionWork::TextCompiled {
            states: u32::try_from(states).unwrap_or(u32::MAX),
        };
        let parts_at_first = compiling_it.parts() / SHORTCUTS;
        Self {
            expression,
            object,
            cache: OneStartCache::default(),
            around_text: StartsAroundTexts::of(texts, object),
            at_each_start: StartsTried::of(expression, (object, &texts.first)),
            for_starts: WasteAllowance::of(parts_at_first),
            for_the_text: WasteAllowance::of(parts_at_first),
            parts_at_first,
        }
    }

    pub(crate) const fn cache(&self) -> &OneStartCache {
        &self.cache
    }

    pub(crate) fn first_match_from(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        if !self.around_text.texts_are_ahead_of(from, searched)? {
            return Ok(FirstMatch::Known(None));
        }
        let shortcuts = if self.around_text.go_first(from, searched)? {
            [Self::around_the_text, Self::at_each_start]
        } else {
            [Self::at_each_start, Self::around_the_text]
        };
        let mut from = from;
        for first_match_by in shortcuts {
            let ended = first_match_by(self, from, searched)?;
            searched.may_cost(u64::MAX);
            match ended {
                FirstMatch::NoneBefore(start) => from = start,
                known @ FirstMatch::Known(_) => return Ok(known),
            }
        }
        Ok(FirstMatch::NoneBefore(from))
    }

    fn around_the_text(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        self.around_text.first_match_from(
            (self.expression, &mut self.cache),
            &mut self.for_the_text,
            from,
            searched,
        )
    }

    fn at_each_start(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        self.at_each_start.first_match_from(
            (self.expression, &mut self.cache),
            &mut self.for_starts,
            from,
            searched,
        )
    }

    const fn went_without_for(&mut self, parts: u64) {
        self.for_starts.went_without_for(parts);
        self.for_the_text.went_without_for(parts);
    }

    fn a_byte_without_costs(&mut self, parts: u64) {
        self.for_starts.a_byte_without_costs(parts);
        self.for_the_text.a_byte_without_costs(parts);
    }

    fn parts_left(&self) -> u64 {
        self.for_starts
            .parts_left()
            .max(self.for_the_text.parts_left())
    }
}

pub(crate) struct ObjectWithShortcuts<'s, 'a, 'w> {
    shortcuts: &'s mut Shortcuts<'a>,
    searched: &'s SearchedWork<'w>,
    parts_told: u64,
    parts_to_go_on_with: u64,
    from: usize,
    by_a_shortcut: Option<Result<FirstMatch, ExpressionSearchFailure>>,
}

impl<'s, 'a, 'w> ObjectWithShortcuts<'s, 'a, 'w> {
    pub(crate) const fn of(
        shortcuts: &'s mut Shortcuts<'a>,
        searched: &'s SearchedWork<'w>,
    ) -> Self {
        Self {
            parts_told: searched.charged_parts(),
            parts_to_go_on_with: shortcuts.parts_at_first,
            shortcuts,
            searched,
            from: 0,
            by_a_shortcut: None,
        }
    }

    pub(crate) fn unless_a_shortcut_is_first(
        &mut self,
        from: usize,
        mut search: impl FnMut(&mut Self, usize) -> Result<FirstMatch, ExpressionSearchFailure>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        self.from = from;
        loop {
            let from = self.from;
            let found = search(self, from);
            self.tell_the_shortcuts_what_was_spent();
            match self.by_a_shortcut.take() {
                None => return found,
                Some(Ok(FirstMatch::NoneBefore(start))) => self.from = start,
                Some(ended) => return ended,
            }
        }
    }

    fn tell_the_shortcuts_what_was_spent(&mut self) -> u64 {
        let charged = self.searched.charged_parts();
        let parts = charged.saturating_sub(self.parts_told);
        self.shortcuts.went_without_for(parts);
        self.parts_told = charged;
        parts
    }

    fn goes_on_at(&mut self, at: usize, bytes_searched: usize) -> ControlFlow<()> {
        let parts = self.tell_the_shortcuts_what_was_spent();
        let bytes = u64::try_from(bytes_searched).unwrap_or(u64::MAX);
        self.shortcuts
            .a_byte_without_costs(parts.checked_div(bytes).unwrap_or(0));
        if self.shortcuts.parts_left() < self.parts_to_go_on_with {
            return ControlFlow::Continue(());
        }
        self.parts_to_go_on_with = self.parts_to_go_on_with.saturating_mul(2);
        let ended = self.shortcuts.first_match_from(self.from, self.searched);
        self.parts_told = self.searched.charged_parts();
        if let Ok(FirstMatch::NoneBefore(start)) = ended {
            if start > self.from {
                self.parts_to_go_on_with = self.shortcuts.parts_at_first;
            }
            self.from = self.from.max(start);
            if start <= at {
                return ControlFlow::Continue(());
            }
        }
        self.by_a_shortcut = Some(ended);
        ControlFlow::Break(())
    }
}

impl SearchedBytes for ObjectWithShortcuts<'_, '_, '_> {
    fn length(&self) -> usize {
        self.shortcuts.object.len()
    }

    fn byte(&mut self, at: usize) -> Result<Option<u8>, InputError> {
        HeldSubject(self.shortcuts.object).byte(at)
    }

    fn visit_forward(
        &mut self,
        from: usize,
        mut visit: impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), InputError> {
        let object = self.shortcuts.object;
        let mut at = from;
        for bytes in object
            .get(from..)
            .unwrap_or_default()
            .chunks(BYTES_SEARCHED_BETWEEN_TWO_LOOKS_AT_THE_SHORTCUTS)
        {
            if visit(bytes).is_break() {
                break;
            }
            at = at.saturating_add(bytes.len());
            if self.goes_on_at(at, bytes.len()).is_break() {
                break;
            }
        }
        Ok(())
    }

    fn visit_backward(
        &mut self,
        from: usize,
        to: usize,
        visit: impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), InputError> {
        HeldSubject(self.shortcuts.object).visit_backward(from, to, visit)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use debar_image::{compile_text_lazily, texts_of};

    use super::{ObjectWithShortcuts, Shortcuts};
    use crate::expression_search::{FirstMatch, SearchedBytes};
    use crate::searched_work::SearchedWork;
    use crate::work_meter::{ExpressionWork, WorkMeter};

    #[test]
    fn the_whole_search_begins_again_at_the_first_place_a_shortcut_left_open() {
        let expression = "[a-z]{0,9}once[a-z]{0,9}";
        let compiled = compile_text_lazily(expression).unwrap();
        let texts = texts_of(expression).unwrap();
        let mut shortcuts = Shortcuts::of(&compiled, b"at once", &texts);
        let work = WorkMeter::unlimited();
        let searched = SearchedWork::charging(&work);
        let mut object = ObjectWithShortcuts::of(&mut shortcuts, &searched);
        let mut begun_at = Vec::new();
        let ended = object
            .unless_a_shortcut_is_first(0, |object, from| {
                begun_at.push(from);
                if from < 3 {
                    object.by_a_shortcut = Some(Ok(FirstMatch::NoneBefore(3)));
                }
                Ok(FirstMatch::Known(None))
            })
            .unwrap();
        assert_eq!(ended, FirstMatch::Known(None));
        assert_eq!(begun_at, [0, 3]);
    }

    #[test]
    fn a_shortcut_is_not_paid_for_what_it_spent_itself() {
        let expression = "[a-z]{0,9}once[a-z]{0,9}[0-9]";
        let compiled = compile_text_lazily(expression).unwrap();
        let texts = texts_of(expression).unwrap();
        let bytes = b"once upon a time ".repeat(400);
        let mut shortcuts = Shortcuts::of(&compiled, &bytes, &texts);
        let work = WorkMeter::unlimited();
        let searched = SearchedWork::charging(&work);
        let mut object = ObjectWithShortcuts::of(&mut shortcuts, &searched);
        searched
            .expression_worked(ExpressionWork::TextCompiled { states: 100_000 })
            .unwrap();
        let before = searched.charged_parts();
        object
            .visit_forward(0, |_| std::ops::ControlFlow::Continue(()))
            .unwrap();
        assert!(searched.charged_parts() > before);
        assert_eq!(object.parts_told, searched.charged_parts());
    }
}
