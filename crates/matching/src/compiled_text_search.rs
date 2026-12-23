use debar_image::{ExpressionTexts, LazyExpression};
use regex_automata::Anchored;

use crate::expression_search::{
    ExpressionSearchFailure, FirstMatch, LazyExpressionCache, SearchedBytes, ends_only_at_the_end,
    search_by_threads, search_lazily,
};
use crate::searched_work::SearchedWork;
use crate::starts_before_text::StartsBeforeText;
use crate::starts_tried::StartsTried;
use crate::waste_allowance::WasteAllowance;
use crate::work_meter::{ExpressionWork, PARTS_OF_A_LAZY_STEP};

const STEPS_WASTED_FOR_A_BYTE_REACHED: u64 = 2;

pub(crate) struct CompiledTextSearch<'a> {
    expression: &'a LazyExpression,
    cache: LazyExpressionCache,
    anchored: Anchored,
    around_text: Option<StartsBeforeText<'a>>,
    at_each_start: Option<StartsTried<'a>>,
    allowance: WasteAllowance,
}

impl<'a> CompiledTextSearch<'a> {
    pub(crate) fn of(expression: &'a LazyExpression, anchored: Anchored) -> Self {
        Self {
            expression,
            cache: LazyExpressionCache::of(expression),
            anchored,
            around_text: None,
            at_each_start: None,
            allowance: WasteAllowance::of(
                0,
                STEPS_WASTED_FOR_A_BYTE_REACHED * PARTS_OF_A_LAZY_STEP,
            ),
        }
    }

    pub(crate) fn in_a_held_object(
        self,
        object: &'a [u8],
        texts: &'a ExpressionTexts,
        from: usize,
    ) -> Self {
        if self.anchored != Anchored::No || ends_only_at_the_end(self.expression) {
            return self;
        }
        let states = self.expression.forward().get_nfa().states().len();
        let parts_compiling_it = ExpressionWork::TextCompiled {
            states: u32::try_from(states).unwrap_or(u32::MAX),
        }
        .parts();
        Self {
            around_text: texts
                .inside
                .as_ref()
                .and_then(|inside| StartsBeforeText::of(inside, object, from)),
            at_each_start: Some(StartsTried::of(self.expression, (object, &texts.first))),
            allowance: WasteAllowance::of(
                parts_compiling_it,
                STEPS_WASTED_FOR_A_BYTE_REACHED * PARTS_OF_A_LAZY_STEP,
            ),
            ..self
        }
    }

    pub(crate) fn first_match_from(
        &mut self,
        subject: &mut impl SearchedBytes,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<(usize, usize)>, ExpressionSearchFailure> {
        let from = match self.first_match_by_shortcuts(from, searched)? {
            FirstMatch::Known(found) => return Ok(found),
            FirstMatch::NoneBefore(start) => start,
            FirstMatch::ByThreadsFrom(start) => {
                return self.first_match_by_threads(subject, start, searched);
            }
        };
        let charged_before = searched.charged_parts();
        let lazily = search_lazily(
            self.expression,
            &mut self.cache,
            subject,
            from,
            self.anchored,
            searched,
        )?;
        self.went_without_shortcuts_since(charged_before, searched);
        if let FirstMatch::Known(found) = lazily {
            return Ok(found);
        }
        match self.first_match_by_shortcuts(from, searched)? {
            FirstMatch::Known(found) => Ok(found),
            FirstMatch::NoneBefore(start) | FirstMatch::ByThreadsFrom(start) => {
                self.first_match_by_threads(subject, start, searched)
            }
        }
    }

    fn first_match_by_shortcuts(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        if let Some(around_text) = &mut self.around_text
            && !around_text.is_a_text_met_from(from, searched)?
        {
            return Ok(FirstMatch::Known(None));
        }
        let text_is_first = self
            .at_each_start
            .as_ref()
            .is_none_or(|starts| !starts.are_told_by_their_text())
            && self
                .around_text
                .as_ref()
                .is_some_and(StartsBeforeText::reaches_a_bounded_way_back);
        let shortcuts = if text_is_first {
            [Self::around_the_text, Self::at_each_start]
        } else {
            [Self::at_each_start, Self::around_the_text]
        };
        let mut from = from;
        for first_match_by in shortcuts {
            match first_match_by(self, from, searched)? {
                FirstMatch::NoneBefore(start) => from = start,
                ended => return Ok(ended),
            }
        }
        Ok(FirstMatch::NoneBefore(from))
    }

    fn first_match_by_threads(
        &mut self,
        subject: &mut impl SearchedBytes,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<(usize, usize)>, ExpressionSearchFailure> {
        let charged_before = searched.charged_parts();
        let found = search_by_threads(
            self.expression,
            &mut self.cache,
            subject,
            from,
            self.anchored,
            searched,
        )?;
        self.went_without_shortcuts_since(charged_before, searched);
        Ok(found)
    }

    fn went_without_shortcuts_since(&mut self, charged_before: u64, searched: &SearchedWork<'_>) {
        let parts = searched.charged_parts().saturating_sub(charged_before);
        self.allowance.went_without_for(parts);
    }

    fn around_the_text(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        match &mut self.around_text {
            Some(starts) => starts.first_match_from(
                (self.expression, &mut self.cache),
                &mut self.allowance,
                from,
                searched,
            ),
            None => Ok(FirstMatch::NoneBefore(from)),
        }
    }

    fn at_each_start(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        match &self.at_each_start {
            Some(starts) => starts.first_match_from(
                (self.expression, &mut self.cache),
                &mut self.allowance,
                from,
                searched,
            ),
            None => Ok(FirstMatch::NoneBefore(from)),
        }
    }
}
