use debar_image::{InnerText, LazyExpression};
use regex_automata::Anchored;

use crate::expression_search::{
    ExpressionSearchFailure, LazyExpressionCache, SearchedBytes, ends_only_at_the_end,
    search_lazily,
};
use crate::searched_work::SearchedWork;
use crate::starts_before_text::{MatchAroundText, StartsBeforeText};
use crate::starts_tried::{StartsTried, StartsTriedEnd};

pub(crate) struct CompiledTextSearch<'a> {
    expression: &'a LazyExpression,
    cache: LazyExpressionCache,
    anchored: Anchored,
    around_text: Option<StartsBeforeText<'a>>,
    at_each_start: Option<StartsTried<'a>>,
}

impl<'a> CompiledTextSearch<'a> {
    pub(crate) fn of(expression: &'a LazyExpression, anchored: Anchored) -> Self {
        Self {
            expression,
            cache: LazyExpressionCache::of(expression),
            anchored,
            around_text: None,
            at_each_start: None,
        }
    }

    pub(crate) fn in_a_held_object(
        self,
        object: &'a [u8],
        inner: Option<&'a InnerText>,
        from: usize,
    ) -> Self {
        if self.anchored != Anchored::No || ends_only_at_the_end(self.expression) {
            return self;
        }
        Self {
            around_text: inner.map(|inner| StartsBeforeText::of(inner, object, from)),
            at_each_start: Some(StartsTried::of(self.expression, object)),
            ..self
        }
    }

    pub(crate) fn first_match_from(
        &mut self,
        subject: &mut impl SearchedBytes,
        from: usize,
        searched: &mut SearchedWork<'_>,
    ) -> Result<Option<(usize, usize)>, ExpressionSearchFailure> {
        let text_is_first = self
            .around_text
            .as_ref()
            .is_some_and(StartsBeforeText::reaches_a_bounded_way_back);
        if text_is_first
            && let MatchAroundText::Known(found) = self.around(subject, from, searched)?
        {
            return Ok(found);
        }
        let mut from = from;
        if let Some(starts) = &mut self.at_each_start {
            match starts.first_match_from((self.expression, &mut self.cache), from, searched)? {
                StartsTriedEnd::Known(found) => return Ok(found),
                StartsTriedEnd::NoneBefore(start) => from = start,
            }
        }
        if !text_is_first
            && let MatchAroundText::Known(found) = self.around(subject, from, searched)?
        {
            return Ok(found);
        }
        search_lazily(
            self.expression,
            &mut self.cache,
            subject,
            from,
            self.anchored,
            searched,
        )
    }

    fn around(
        &mut self,
        subject: &mut impl SearchedBytes,
        from: usize,
        searched: &mut SearchedWork<'_>,
    ) -> Result<MatchAroundText, ExpressionSearchFailure> {
        match &mut self.around_text {
            Some(starts) => {
                starts.first_match_from((self.expression, &mut self.cache), subject, from, searched)
            }
            None => Ok(MatchAroundText::NotKnown),
        }
    }
}
