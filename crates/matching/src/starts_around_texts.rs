use debar_image::{ExpressionTexts, LazyExpression};

use crate::expression_search::{ExpressionSearchFailure, FirstMatch};
use crate::expression_threads::StepsShared;
use crate::measured_cache::needs_more_than_a_cache_holds;
use crate::searched_work::SearchedWork;
use crate::starts_before_text::StartsBeforeText;
use crate::texts_ahead::TextsAhead;
use crate::work_meter::ExpressionWork;

pub(crate) struct StartsAroundTexts<'a> {
    object: &'a [u8],
    texts: &'a ExpressionTexts,
    steps: StepsShared,
    is_compiled: bool,
    before_the_rarest: Option<StartsBeforeText<'a>>,
}

impl<'a> StartsAroundTexts<'a> {
    pub(crate) const fn of(
        texts: &'a ExpressionTexts,
        object: &'a [u8],
        steps: StepsShared,
    ) -> Self {
        Self {
            object,
            texts,
            steps,
            is_compiled: false,
            before_the_rarest: None,
        }
    }

    pub(crate) async fn first_match_from(
        &mut self,
        expression: &LazyExpression,
        ahead: &TextsAhead<'a>,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        if !self.is_compiled {
            if !needs_more_than_a_cache_holds(expression.forward()) {
                self.before_the_rarest = self.compiled(ahead, from, searched).await?;
            }
            self.is_compiled = true;
        }
        match &mut self.before_the_rarest {
            Some(starts) => starts.first_match_from(expression, from, searched).await,
            None => Ok(FirstMatch::NotKnown),
        }
    }

    async fn compiled(
        &self,
        ahead: &TextsAhead<'a>,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<StartsBeforeText<'a>>, ExpressionSearchFailure> {
        let Some(rarest) = ahead.rarest_inside(from, searched).await? else {
            return Ok(None);
        };
        let Some(inner) = self.texts.before(rarest.required) else {
            return Ok(None);
        };
        let states = inner.before.get_nfa().states().len();
        searched.expression_worked(ExpressionWork::TextCompiled {
            states: u32::try_from(states).unwrap_or(u32::MAX),
        })?;
        Ok(Some(StartsBeforeText::of(
            inner,
            rarest.text,
            self.object,
            from,
            &self.steps,
        )))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use debar_image::texts_of;

    use super::StartsAroundTexts;
    use crate::expression_search::without_turns;
    use crate::expression_threads::StepsShared;
    use crate::searched_work::SearchedWork;
    use crate::texts_ahead::TextsAhead;
    use crate::work_meter::WorkMeter;

    #[test]
    fn compiling_what_comes_before_the_rarest_text_is_charged_by_its_size() {
        let object = b"aaaaa#";
        let charged = |expression: &str| {
            let texts = texts_of(expression).unwrap();
            let ahead = TextsAhead::of(&texts.in_order, object);
            let work = WorkMeter::unlimited();
            let around = StartsAroundTexts::of(&texts, object, StepsShared::default());
            assert!(
                without_turns(around.compiled(&ahead, 0, &SearchedWork::charging(&work)))
                    .unwrap()
                    .is_some()
            );
            work.spent()
        };
        let short = charged("[a-c]{10}#");
        let long = charged("[a-c]{5000}#");
        assert!(long > short.saturating_mul(20), "{short} and {long}");
    }
}
