use debar_image::LazyExpression;

use crate::expression_search::{
    ExpressionSearchFailure, FirstMatch, HeldSubject, OneStartCache, end_of_the_match_starting_at,
};
use crate::expression_threads::{StepsShared, bytes_a_match_may_start_with};
use crate::searched_work::SearchedWork;
use crate::text_finder::TextFinder;
use crate::wanted_bytes::WantedBytes;
use crate::work_meter::ExpressionWork;

const BYTES_BETWEEN_CHARGES: usize = 64 * 1024;

pub(crate) struct StartsTried<'a> {
    object: &'a [u8],
    first_texts: Option<TextFinder<'a>>,
    may_start: Option<WantedBytes>,
    cache: OneStartCache,
}

impl<'a> StartsTried<'a> {
    pub(crate) fn of(
        expression: &LazyExpression,
        (object, first_texts): (&'a [u8], &'a [Vec<u8>]),
        steps: &StepsShared,
    ) -> Self {
        Self {
            object,
            first_texts: TextFinder::of(first_texts),
            may_start: bytes_a_match_may_start_with(expression.forward().get_nfa()),
            cache: OneStartCache::sharing(steps),
        }
    }

    pub(crate) async fn first_match_from(
        &mut self,
        expression: &LazyExpression,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        let Some(may_start) = self.may_start else {
            return Ok(FirstMatch::NotKnown);
        };
        let mut from = from;
        while let Some(start) = self.next_start(may_start, from, searched).await? {
            let end = end_of_the_match_starting_at(
                expression,
                &mut self.cache,
                &mut HeldSubject(self.object),
                start,
                searched,
            )
            .await?;
            if let Some(end) = end {
                return Ok(FirstMatch::Known(Some((start, end))));
            }
            from = start.saturating_add(1);
            searched.next_turn().await;
        }
        Ok(FirstMatch::Known(None))
    }

    async fn next_start(
        &self,
        may_start: WantedBytes,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<usize>, ExpressionSearchFailure> {
        if let Some(first_texts) = &self.first_texts {
            return first_texts.next(self.object, from, searched).await;
        }
        let mut from = from;
        while let Some(ahead) = self.object.get(from..).filter(|ahead| !ahead.is_empty()) {
            let step = ahead.get(..BYTES_BETWEEN_CHARGES).unwrap_or(ahead);
            let passed = may_start.first_in(step);
            searched.expression_worked(ExpressionWork::TextLookedFor {
                units_passing_over: passed
                    .unwrap_or(step.len())
                    .div_ceil(may_start.bytes_passed_over_for_a_unit()),
                places_tried: 1,
            })?;
            if let Some(passed) = passed {
                return Ok(Some(from.saturating_add(passed)));
            }
            from = from.saturating_add(step.len());
            searched.next_turn().await;
        }
        Ok(None)
    }
}
