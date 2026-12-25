use debar_image::{InnerText, LazyExpression};

use crate::expression_search::{
    ExpressionSearchFailure, FirstMatch, HeldSubject, OneStartCache, end_of_the_match_starting_at,
    start_furthest_back_from,
};
use crate::expression_threads::StepsShared;
use crate::measured_cache::MeasuredCache;
use crate::searched_work::SearchedWork;
use crate::text_finder::TextFinder;
use crate::work_meter::ExpressionWork;

#[derive(Clone, Copy)]
struct TextMet {
    at: usize,
    furthest_back: Option<usize>,
}

pub(crate) struct StartsBeforeText<'a> {
    inner: InnerText,
    texts: TextFinder<'a>,
    object: &'a [u8],
    next_text_from: usize,
    text_ahead: Option<usize>,
    met: Vec<TextMet>,
    cache: MeasuredCache,
    from_a_start: OneStartCache,
}

impl<'a> StartsBeforeText<'a> {
    pub(crate) fn of(
        inner: InnerText,
        texts: TextFinder<'a>,
        object: &'a [u8],
        searched_from: usize,
        steps: &StepsShared,
    ) -> Self {
        Self {
            cache: MeasuredCache::of(&inner.before),
            inner,
            texts,
            object,
            next_text_from: searched_from,
            text_ahead: None,
            met: Vec::new(),
            from_a_start: OneStartCache::sharing(steps),
        }
    }

    pub(crate) async fn first_match_from(
        &mut self,
        expression: &LazyExpression,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        self.cache.search_begun();
        loop {
            let earliest = self.earliest_from(from, searched).await;
            if self.cache.gave_up() {
                return Ok(FirstMatch::NotKnown);
            }
            let Some(start) = earliest? else {
                return Ok(FirstMatch::Known(None));
            };
            let end = end_of_the_match_starting_at(
                expression,
                &mut self.from_a_start,
                &mut HeldSubject(self.object),
                start,
                searched,
            )
            .await?;
            if let Some(end) = end {
                return Ok(FirstMatch::Known(Some((start, end))));
            }
            self.no_match_starts_at(start, searched)?;
            searched.next_turn().await;
        }
    }

    async fn earliest_from(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<usize>, ExpressionSearchFailure> {
        let mut number = self.met.partition_point(|text| text.at < from);
        let first = number;
        let mut earliest = None;
        while let Some(text) = self.text_numbered(number, from, searched).await? {
            if self.starts_no_earlier_than(text, earliest) {
                break;
            }
            earliest = [earliest, text.furthest_back].into_iter().flatten().min();
            if earliest == Some(from) {
                break;
            }
            number = number.saturating_add(1);
        }
        texts_gone_over(number.saturating_sub(first), searched)?;
        Ok(earliest)
    }

    fn no_match_starts_at(
        &mut self,
        start: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<(), ExpressionSearchFailure> {
        let first = self.met.partition_point(|text| text.at < start);
        let texts = self.met.get_mut(first..).unwrap_or_default();
        for text in &mut *texts {
            if text.furthest_back == Some(start) {
                text.furthest_back = None;
            }
        }
        texts_gone_over(texts.len(), searched)
    }

    fn starts_no_earlier_than(&self, text: TextMet, earliest: Option<usize>) -> bool {
        let furthest_back = self
            .inner
            .longest_before
            .and_then(|longest| text.at.checked_sub(longest));
        matches!((furthest_back, earliest), (Some(back), Some(start)) if back >= start)
    }

    async fn text_numbered(
        &mut self,
        number: usize,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<TextMet>, ExpressionSearchFailure> {
        while self.met.len() <= number {
            let Some(at) = self.next_text(from, searched)? else {
                return Ok(None);
            };
            let furthest_back = self.furthest_back((from, at), searched).await?;
            self.text_ahead = None;
            self.met.push(TextMet { at, furthest_back });
            searched.next_turn().await;
        }
        let Some(text) = self.met.get(number).copied() else {
            return Ok(None);
        };
        if text.furthest_back.is_none_or(|start| start >= from) {
            return Ok(Some(text));
        }
        let again = TextMet {
            furthest_back: self.furthest_back((from, text.at), searched).await?,
            ..text
        };
        if let Some(text) = self.met.get_mut(number) {
            *text = again;
        }
        searched.next_turn().await;
        Ok(Some(again))
    }

    async fn furthest_back(
        &mut self,
        (from, at): (usize, usize),
        searched: &SearchedWork<'_>,
    ) -> Result<Option<usize>, ExpressionSearchFailure> {
        start_furthest_back_from(
            &self.inner.before,
            &mut self.cache,
            &mut HeldSubject(self.object),
            (from, at),
            searched,
        )
        .await
    }

    fn next_text(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<usize>, ExpressionSearchFailure> {
        if self.text_ahead.is_none_or(|at| at < from) {
            self.next_text_from = self.next_text_from.max(from);
            self.text_ahead = self
                .texts
                .next(self.object, self.next_text_from, searched)?;
            self.next_text_from = self
                .text_ahead
                .map_or(self.object.len(), |at| at.saturating_add(1));
        }
        Ok(self.text_ahead)
    }
}

fn texts_gone_over(
    texts: usize,
    searched: &SearchedWork<'_>,
) -> Result<(), ExpressionSearchFailure> {
    searched.expression_worked(ExpressionWork::TextLookedFor {
        units_passing_over: texts,
        places_tried: 0,
    })?;
    Ok(())
}
