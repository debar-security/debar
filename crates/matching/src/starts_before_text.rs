use std::collections::VecDeque;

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

const MOST_TEXTS_KEPT: usize = 64 * 1024;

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
    met: VecDeque<TextMet>,
    keeps_too_many: bool,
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
            met: VecDeque::new(),
            keeps_too_many: false,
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
        self.keeps_too_many = false;
        loop {
            let earliest = self.earliest_from(from, searched).await;
            if self.cache.gave_up() || self.keeps_too_many {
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
        let kept = self.met.len();
        while self
            .met
            .pop_front_if(|text| text.at < from || text.furthest_back.is_none())
            .is_some()
        {}
        let passed = kept.saturating_sub(self.met.len());
        let mut number = 0usize;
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
        texts_gone_over(number.saturating_add(passed), searched)?;
        Ok(earliest)
    }

    fn no_match_starts_at(
        &mut self,
        start: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<(), ExpressionSearchFailure> {
        for text in &mut self.met {
            if text.furthest_back == Some(start) {
                text.furthest_back = None;
            }
        }
        texts_gone_over(self.met.len(), searched)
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
            if self.met.len() >= MOST_TEXTS_KEPT {
                self.keeps_too_many = true;
                return Ok(None);
            }
            let Some(at) = self.next_text(from, searched).await? else {
                return Ok(None);
            };
            let furthest_back = self.furthest_back((from, at), searched).await?;
            self.text_ahead = None;
            if furthest_back.is_some() {
                self.met.push_back(TextMet { at, furthest_back });
            }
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

    async fn next_text(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<usize>, ExpressionSearchFailure> {
        if self.text_ahead.is_none_or(|at| at < from) {
            self.next_text_from = self.next_text_from.max(from);
            self.text_ahead = self
                .texts
                .next(self.object, self.next_text_from, searched)
                .await?;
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use debar_image::{compile_text_lazily, texts_of};

    use super::{MOST_TEXTS_KEPT, StartsBeforeText};
    use crate::expression_search::{FirstMatch, without_turns};
    use crate::expression_threads::StepsShared;
    use crate::searched_work::SearchedWork;
    use crate::text_finder::TextFinder;
    use crate::work_meter::WorkMeter;

    fn found_and_kept(expression: &str, object: &[u8]) -> (FirstMatch, usize) {
        let texts = texts_of(expression).unwrap();
        let inner = texts
            .in_order
            .iter()
            .find(|text| !text.starts_a_match)
            .unwrap();
        let mut starts = StartsBeforeText::of(
            texts.before(inner).unwrap(),
            TextFinder::of(&inner.one_of).unwrap(),
            object,
            0,
            &StepsShared::default(),
        );
        let work = WorkMeter::unlimited();
        let found = without_turns(starts.first_match_from(
            &compile_text_lazily(expression).unwrap(),
            0,
            &SearchedWork::charging(&work),
        ))
        .unwrap();
        (found, starts.met.capacity())
    }

    #[test]
    fn only_texts_that_a_match_may_still_be_around_are_kept() {
        let no_way_back = [b"b".repeat(100_000), b"a7b7".to_vec()].concat();
        let end = no_way_back.len();
        let (found, kept) = found_and_kept("a[^\\n]{0,9}[0-9]b[0-9]", &no_way_back);
        assert_eq!(found, FirstMatch::Known(Some((end - 4, end))));
        assert!(kept < 100, "{kept}");

        let leads_nowhere = [b"a7b\n".repeat(50_000), b"a7b7".to_vec()].concat();
        let end = leads_nowhere.len();
        let (found, kept) = found_and_kept("a[^\\n]{0,9}[0-9]b[0-9]", &leads_nowhere);
        assert_eq!(found, FirstMatch::Known(Some((end - 4, end))));
        assert!(kept < 100, "{kept}");
    }

    #[test]
    fn no_more_texts_than_a_bound_are_kept() {
        let object = [b"z".to_vec(), b"ab".repeat(2 * MOST_TEXTS_KEPT)].concat();
        let (found, kept) = found_and_kept(r"(a|\n[^\n]*d)b[0-9]", &object);
        assert_eq!(found, FirstMatch::NotKnown);
        assert!(kept <= 2 * MOST_TEXTS_KEPT, "{kept}");
    }
}
