use debar_image::{InnerText, LazyExpression};

use crate::expression_search::{
    ExpressionSearchFailure, FirstMatch, HeldSubject, MatchEnd, OneStartCache,
    end_of_the_match_starting_at, start_furthest_back_from,
};
use crate::measured_cache::MeasuredCache;
use crate::searched_work::SearchedWork;
use crate::text_finder::TextFinder;
use crate::waste_allowance::WasteAllowance;
use crate::work_meter::ExpressionWork;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EarliestStart {
    Nowhere,
    At(usize),
    NoEarlierThan(usize),
}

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
    gave_up: bool,
}

impl<'a> StartsBeforeText<'a> {
    pub(crate) fn of(
        inner: InnerText,
        texts: TextFinder<'a>,
        object: &'a [u8],
        searched_from: usize,
    ) -> Self {
        Self {
            cache: MeasuredCache::of(&inner.before),
            inner,
            texts,
            object,
            next_text_from: searched_from,
            text_ahead: None,
            met: Vec::new(),
            gave_up: false,
        }
    }

    pub(crate) fn first_match_from(
        &mut self,
        (expression, cache): (&LazyExpression, &mut OneStartCache),
        allowance: &mut WasteAllowance,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        allowance.goes_on_after(searched.charged_parts());
        allowance.reach(from);
        self.cache.search_begun();
        self.gave_up = allowance.is_spent() || self.cache.gave_up();
        if self.gave_up {
            return Ok(FirstMatch::NoneBefore(from));
        }
        loop {
            let start = match self.earliest_from(from, allowance, searched)? {
                EarliestStart::Nowhere => return Ok(FirstMatch::Known(None)),
                EarliestStart::NoEarlierThan(start) => return Ok(FirstMatch::NoneBefore(start)),
                EarliestStart::At(start) => start,
            };
            searched.may_cost(allowance.is_spent_at());
            let end = end_of_the_match_starting_at(
                expression,
                cache,
                &mut HeldSubject(self.object),
                start,
                searched,
            )?;
            if !matches!(end, MatchEnd::At(_)) {
                self.wasted_up_to_now(allowance, searched);
            }
            match end {
                MatchEnd::At(end) => return Ok(FirstMatch::Known(Some((start, end)))),
                MatchEnd::NotKnown => return Ok(FirstMatch::NoneBefore(start)),
                MatchEnd::Nowhere => self.no_match_starts_at(start, searched)?,
            }
            self.wasted_up_to_now(allowance, searched);
        }
    }

    fn earliest_from(
        &mut self,
        from: usize,
        allowance: &mut WasteAllowance,
        searched: &SearchedWork<'_>,
    ) -> Result<EarliestStart, ExpressionSearchFailure> {
        let mut number = self.met.partition_point(|text| text.at < from);
        let first = number;
        let mut earliest = None;
        while let Some(text) = self.text_numbered(number, from, allowance, searched)? {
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
        self.wasted_up_to_now(allowance, searched);
        Ok(match earliest {
            _ if self.gave_up => {
                EarliestStart::NoEarlierThan(self.no_start_before(number, earliest).max(from))
            }
            Some(start) => EarliestStart::At(start),
            None => EarliestStart::Nowhere,
        })
    }

    fn no_start_before(&self, first_text_not_known: usize, earliest: Option<usize>) -> usize {
        let text = match self.met.get(first_text_not_known) {
            Some(text) => Some(text.at),
            None => self.text_ahead,
        };
        let from_there_on = match (text, self.inner.longest_before) {
            (Some(at), Some(longest)) => at.saturating_sub(longest),
            (Some(_), None) => 0,
            (None, _) => self.object.len(),
        };
        earliest.map_or(from_there_on, |earliest| earliest.min(from_there_on))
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

    fn wasted_up_to_now(&mut self, allowance: &mut WasteAllowance, searched: &SearchedWork<'_>) {
        allowance.wasted_up_to(searched.charged_parts());
        self.gave_up |= allowance.is_spent() || self.cache.gave_up();
    }

    fn starts_no_earlier_than(&self, text: TextMet, earliest: Option<usize>) -> bool {
        let furthest_back = self
            .inner
            .longest_before
            .and_then(|longest| text.at.checked_sub(longest));
        matches!((furthest_back, earliest), (Some(back), Some(start)) if back >= start)
    }

    fn text_numbered(
        &mut self,
        number: usize,
        from: usize,
        allowance: &mut WasteAllowance,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<TextMet>, ExpressionSearchFailure> {
        while self.met.len() <= number {
            let Some(at) = self.next_text(from, searched)? else {
                return Ok(None);
            };
            allowance.reach(at);
            let furthest_back = match self.furthest_back((from, at), allowance, searched)? {
                EarliestStart::At(start) => Some(start),
                EarliestStart::Nowhere => None,
                EarliestStart::NoEarlierThan(_) => return Ok(None),
            };
            self.text_ahead = None;
            self.met.push(TextMet { at, furthest_back });
        }
        let Some(text) = self.met.get(number).copied() else {
            return Ok(None);
        };
        if text.furthest_back.is_none_or(|start| start >= from) {
            return Ok(Some(text));
        }
        let furthest_back = match self.furthest_back((from, text.at), allowance, searched)? {
            EarliestStart::At(start) => Some(start),
            EarliestStart::Nowhere => None,
            EarliestStart::NoEarlierThan(_) => return Ok(None),
        };
        let again = TextMet {
            furthest_back,
            ..text
        };
        if let Some(text) = self.met.get_mut(number) {
            *text = again;
        }
        Ok(Some(again))
    }

    fn furthest_back(
        &mut self,
        (from, at): (usize, usize),
        allowance: &mut WasteAllowance,
        searched: &SearchedWork<'_>,
    ) -> Result<EarliestStart, ExpressionSearchFailure> {
        searched.may_cost(allowance.is_spent_at());
        let start = start_furthest_back_from(
            &self.inner.before,
            &mut self.cache,
            &mut HeldSubject(self.object),
            (from, at),
            searched,
        );
        self.wasted_up_to_now(allowance, searched);
        if self.gave_up {
            return Ok(EarliestStart::NoEarlierThan(from));
        }
        Ok(start?.map_or(EarliestStart::Nowhere, EarliestStart::At))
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use debar_image::{compile_text, compile_text_lazily, texts_of};
    use regex_automata::Input;

    use super::StartsBeforeText;
    use crate::expression_search::{FirstMatch, OneStartCache};
    use crate::searched_work::SearchedWork;
    use crate::text_finder::TextFinder;
    use crate::waste_allowance::WasteAllowance;
    use crate::work_meter::WorkMeter;

    const EXPRESSIONS: [&str; 11] = [
        ".{0,6}cab",
        "(a.*b|c)ab",
        "[ab]+?cab(c|$)",
        r"\b[abc]+ca\b",
        "(?i)[a-c]{1,3}(cab|bca)x?",
        "a?b*cab",
        "(b|ab){0,2}c(ab|c)*",
        "[^a]b.?a",
        "(?m)^b*ca|x",
        "(a|b.*)ca.*b",
        "(c...|.)ab",
    ];
    const LETTERS: [&[u8]; 3] = [b"abc", b"abcB \n", b"aabbbc"];

    fn drawn(letters: &[u8], length: usize, seed: &mut usize) -> Vec<u8> {
        (0..length)
            .map(|_| {
                *seed = (*seed * 75 + 74) % 65_537;
                letters.get(*seed / 7 % letters.len()).copied().unwrap()
            })
            .collect()
    }

    #[test]
    fn matches_found_around_the_text_inside_are_the_matches_of_the_whole_expression() {
        let mut seed = 1;
        let mut around_text = 0;
        let mut given_up = 0;
        for text in EXPRESSIONS {
            let whole = compile_text(text).unwrap();
            let lazy = compile_text_lazily(text).unwrap();
            let texts = texts_of(text).unwrap();
            let inside: Vec<_> = texts
                .in_order
                .iter()
                .filter(|text| !text.starts_a_match)
                .collect();
            around_text += usize::from(!inside.is_empty());
            for (round, inner) in
                (0..300).flat_map(|round| inside.iter().map(move |inner| (round, inner)))
            {
                let letters = LETTERS.get(round % LETTERS.len()).unwrap();
                let object = drawn(letters, round % 40, &mut seed);
                let mut cache = OneStartCache::default();
                let before = |object| {
                    let finder = TextFinder::of(&inner.one_of).unwrap();
                    StartsBeforeText::of(texts.before(inner).unwrap(), finder, object, 0)
                };
                let mut starts = before(&object);
                let mut unlimited = WasteAllowance::of(u64::MAX);
                let mut soon_gives_up = before(&object);
                let mut soon_spent = WasteAllowance::of(90_000);
                let work = WorkMeter::unlimited();
                for from in 0..=object.len() {
                    let found = starts
                        .first_match_from(
                            (&lazy, &mut cache),
                            &mut unlimited,
                            from,
                            &SearchedWork::charging(&work),
                        )
                        .unwrap();
                    let found_or_not_known = soon_gives_up
                        .first_match_from(
                            (&lazy, &mut cache),
                            &mut soon_spent,
                            from,
                            &SearchedWork::charging(&work),
                        )
                        .unwrap();
                    let expected = whole
                        .search(&Input::new(&object).range(from..))
                        .map(|found| (found.start(), found.end()));
                    assert_eq!(
                        found,
                        FirstMatch::Known(expected),
                        "{text} in {object:?} from {from}"
                    );
                    match found_or_not_known {
                        FirstMatch::Known(_) => assert_eq!(found_or_not_known, found),
                        FirstMatch::NoneBefore(start) => {
                            given_up += 1;
                            soon_spent.went_without_for(400_000);
                            assert!(expected.is_none_or(|(first, _)| first >= start));
                        }
                    }
                }
            }
        }
        assert_eq!(around_text, EXPRESSIONS.len() - 1);
        assert!(given_up > 100);
    }
}
