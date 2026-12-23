use debar_image::{ByteSet, InnerText, LazyExpression};

use crate::expression_search::{
    ExpressionSearchFailure, FirstMatch, HeldSubject, LazyExpressionCache, MatchEnd,
    end_of_the_match_starting_at, start_furthest_back_from,
};
use crate::measured_cache::MeasuredCache;
use crate::searched_work::SearchedWork;
use crate::wanted_bytes::WantedBytes;
use crate::waste_allowance::WasteAllowance;
use crate::work_meter::{ExpressionWork, PARTS_OF_A_LAZY_STEP};

const STEPS_WASTED_FOR_A_BYTE_REACHED: u64 = 2;
const BYTES_BETWEEN_CHARGES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EarliestStart {
    Nowhere,
    At(usize),
    NotKnown,
}

#[derive(Clone, Copy)]
struct TextMet {
    at: usize,
    furthest_back: Option<usize>,
}

pub(crate) struct StartsBeforeText<'a> {
    inner: &'a InnerText,
    first_letters: WantedBytes,
    object: &'a [u8],
    next_text_from: usize,
    met: Vec<TextMet>,
    cache: MeasuredCache,
    allowance: WasteAllowance,
    gave_up: bool,
}

impl<'a> StartsBeforeText<'a> {
    pub(crate) fn of(
        inner: &'a InnerText,
        object: &'a [u8],
        searched_from: usize,
        parts_at_first: u64,
    ) -> Self {
        Self {
            inner,
            first_letters: first_letters_of(&inner.one_of),
            object,
            next_text_from: searched_from,
            met: Vec::new(),
            cache: MeasuredCache::of(&inner.before),
            allowance: WasteAllowance::of(
                parts_at_first,
                STEPS_WASTED_FOR_A_BYTE_REACHED * PARTS_OF_A_LAZY_STEP,
            ),
            gave_up: false,
        }
    }

    pub(crate) const fn reaches_a_bounded_way_back(&self) -> bool {
        self.inner.longest_before.is_some()
    }

    pub(crate) const fn allow_what_going_without_cost(&mut self, parts: u64) {
        self.allowance.allow_what_going_without_cost(parts);
    }

    pub(crate) fn first_match_from(
        &mut self,
        (expression, cache): (&LazyExpression, &mut LazyExpressionCache),
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        self.allowance.goes_on_after(searched.charged_parts());
        self.allowance.reach(from);
        self.cache.search_begun();
        self.gave_up = self.allowance.is_spent() || self.cache.gave_up();
        if self.gave_up {
            return Ok(FirstMatch::NoneBefore(from));
        }
        loop {
            let start = match self.earliest_from(from, searched)? {
                EarliestStart::Nowhere => return Ok(FirstMatch::Known(None)),
                EarliestStart::NotKnown => return Ok(FirstMatch::NoneBefore(from)),
                EarliestStart::At(start) => start,
            };
            let end = end_of_the_match_starting_at(
                expression,
                cache,
                &mut HeldSubject(self.object),
                start,
                searched,
            )?;
            match end {
                MatchEnd::At(end) => return Ok(FirstMatch::Known(Some((start, end)))),
                MatchEnd::DearerThanThreads => return Ok(FirstMatch::ByThreadsFrom(start)),
                MatchEnd::Nowhere => self.no_match_starts_at(start, searched)?,
            }
            self.wasted_up_to_now(searched);
        }
    }

    fn earliest_from(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<EarliestStart, ExpressionSearchFailure> {
        let mut number = self.met.partition_point(|text| text.at < from);
        let first = number;
        let mut earliest = None;
        while let Some(text) = self.text_numbered(number, from, searched)? {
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
        self.wasted_up_to_now(searched);
        Ok(match earliest {
            _ if self.gave_up => EarliestStart::NotKnown,
            Some(start) => EarliestStart::At(start),
            None => EarliestStart::Nowhere,
        })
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

    fn wasted_up_to_now(&mut self, searched: &SearchedWork<'_>) {
        self.allowance.wasted_up_to(searched.charged_parts());
        self.gave_up |= self.allowance.is_spent() || self.cache.gave_up();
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
        searched: &SearchedWork<'_>,
    ) -> Result<Option<TextMet>, ExpressionSearchFailure> {
        while self.met.len() <= number {
            let Some(at) = self.next_text(searched)? else {
                return Ok(None);
            };
            self.allowance.reach(at);
            let furthest_back = match self.furthest_back(from, at, searched)? {
                EarliestStart::At(start) => Some(start),
                EarliestStart::Nowhere => None,
                EarliestStart::NotKnown => {
                    self.next_text_from = at;
                    return Ok(None);
                }
            };
            self.met.push(TextMet { at, furthest_back });
        }
        let Some(text) = self.met.get(number).copied() else {
            return Ok(None);
        };
        if text.furthest_back.is_none_or(|start| start >= from) {
            return Ok(Some(text));
        }
        let furthest_back = match self.furthest_back(from, text.at, searched)? {
            EarliestStart::At(start) => Some(start),
            EarliestStart::Nowhere => None,
            EarliestStart::NotKnown => return Ok(None),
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
        from: usize,
        at: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<EarliestStart, ExpressionSearchFailure> {
        let start = start_furthest_back_from(
            &self.inner.before,
            &mut self.cache,
            &mut HeldSubject(self.object),
            (from, at),
            searched,
        );
        self.wasted_up_to_now(searched);
        if self.gave_up {
            return Ok(EarliestStart::NotKnown);
        }
        Ok(start?.map_or(EarliestStart::Nowhere, EarliestStart::At))
    }

    fn next_text(
        &mut self,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<usize>, ExpressionSearchFailure> {
        loop {
            let Some(ahead) = self
                .object
                .get(self.next_text_from..)
                .filter(|ahead| !ahead.is_empty())
            else {
                return Ok(None);
            };
            let step = ahead.get(..BYTES_BETWEEN_CHARGES).unwrap_or(ahead);
            let opening = self.first_letters.first_in(step);
            searched.expression_worked(ExpressionWork::TextLookedFor {
                units_passing_over: opening
                    .unwrap_or(step.len())
                    .div_ceil(self.first_letters.bytes_passed_over_for_a_unit()),
                places_tried: usize::from(opening.is_some()),
            })?;
            let at = self
                .next_text_from
                .saturating_add(opening.unwrap_or(step.len()));
            let Some(passed) = opening else {
                self.next_text_from = at;
                continue;
            };
            self.next_text_from = at.saturating_add(1);
            let here = ahead.get(passed..).unwrap_or_default();
            if self.inner.one_of.iter().any(|text| {
                here.get(..text.len())
                    .is_some_and(|held| held.eq_ignore_ascii_case(text))
            }) {
                return Ok(Some(at));
            }
        }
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

fn first_letters_of(texts: &[Vec<u8>]) -> WantedBytes {
    WantedBytes::in_the_set(&ByteSet::of(
        texts
            .iter()
            .filter_map(|text| text.first())
            .flat_map(|first| [first.to_ascii_lowercase(), first.to_ascii_uppercase()]),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use debar_image::{compile_text, compile_text_lazily, text_inside};
    use regex_automata::Input;

    use super::StartsBeforeText;
    use crate::expression_search::{FirstMatch, LazyExpressionCache};
    use crate::searched_work::SearchedWork;
    use crate::work_meter::WorkMeter;

    const EXPRESSIONS: [&str; 10] = [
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
            let Some(inner) = text_inside(text).unwrap() else {
                continue;
            };
            around_text += 1;
            for round in 0..300 {
                let letters = LETTERS.get(round % LETTERS.len()).unwrap();
                let object = drawn(letters, round % 40, &mut seed);
                let mut cache = LazyExpressionCache::of(&lazy);
                let mut starts = StartsBeforeText::of(&inner, &object, 0, u64::MAX);
                let mut soon_gives_up = StartsBeforeText::of(&inner, &object, 0, 90_000);
                let work = WorkMeter::unlimited();
                for from in 0..=object.len() {
                    let found = starts
                        .first_match_from((&lazy, &mut cache), from, &SearchedWork::charging(&work))
                        .unwrap();
                    let found_or_not_known = soon_gives_up
                        .first_match_from((&lazy, &mut cache), from, &SearchedWork::charging(&work))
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
                        FirstMatch::NoneBefore(start) | FirstMatch::ByThreadsFrom(start) => {
                            given_up += 1;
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
