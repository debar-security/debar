use debar_image::{ByteSet, InnerText, LazyExpression};

use crate::expression_search::{
    ExpressionSearchFailure, HeldSubject, LazyExpressionCache, MatchEnd, SearchedBytes,
    end_of_the_match_starting_at, start_furthest_back_from,
};
use crate::measured_cache::MeasuredCache;
use crate::searched_work::SearchedWork;
use crate::walk_allowance::WalkAllowance;
use crate::wanted_bytes::WantedBytes;
use crate::work_meter::ExpressionWork;

const BYTES_WALKED_FOR_A_BYTE_REACHED: u64 = 8;
const BYTES_A_TEXT_GONE_OVER_STANDS_FOR: usize = 4;
const BYTES_BETWEEN_CHARGES: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MatchAroundText {
    Known(Option<(usize, usize)>),
    NotKnown,
}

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
    allowance: WalkAllowance,
    gave_up: bool,
}

impl<'a> StartsBeforeText<'a> {
    pub(crate) fn of(inner: &'a InnerText, object: &'a [u8], searched_from: usize) -> Self {
        Self {
            inner,
            first_letters: first_letters_of(&inner.one_of),
            object,
            next_text_from: searched_from,
            met: Vec::new(),
            cache: MeasuredCache::of_a_first_try(&inner.before, object.len()),
            allowance: WalkAllowance::of(BYTES_WALKED_FOR_A_BYTE_REACHED, object.len()),
            gave_up: false,
        }
    }

    pub(crate) const fn reaches_a_bounded_way_back(&self) -> bool {
        self.inner.longest_before.is_some()
    }

    pub(crate) fn first_match_from(
        &mut self,
        (expression, cache): (&LazyExpression, &mut LazyExpressionCache),
        searched_bytes: &mut impl SearchedBytes,
        from: usize,
        searched: &mut SearchedWork<'_>,
    ) -> Result<MatchAroundText, ExpressionSearchFailure> {
        self.allowance.reach(from);
        self.gave_up = self.allowance.is_spent() || self.cache.makes_too_many();
        if self.gave_up {
            return Ok(MatchAroundText::NotKnown);
        }
        loop {
            let start = match self.earliest_from(from, searched)? {
                EarliestStart::Nowhere => return Ok(MatchAroundText::Known(None)),
                EarliestStart::NotKnown => return Ok(MatchAroundText::NotKnown),
                EarliestStart::At(start) => start,
            };
            let walked_before = searched.charged_bytes();
            match end_of_the_match_starting_at(expression, cache, searched_bytes, start, searched)?
            {
                MatchEnd::At(end) => return Ok(MatchAroundText::Known(Some((start, end)))),
                MatchEnd::NotKnown => return Ok(MatchAroundText::NotKnown),
                MatchEnd::Nowhere => self.no_match_starts_at(
                    start,
                    searched.charged_bytes().saturating_sub(walked_before),
                    searched,
                )?,
            }
        }
    }

    fn earliest_from(
        &mut self,
        from: usize,
        searched: &mut SearchedWork<'_>,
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
        self.texts_gone_over(number.saturating_sub(first), searched)?;
        Ok(match earliest {
            _ if self.gave_up => EarliestStart::NotKnown,
            Some(start) => EarliestStart::At(start),
            None => EarliestStart::Nowhere,
        })
    }

    fn no_match_starts_at(
        &mut self,
        start: usize,
        bytes_walked: u64,
        searched: &SearchedWork<'_>,
    ) -> Result<(), ExpressionSearchFailure> {
        self.walked(bytes_walked);
        let first = self.met.partition_point(|text| text.at < start);
        let texts = self.met.get_mut(first..).unwrap_or_default();
        for text in &mut *texts {
            if text.furthest_back == Some(start) {
                text.furthest_back = None;
            }
        }
        let gone_over = texts.len();
        self.texts_gone_over(gone_over, searched)
    }

    fn texts_gone_over(
        &mut self,
        texts: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<(), ExpressionSearchFailure> {
        let as_bytes = texts.saturating_mul(BYTES_A_TEXT_GONE_OVER_STANDS_FOR);
        self.walked(u64::try_from(as_bytes).unwrap_or(u64::MAX));
        searched.expression_worked(ExpressionWork::TextLookedFor {
            units_passing_over: texts,
            places_tried: 0,
        })?;
        Ok(())
    }

    fn walked(&mut self, bytes: u64) {
        self.allowance.walk(bytes);
        self.gave_up |= self.allowance.is_spent() || self.cache.makes_too_many();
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
        searched: &mut SearchedWork<'_>,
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
        searched: &mut SearchedWork<'_>,
    ) -> Result<EarliestStart, ExpressionSearchFailure> {
        if self.gave_up || self.cache.makes_too_many() {
            self.gave_up = true;
            return Ok(EarliestStart::NotKnown);
        }
        let walked_before = searched.charged_bytes();
        let start = start_furthest_back_from(
            &self.inner.before,
            &mut self.cache,
            &mut HeldSubject(self.object),
            (from, at),
            searched,
        );
        self.walked(searched.charged_bytes().saturating_sub(walked_before));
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

    use super::{MatchAroundText, StartsBeforeText};
    use crate::expression_search::{HeldSubject, LazyExpressionCache};
    use crate::searched_work::SearchedWork;
    use crate::walk_allowance::WalkAllowance;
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
                let mut starts = StartsBeforeText::of(&inner, &object, 0);
                starts.allowance = WalkAllowance::of(u64::MAX, usize::MAX);
                let mut soon_gives_up = StartsBeforeText::of(&inner, &object, 0);
                soon_gives_up.allowance = WalkAllowance::of(3, 0);
                soon_gives_up.allowance.walk(1_000);
                let work = WorkMeter::unlimited();
                for from in 0..=object.len() {
                    let found = starts
                        .first_match_from(
                            (&lazy, &mut cache),
                            &mut HeldSubject(&object),
                            from,
                            &mut SearchedWork::charging(&work),
                        )
                        .unwrap();
                    let found_or_not_known = soon_gives_up
                        .first_match_from(
                            (&lazy, &mut cache),
                            &mut HeldSubject(&object),
                            from,
                            &mut SearchedWork::charging(&work),
                        )
                        .unwrap();
                    let expected = whole
                        .search(&Input::new(&object).range(from..))
                        .map(|found| (found.start(), found.end()));
                    assert_eq!(
                        found,
                        MatchAroundText::Known(expected),
                        "{text} in {object:?} from {from}"
                    );
                    given_up += usize::from(found_or_not_known == MatchAroundText::NotKnown);
                    assert!(
                        found_or_not_known == MatchAroundText::NotKnown
                            || found_or_not_known == found,
                        "{text} in {object:?} from {from}: {found_or_not_known:?}"
                    );
                }
            }
        }
        assert_eq!(around_text, EXPRESSIONS.len() - 1);
        assert!(given_up > 100);
    }
}
