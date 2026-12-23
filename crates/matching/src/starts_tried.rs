use debar_image::LazyExpression;

use crate::expression_search::{
    ExpressionSearchFailure, HeldSubject, LazyExpressionCache, MatchEnd,
    end_of_the_match_starting_at,
};
use crate::expression_threads::bytes_a_match_may_start_with;
use crate::searched_work::SearchedWork;
use crate::walk_allowance::WalkAllowance;
use crate::wanted_bytes::WantedBytes;
use crate::work_meter::ExpressionWork;

const BYTES_WALKED_FOR_A_BYTE_REACHED: u64 = 2;
const BYTES_A_START_TRIED_STANDS_FOR: u64 = 8;
const BYTES_BETWEEN_CHARGES: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StartsTriedEnd {
    Known(Option<(usize, usize)>),
    NoneBefore(usize),
}

pub(crate) struct StartsTried<'a> {
    object: &'a [u8],
    may_start: Option<WantedBytes>,
    allowance: WalkAllowance,
}

impl<'a> StartsTried<'a> {
    pub(crate) fn of(expression: &LazyExpression, object: &'a [u8]) -> Self {
        Self {
            object,
            may_start: bytes_a_match_may_start_with(expression.forward().get_nfa()),
            allowance: WalkAllowance::of(BYTES_WALKED_FOR_A_BYTE_REACHED, object.len()),
        }
    }

    pub(crate) fn first_match_from(
        &mut self,
        (expression, cache): (&LazyExpression, &mut LazyExpressionCache),
        from: usize,
        searched: &mut SearchedWork<'_>,
    ) -> Result<StartsTriedEnd, ExpressionSearchFailure> {
        let Some(may_start) = self.may_start else {
            return Ok(StartsTriedEnd::NoneBefore(from));
        };
        let mut from = from;
        self.allowance.reach(from);
        while !self.allowance.is_spent() {
            let Some(start) = self.next_start(may_start, from, searched)? else {
                return Ok(StartsTriedEnd::Known(None));
            };
            let charged_before = searched.charged_bytes();
            let end = end_of_the_match_starting_at(
                expression,
                cache,
                &mut HeldSubject(self.object),
                start,
                searched,
            )?;
            let walked = searched.charged_bytes().saturating_sub(charged_before);
            self.allowance.reach(start);
            self.allowance
                .walk(walked.saturating_add(BYTES_A_START_TRIED_STANDS_FOR));
            match end {
                MatchEnd::At(end) => return Ok(StartsTriedEnd::Known(Some((start, end)))),
                MatchEnd::Nowhere => from = start.saturating_add(1),
                MatchEnd::NotKnown => return Ok(StartsTriedEnd::NoneBefore(start)),
            }
        }
        Ok(StartsTriedEnd::NoneBefore(from))
    }

    fn next_start(
        &self,
        may_start: WantedBytes,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<usize>, ExpressionSearchFailure> {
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
        }
        Ok(None)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use debar_image::{compile_text, compile_text_lazily};
    use regex_automata::Input;

    use super::{StartsTried, StartsTriedEnd};
    use crate::expression_search::LazyExpressionCache;
    use crate::searched_work::SearchedWork;
    use crate::work_meter::WorkMeter;

    #[test]
    fn the_first_start_that_leads_to_a_match_is_the_match_and_none_before_the_rest_does() {
        for text in ["a.*c|b", "a[ab]{0,3}?c", r"\bab?\b", "(?m)^b+$", "[ab]c|ca"] {
            let whole = compile_text(text).unwrap();
            let lazy = compile_text_lazily(text).unwrap();
            for number in 0..729usize {
                let object: Vec<u8> = (0..6)
                    .map(|place| b"abc \nA"[number / 3usize.pow(place) % 3 + number % 4])
                    .collect();
                for walked_before in [0, 1_000, 1_015, 1_023] {
                    let mut starts = StartsTried::of(&lazy, &object);
                    starts.allowance.walk(walked_before);
                    let mut cache = LazyExpressionCache::of(&lazy);
                    let work = WorkMeter::unlimited();
                    let ended = starts
                        .first_match_from(
                            (&lazy, &mut cache),
                            0,
                            &mut SearchedWork::charging(&work),
                        )
                        .unwrap();
                    let expected = whole
                        .search(&Input::new(&object))
                        .map(|found| (found.start(), found.end()));
                    match ended {
                        StartsTriedEnd::Known(found) => {
                            assert_eq!(found, expected, "{text} {object:?}");
                        }
                        StartsTriedEnd::NoneBefore(from) => {
                            assert!(
                                expected.is_none_or(|(start, _)| start >= from),
                                "{text} {object:?}: {expected:?} before {from}"
                            );
                        }
                    }
                }
            }
        }
    }
}
