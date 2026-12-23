use debar_image::LazyExpression;

use crate::expression_search::{
    ExpressionSearchFailure, FirstMatch, HeldSubject, LazyExpressionCache, MatchEnd,
    end_of_the_match_starting_at,
};
use crate::expression_threads::bytes_a_match_may_start_with;
use crate::searched_work::SearchedWork;
use crate::wanted_bytes::WantedBytes;
use crate::waste_allowance::WasteAllowance;
use crate::work_meter::{ExpressionWork, PARTS_OF_A_LAZY_STEP};

const STEPS_WASTED_FOR_A_BYTE_REACHED: u64 = 2;
const BYTES_BETWEEN_CHARGES: usize = 64 * 1024;

pub(crate) struct StartsTried<'a> {
    object: &'a [u8],
    may_start: Option<WantedBytes>,
    allowance: WasteAllowance,
}

impl<'a> StartsTried<'a> {
    pub(crate) fn of(expression: &LazyExpression, object: &'a [u8], parts_at_first: u64) -> Self {
        Self {
            object,
            may_start: bytes_a_match_may_start_with(expression.forward().get_nfa()),
            allowance: WasteAllowance::of(
                parts_at_first,
                STEPS_WASTED_FOR_A_BYTE_REACHED * PARTS_OF_A_LAZY_STEP,
            ),
        }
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
        let Some(may_start) = self.may_start else {
            return Ok(FirstMatch::NoneBefore(from));
        };
        let mut from = from;
        self.allowance.goes_on_after(searched.charged_parts());
        self.allowance.reach(from);
        while !self.allowance.is_spent() {
            let Some(start) = self.next_start(may_start, from, searched)? else {
                return Ok(FirstMatch::Known(None));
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
                MatchEnd::Nowhere => from = start.saturating_add(1),
            }
            self.allowance.reach(start);
            self.allowance.wasted_up_to(searched.charged_parts());
        }
        Ok(FirstMatch::NoneBefore(from))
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

    use super::StartsTried;
    use crate::expression_search::{FirstMatch, LazyExpressionCache};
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
                for parts_allowed in [1, 40_000, u64::MAX] {
                    let mut starts = StartsTried::of(&lazy, &object, parts_allowed);
                    let mut cache = LazyExpressionCache::of(&lazy);
                    let work = WorkMeter::unlimited();
                    let ended = starts
                        .first_match_from((&lazy, &mut cache), 0, &SearchedWork::charging(&work))
                        .unwrap();
                    let expected = whole
                        .search(&Input::new(&object))
                        .map(|found| (found.start(), found.end()));
                    match ended {
                        FirstMatch::Known(found) => {
                            assert_eq!(found, expected, "{text} {object:?}");
                        }
                        FirstMatch::NoneBefore(from) | FirstMatch::ByThreadsFrom(from) => {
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
