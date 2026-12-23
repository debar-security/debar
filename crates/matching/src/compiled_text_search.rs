use debar_image::{ExpressionTexts, LazyExpression};
use regex_automata::Anchored;

use crate::expression_search::{
    ExpressionSearchFailure, FirstMatch, LazyExpressionCache, SearchedBytes, ends_only_at_the_end,
    search_by_threads, search_lazily,
};
use crate::searched_work::SearchedWork;
use crate::starts_before_text::StartsBeforeText;
use crate::starts_tried::StartsTried;
use crate::texts_ahead::TextsAhead;
use crate::waste_allowance::WasteAllowance;
use crate::work_meter::ExpressionWork;

const SHORTCUTS: u64 = 2;

pub(crate) struct CompiledTextSearch<'a> {
    expression: &'a LazyExpression,
    cache: LazyExpressionCache,
    anchored: Anchored,
    texts_ahead: Option<TextsAhead<'a>>,
    around_text: Option<StartsBeforeText<'a>>,
    at_each_start: Option<StartsTried<'a>>,
    for_starts: WasteAllowance,
    for_the_text: WasteAllowance,
}

impl<'a> CompiledTextSearch<'a> {
    pub(crate) fn of(expression: &'a LazyExpression, anchored: Anchored) -> Self {
        Self {
            expression,
            cache: LazyExpressionCache::of(expression),
            anchored,
            texts_ahead: None,
            around_text: None,
            at_each_start: None,
            for_starts: WasteAllowance::of(0),
            for_the_text: WasteAllowance::of(0),
        }
    }

    pub(crate) fn in_a_held_object(
        self,
        object: &'a [u8],
        texts: &'a ExpressionTexts,
        from: usize,
    ) -> Self {
        if self.anchored != Anchored::No || ends_only_at_the_end(self.expression) {
            return self;
        }
        let states = self.expression.forward().get_nfa().states().len();
        let parts_compiling_it = ExpressionWork::TextCompiled {
            states: u32::try_from(states).unwrap_or(u32::MAX),
        }
        .parts();
        Self {
            texts_ahead: Some(TextsAhead::of(&texts.in_order, object)),
            around_text: texts
                .inside
                .as_ref()
                .and_then(|inside| StartsBeforeText::of(inside, object, from)),
            at_each_start: Some(StartsTried::of(self.expression, (object, &texts.first))),
            for_starts: WasteAllowance::of(parts_compiling_it / SHORTCUTS),
            for_the_text: WasteAllowance::of(parts_compiling_it / SHORTCUTS),
            ..self
        }
    }

    pub(crate) fn first_match_from(
        &mut self,
        subject: &mut impl SearchedBytes,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<(usize, usize)>, ExpressionSearchFailure> {
        let from = match self.first_match_by_shortcuts(from, searched)? {
            FirstMatch::Known(found) => return Ok(found),
            FirstMatch::NoneBefore(start) => start,
        };
        let charged_before = searched.charged_parts();
        let lazily = search_lazily(
            self.expression,
            &mut self.cache,
            subject,
            from,
            self.anchored,
            searched,
        )?;
        self.went_without_shortcuts_since(charged_before, searched);
        if let FirstMatch::Known(found) = lazily {
            return Ok(found);
        }
        match self.first_match_by_shortcuts(from, searched)? {
            FirstMatch::Known(found) => Ok(found),
            FirstMatch::NoneBefore(start) => self.first_match_by_threads(subject, start, searched),
        }
    }

    fn first_match_by_shortcuts(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        if let Some(texts) = &mut self.texts_ahead
            && !texts.are_met_from(from, searched)?
        {
            return Ok(FirstMatch::Known(None));
        }
        let text_is_first = self
            .at_each_start
            .as_ref()
            .is_none_or(|starts| !starts.are_told_by_their_text())
            && self
                .around_text
                .as_ref()
                .is_some_and(StartsBeforeText::reaches_a_bounded_way_back);
        let shortcuts = if text_is_first {
            [Self::around_the_text, Self::at_each_start]
        } else {
            [Self::at_each_start, Self::around_the_text]
        };
        let mut from = from;
        for first_match_by in shortcuts {
            let ended = first_match_by(self, from, searched)?;
            searched.may_cost(u64::MAX);
            match ended {
                FirstMatch::NoneBefore(start) => from = start,
                known @ FirstMatch::Known(_) => return Ok(known),
            }
        }
        Ok(FirstMatch::NoneBefore(from))
    }

    fn first_match_by_threads(
        &mut self,
        subject: &mut impl SearchedBytes,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<(usize, usize)>, ExpressionSearchFailure> {
        let charged_before = searched.charged_parts();
        let found = search_by_threads(
            self.expression,
            &mut self.cache,
            subject,
            from,
            self.anchored,
            searched,
        )?;
        self.went_without_shortcuts_since(charged_before, searched);
        Ok(found)
    }

    fn went_without_shortcuts_since(&mut self, charged_before: u64, searched: &SearchedWork<'_>) {
        let parts = searched.charged_parts().saturating_sub(charged_before);
        self.for_starts.went_without_for(parts);
        self.for_the_text.went_without_for(parts);
    }

    fn around_the_text(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        match &mut self.around_text {
            Some(starts) => starts.first_match_from(
                (self.expression, &mut self.cache),
                &mut self.for_the_text,
                from,
                searched,
            ),
            None => Ok(FirstMatch::NoneBefore(from)),
        }
    }

    fn at_each_start(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        match &self.at_each_start {
            Some(starts) => starts.first_match_from(
                (self.expression, &mut self.cache),
                &mut self.for_starts,
                from,
                searched,
            ),
            None => Ok(FirstMatch::NoneBefore(from)),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use debar_image::{compile_text, compile_text_lazily, texts_of};
    use regex_automata::{Anchored, Input};

    use super::CompiledTextSearch;
    use crate::expression_search::{
        HeldSubject, LazyExpressionCache, MatchEnd, end_of_the_match_starting_at, search_by_threads,
    };
    use crate::searched_work::SearchedWork;
    use crate::work_meter::{ExpressionWork, PARTS_OF_A_LAZY_STEP, PARTS_OF_A_UNIT, WorkMeter};

    const WORDS: [&str; 8] = [
        "function", "return", "document", "window", "eval(", "if", "=", "\n",
    ];

    fn drawn<T: Copy>(from: &[T], count: usize) -> Vec<T> {
        let mut seed = 0x05ee_d0f9_a9e5_u64;
        std::iter::repeat_with(|| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let place = usize::try_from(seed % 0xffff).unwrap() % from.len();
            from.get(place).copied().unwrap()
        })
        .take(count)
        .collect()
    }

    fn one_after_another(
        object: &[u8],
        mut first_from: impl FnMut(usize) -> Option<(usize, usize)>,
    ) -> Vec<(usize, usize)> {
        std::iter::successors(first_from(0), |(_, end)| {
            (*end < object.len()).then(|| first_from(*end)).flatten()
        })
        .collect()
    }

    fn found_and_units(
        expression: &str,
        object: &[u8],
        by_shortcuts_too: bool,
    ) -> (Vec<(usize, usize)>, u64) {
        let lazy = compile_text_lazily(expression).unwrap();
        let texts = texts_of(expression).unwrap();
        let mut search = CompiledTextSearch::of(&lazy, Anchored::No);
        if by_shortcuts_too {
            search = search.in_a_held_object(object, &texts, 0);
        }
        let work = WorkMeter::unlimited();
        let found = one_after_another(object, |from| {
            search
                .first_match_from(
                    &mut HeldSubject(object),
                    from,
                    &SearchedWork::charging(&work),
                )
                .unwrap()
        });
        (found, work.spent())
    }

    fn found_by_the_library(expression: &str, object: &[u8]) -> Vec<(usize, usize)> {
        let whole = compile_text(expression).unwrap();
        one_after_another(object, |from| {
            whole
                .search(&Input::new(object).range(from..))
                .map(|found| (found.start(), found.end()))
        })
    }

    #[test]
    fn a_start_whose_automaton_makes_too_many_states_is_followed_by_threads_as_far_as_it_may_cost()
    {
        let letters = drawn(b"ab", 60_000);
        let object = [
            b"..a".as_slice(),
            &letters,
            b"b",
            &b"a".repeat(250),
            b"c..ac",
        ]
        .concat();
        for expression in ["a[ab]*b[ab]{250}c", "[ab]*b[ab]{250}c"] {
            let lazy = compile_text_lazily(expression).unwrap();
            let end_from_the_start = |most_parts| {
                let work = WorkMeter::unlimited();
                let searched = SearchedWork::charging(&work);
                searched.may_cost(most_parts);
                let ended = end_of_the_match_starting_at(
                    &lazy,
                    &mut LazyExpressionCache::of(&lazy),
                    &mut HeldSubject(&object),
                    2,
                    &searched,
                )
                .unwrap();
                (ended, work.spent())
            };
            let end = object.len() - 4;
            let (ended, whole) = end_from_the_start(u64::MAX);
            assert!(matches!(ended, MatchEnd::At(at) if at == end));
            for sixteenths in 0..16 {
                let most_units = whole * sixteenths / 16;
                let (ended, units) = end_from_the_start(most_units * PARTS_OF_A_UNIT);
                assert!(matches!(ended, MatchEnd::NotKnown), "{expression}");
                assert!(units < most_units + 10_000, "{units} of {most_units}");
            }

            let (found, _) = found_and_units(expression, &object, true);
            assert_eq!(found, [(2, end)], "{expression}");
        }
    }

    #[test]
    fn shortcuts_find_what_the_library_finds_and_cost_little_more_than_going_without_them() {
        let words = drawn(&WORDS, 12_000).join(" ").into_bytes();
        let addresses = drawn(&[".js", "http://", "e"], 12_000)
            .concat()
            .into_bytes();
        let letters = drawn(b"ab", 50_000);
        let and_a_z = [drawn(b"ab", 400_000), b"Z".to_vec()].concat();
        for (expression, object) in [
            (r"(?is)eval\(.{0,900}document.{0,901}window\s", &words),
            (
                r"(?i)eval\([^\n]{0,900}document[^\n]{0,901}window\s",
                &words,
            ),
            (r"(?s).{20,900}\bif.{0,900}(window|=).{300}\n", &words),
            (r"[ -~]+\bdocument[^x]{0,300}eval\(", &words),
            (r"(?i)\w{0,500}\s*[ab]{0,1000}http://", &addresses),
            (r"(?i)\w{0,500}\s*[ab]{0,1000}http://", &letters),
            (r"[ab]{0,900}ab[ab]{900}?a", &letters),
            (r"[ab]*a[ab]{12}Z", &and_a_z),
            (r"[ab]*a[ab]{15}Z", &and_a_z),
        ] {
            let (found, units) = found_and_units(expression, object, true);
            let (found_without, units_without) = found_and_units(expression, object, false);
            assert_eq!(
                found,
                found_by_the_library(expression, object),
                "{expression}"
            );
            assert_eq!(found, found_without, "{expression}");

            let states = compile_text_lazily(expression)
                .unwrap()
                .forward()
                .get_nfa()
                .states()
                .len();
            let compiling_it = ExpressionWork::TextCompiled {
                states: u32::try_from(states).unwrap(),
            };
            let bytes = u64::try_from(object.len()).unwrap();
            let allowed_at_first =
                (compiling_it.parts() + 2 * bytes * PARTS_OF_A_LAZY_STEP) / PARTS_OF_A_UNIT;
            assert!(
                units <= allowed_at_first + 3 * units_without / 2,
                "{expression}: {units} units, {units_without} without shortcuts"
            );
        }
    }

    #[test]
    fn a_text_every_match_holds_that_the_object_lacks_ends_the_search_at_the_cost_of_looking_for_it()
     {
        let letters = drawn(b"ab", 200_000);
        for expression in [
            r"\w{0,500}\s*[ab]{0,1000}http://",
            r"[ab][ab]{0,900}b.{72,100}\bvar",
        ] {
            let (found, units) = found_and_units(expression, &letters, true);
            assert_eq!(found, []);
            assert!(units < 10_000, "{expression}: {units} units");
        }
    }

    #[test]
    fn a_lazy_automaton_goes_on_where_threads_would_cost_more_than_the_states_it_makes() {
        const EXPRESSION: &str = "[ab]a[ab]{300}c";
        let object: Vec<u8> = drawn(b"ab", 60_000)
            .chunks(1_000)
            .flat_map(|run| run.repeat(8))
            .collect();
        let lazy = compile_text_lazily(EXPRESSION).unwrap();
        let mut cache = LazyExpressionCache::of(&lazy);
        let work = WorkMeter::unlimited();
        let by_threads = search_by_threads(
            &lazy,
            &mut cache,
            &mut HeldSubject(&object),
            0,
            Anchored::No,
            &SearchedWork::charging(&work),
        )
        .unwrap();
        let (found, units) = found_and_units(EXPRESSION, &object, false);
        assert!(by_threads.is_none() && found.is_empty());
        assert!(3 * units < 2 * work.spent(), "{units} of {}", work.spent());
    }

    #[test]
    fn starts_tried_in_vain_do_not_stop_the_lazy_automaton_the_whole_search_uses() {
        const EXPRESSION: &str = r"(?s-u)[ -~]*?[ab]{0,4000}Q[ab]{3}zz";
        let object = [
            drawn(b"ab", 2_300),
            b"\x80ab".repeat(600_000),
            b"zz".to_vec(),
        ]
        .concat();
        let (found, units) = found_and_units(EXPRESSION, &object, true);
        let (_, units_without) = found_and_units(EXPRESSION, &object, false);
        assert_eq!(found, []);
        assert!(units < 3 * units_without, "{units} against {units_without}");
    }

    #[test]
    fn a_text_far_into_an_expression_spares_most_of_the_search() {
        const EXPRESSION: &str = r"(?s)[a-z].{900}window[^x]{0,300}zz";
        let object = [drawn(&WORDS, 12_000).join(" ").into_bytes(), b"zz".to_vec()].concat();
        let (found, units) = found_and_units(EXPRESSION, &object, true);
        let (found_without, units_without) = found_and_units(EXPRESSION, &object, false);
        assert_eq!(found, found_without);
        assert!(2 * units < units_without, "{units} against {units_without}");
    }
}
