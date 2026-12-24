use debar_image::{ExpressionTexts, LazyExpression};
use debar_platform::input::InputError;

use crate::expression_search::{ExpressionSearchFailure, FirstMatch, OneStartCache};
use crate::searched_work::SearchedWork;
use crate::starts_before_text::StartsBeforeText;
use crate::texts_ahead::TextsAhead;
use crate::waste_allowance::WasteAllowance;
use crate::work_meter::ExpressionWork;

pub(crate) struct StartsAroundTexts<'a> {
    object: &'a [u8],
    texts: &'a ExpressionTexts,
    ahead: TextsAhead<'a>,
    go_first: Option<bool>,
    before_the_rarest: Option<StartsBeforeText<'a>>,
}

impl<'a> StartsAroundTexts<'a> {
    pub(crate) fn of(texts: &'a ExpressionTexts, object: &'a [u8]) -> Self {
        Self {
            object,
            texts,
            ahead: TextsAhead::of(&texts.in_order, object),
            go_first: None,
            before_the_rarest: None,
        }
    }

    pub(crate) fn texts_are_ahead_of(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<bool, InputError> {
        self.ahead.are_met_from(from, searched)
    }

    pub(crate) fn go_first(
        &mut self,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<bool, InputError> {
        if let Some(go_first) = self.go_first {
            return Ok(go_first);
        }
        let mut go_first = false;
        if let Some(rarest) = self.ahead.rarest_inside(from, searched)?
            && let Some(inner) = self.texts.before(rarest.required)
        {
            let states = inner.before.get_nfa().states().len();
            searched.expression_worked(ExpressionWork::TextCompiled {
                states: u32::try_from(states).unwrap_or(u32::MAX),
            })?;
            go_first = rarest.is_much_rarer_than_the_first && inner.longest_before.is_some();
            self.before_the_rarest =
                Some(StartsBeforeText::of(inner, rarest.text, self.object, from));
        }
        self.go_first = Some(go_first);
        Ok(go_first)
    }

    pub(crate) fn first_match_from(
        &mut self,
        (expression, cache): (&LazyExpression, &mut OneStartCache),
        allowance: &mut WasteAllowance,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        match &mut self.before_the_rarest {
            Some(starts) => starts.first_match_from((expression, cache), allowance, from, searched),
            None => Ok(FirstMatch::NoneBefore(from)),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use debar_image::{compile_text_lazily, texts_of};

    use super::StartsAroundTexts;
    use crate::expression_search::{FirstMatch, OneStartCache};
    use crate::searched_work::SearchedWork;
    use crate::waste_allowance::WasteAllowance;
    use crate::work_meter::WorkMeter;

    #[test]
    fn compiling_what_comes_before_the_rarest_text_is_charged_once_by_its_size() {
        let object = b"aaaaa#";
        let charged = |expression: &str| {
            let texts = texts_of(expression).unwrap();
            let mut around = StartsAroundTexts::of(&texts, object);
            let work = WorkMeter::unlimited();
            let searched = SearchedWork::charging(&work);
            around.go_first(0, &searched).unwrap();
            let once = work.spent();
            around.go_first(0, &searched).unwrap();
            assert_eq!(work.spent(), once);
            once
        };
        let short = charged("[a-c]{10}#");
        let long = charged("[a-c]{5000}#");
        assert!(long > short.saturating_mul(20), "{short} and {long}");
    }

    #[test]
    fn a_text_goes_first_only_where_the_way_back_from_it_has_an_end() {
        let object = [b"a".repeat(1_000), b"#".to_vec()].concat();
        for (expression, goes_first) in [
            ("a[a-c]{0,9}#", true),
            ("a[a-c]*#", false),
            ("[a-c]{0,9}#", true),
            ("#[a-c]{0,9}a", false),
        ] {
            let texts = texts_of(expression).unwrap();
            let mut around = StartsAroundTexts::of(&texts, &object);
            let work = WorkMeter::unlimited();
            assert_eq!(
                around.go_first(0, &SearchedWork::charging(&work)).unwrap(),
                goes_first,
                "{expression}"
            );
        }
    }

    #[test]
    fn a_text_at_the_very_place_the_search_begins_is_met() {
        let expression = "[a-z ]{0,900}Zonce[a-z ]{0,900}[0-9]";
        let object = b"Zonce the scan reads 7";
        let texts = texts_of(expression).unwrap();
        let compiled = compile_text_lazily(expression).unwrap();
        let mut around = StartsAroundTexts::of(&texts, object);
        let work = WorkMeter::unlimited();
        let searched = SearchedWork::charging(&work);
        around.go_first(0, &searched).unwrap();
        let found = around
            .first_match_from(
                (&compiled, &mut OneStartCache::default()),
                &mut WasteAllowance::of(u64::MAX),
                0,
                &searched,
            )
            .unwrap();
        assert_eq!(found, FirstMatch::Known(Some((0, object.len()))));
    }
}
