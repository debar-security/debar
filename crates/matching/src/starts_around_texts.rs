use debar_image::{ExpressionTexts, LazyExpression};
use debar_platform::input::InputError;

use crate::expression_search::{ExpressionSearchFailure, FirstMatch, LazyExpressionCache};
use crate::searched_work::SearchedWork;
use crate::starts_before_text::StartsBeforeText;
use crate::texts_ahead::{RarestText, TextsAhead};
use crate::waste_allowance::WasteAllowance;
use crate::work_meter::ExpressionWork;

pub(crate) struct StartsAroundTexts<'a> {
    object: &'a [u8],
    texts: &'a ExpressionTexts,
    ahead: TextsAhead<'a>,
    go_first: Option<bool>,
    rarest: Option<RarestText<'a>>,
    before_the_rarest: Option<StartsBeforeText<'a>>,
}

impl<'a> StartsAroundTexts<'a> {
    pub(crate) fn of(texts: &'a ExpressionTexts, object: &'a [u8]) -> Self {
        Self {
            object,
            texts,
            ahead: TextsAhead::of(&texts.in_order, object),
            go_first: None,
            rarest: None,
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
        self.rarest = self.ahead.rarest_inside(from, searched)?;
        let go_first = self.rarest.as_ref().is_some_and(|rarest| {
            rarest.is_much_rarer_than_the_first
                && self.texts.longest_before(rarest.required).is_some()
        });
        self.go_first = Some(go_first);
        Ok(go_first)
    }

    pub(crate) fn first_match_from(
        &mut self,
        (expression, cache): (&LazyExpression, &mut LazyExpressionCache),
        allowance: &mut WasteAllowance,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<FirstMatch, ExpressionSearchFailure> {
        if let Some(rarest) = self.rarest.take()
            && let Some(inner) = self.texts.before(rarest.required)
        {
            let states = inner.before.get_nfa().states().len();
            searched.expression_worked(ExpressionWork::TextCompiled {
                states: u32::try_from(states).unwrap_or(u32::MAX),
            })?;
            self.before_the_rarest =
                Some(StartsBeforeText::of(inner, rarest.text, self.object, from));
        }
        match &mut self.before_the_rarest {
            Some(starts) => starts.first_match_from((expression, cache), allowance, from, searched),
            None => Ok(FirstMatch::NoneBefore(from)),
        }
    }
}
