use std::pin::pin;

use debar_image::{ExpressionTexts, LazyExpression};
use regex_automata::Anchored;

use crate::expression_search::{
    ExpressionSearchFailure, FirstMatch, HeldSubject, LazyExpressionCache, SearchedBytes,
    ThreadsJoin, ends_only_at_the_end, search_the_whole, without_turns,
};
use crate::expression_threads::StepsShared;
use crate::searched_work::SearchedWork;
use crate::starts_around_texts::StartsAroundTexts;
use crate::starts_tried::StartsTried;
use crate::texts_ahead::TextsAhead;
use crate::ways_in_turn::{Search, WaysInTurn};

const WAYS: usize = 3;

pub(crate) struct CompiledTextSearch<'a> {
    expression: &'a LazyExpression,
    cache: Option<LazyExpressionCache>,
    steps: StepsShared,
    anchored: Anchored,
    in_turn: Option<HeldObject<'a>>,
}

struct HeldObject<'a> {
    object: &'a [u8],
    texts: &'a ExpressionTexts,
    ahead: TextsAhead<'a>,
    other_ways: Option<OtherWays<'a>>,
    turns: WaysInTurn<WAYS>,
}

struct OtherWays<'a> {
    at_each_start: StartsTried<'a>,
    around_texts: StartsAroundTexts<'a>,
}

impl<'a> CompiledTextSearch<'a> {
    pub(crate) fn of(expression: &'a LazyExpression, anchored: Anchored) -> Self {
        Self {
            expression,
            cache: None,
            steps: StepsShared::default(),
            anchored,
            in_turn: None,
        }
    }

    pub(crate) fn in_a_held_object(self, object: &'a [u8], texts: &'a ExpressionTexts) -> Self {
        if self.anchored != Anchored::No || ends_only_at_the_end(self.expression) {
            return self;
        }
        Self {
            in_turn: Some(HeldObject {
                object,
                texts,
                ahead: TextsAhead::of(&texts.in_order, object),
                other_ways: None,
                turns: WaysInTurn::new(),
            }),
            ..self
        }
    }

    pub(crate) fn first_match_from(
        &mut self,
        subject: &mut impl SearchedBytes,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<(usize, usize)>, ExpressionSearchFailure> {
        self.first_match_by([true; WAYS], subject, from, searched)
    }

    fn first_match_by(
        &mut self,
        [
            at_each_start_takes_part,
            around_texts_takes_part,
            whole_takes_part,
        ]: [bool; WAYS],
        subject: &mut impl SearchedBytes,
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<(usize, usize)>, ExpressionSearchFailure> {
        let (expression, anchored) = (self.expression, self.anchored);
        let Some(held) = &mut self.in_turn else {
            let whole = whole_search(
                (expression, &mut self.cache, &self.steps),
                subject,
                from,
                (anchored, ThreadsJoin::AsOneOfTwo),
                searched,
            );
            return known(without_turns(whole)?);
        };
        if !without_turns(held.ahead.are_met_from(from, searched))? {
            return Ok(None);
        }
        let others = held.other_ways.get_or_insert_with(|| OtherWays {
            at_each_start: StartsTried::of(
                expression,
                (held.object, &held.texts.first),
                &self.steps,
            ),
            around_texts: StartsAroundTexts::of(held.texts, held.object, self.steps.clone()),
        });
        let mut object = HeldSubject(held.object);
        let at_each_start: Search<'_> = pin!(
            others
                .at_each_start
                .first_match_from(expression, from, searched)
        );
        let around_texts: Search<'_> = pin!(others.around_texts.first_match_from(
            expression,
            &held.ahead,
            from,
            searched
        ));
        let whole: Search<'_> = pin!(whole_search(
            (expression, &mut self.cache, &self.steps),
            &mut object,
            from,
            (anchored, ThreadsJoin::AsTheLikelier),
            searched
        ));
        let first = held.turns.first_to_answer(
            [
                at_each_start_takes_part.then_some(at_each_start),
                around_texts_takes_part.then_some(around_texts),
                whole_takes_part.then_some(whole),
            ],
            searched,
        );
        known(without_turns(first)?)
    }
}

const fn known(first: FirstMatch) -> Result<Option<(usize, usize)>, ExpressionSearchFailure> {
    match first {
        FirstMatch::Known(found) => Ok(found),
        FirstMatch::NotKnown => Err(ExpressionSearchFailure::Unsearchable),
    }
}

async fn whole_search(
    (expression, cache, steps): (
        &LazyExpression,
        &mut Option<LazyExpressionCache>,
        &StepsShared,
    ),
    subject: &mut impl SearchedBytes,
    from: usize,
    (anchored, join): (Anchored, ThreadsJoin),
    searched: &SearchedWork<'_>,
) -> Result<FirstMatch, ExpressionSearchFailure> {
    let cache = cache.get_or_insert_with(|| LazyExpressionCache::of(expression, steps));
    search_the_whole(expression, (cache, join), subject, from, anchored, searched).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use debar_image::{compile_text, compile_text_lazily, texts_of};
    use debar_platform::input::InputError;
    use regex_automata::{Anchored, Input};

    use super::{CompiledTextSearch, WAYS};
    use crate::expression_search::{
        ExpressionSearchFailure, HeldSubject, SearchedFor, without_turns,
    };
    use crate::expression_threads::ThreadSearch;
    use crate::searched_work::SearchedWork;
    use crate::ways_in_turn::WaysInTurn;
    use crate::work_meter::{ExpressionWork, PARTS_OF_A_UNIT, WorkMeter};

    const EVERY_WAY: [bool; WAYS] = [true; WAYS];
    const ALONE: [[bool; WAYS]; WAYS] = [
        [true, false, false],
        [false, true, false],
        [false, false, true],
    ];
    const WHOLE: [bool; WAYS] = [false, false, true];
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

    type Matches = Vec<(usize, usize)>;

    fn found_by(
        ways: [bool; WAYS],
        turns: WaysInTurn<WAYS>,
        (expression, object): (&str, &[u8]),
        work: &WorkMeter,
    ) -> Result<Matches, ExpressionSearchFailure> {
        let lazy = compile_text_lazily(expression).unwrap();
        let texts = texts_of(expression).unwrap();
        let mut search =
            CompiledTextSearch::of(&lazy, Anchored::No).in_a_held_object(object, &texts);
        if let Some(held) = &mut search.in_turn {
            held.turns = turns;
        }
        let mut found = Vec::new();
        let mut from = 0;
        while from <= object.len() {
            let searched = SearchedWork::charging(work);
            let first = search.first_match_by(ways, &mut HeldSubject(object), from, &searched)?;
            let Some((start, end)) = first else { break };
            found.push((start, end));
            from = end.max(from + 1);
        }
        Ok(found)
    }

    fn found_and_units(
        ways: [bool; WAYS],
        expression: &str,
        object: &[u8],
        most_units: u64,
    ) -> Option<(Matches, u64)> {
        let work = WorkMeter::allowing(most_units);
        match found_by(ways, WaysInTurn::new(), (expression, object), &work) {
            Ok(found) => Some((found, work.spent())),
            Err(
                ExpressionSearchFailure::Unsearchable
                | ExpressionSearchFailure::Input(InputError::WorkSpent),
            ) => None,
            Err(other) => panic!("{other:?}"),
        }
    }

    fn found_by_the_library(expression: &str, object: &[u8]) -> Matches {
        let whole = compile_text(expression).unwrap();
        let mut found = Vec::new();
        let mut from = 0;
        while from <= object.len()
            && let Some(first) = whole.search(&Input::new(object).range(from..))
        {
            found.push((first.start(), first.end()));
            from = first.end().max(from + 1);
        }
        found
    }

    #[test]
    fn each_way_alone_and_all_in_turn_find_what_the_library_finds_however_often_they_pause() {
        const EXPRESSIONS: [&str; 21] = [
            "(ab)*",
            "c*|ab",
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
            "a.*c|b",
            "a[ab]{0,3}?c",
            r"\bab?\b",
            "(?m)^b+$",
            "[ab]c|ca",
            r"\bab.*c",
            "(b|a)?c",
            "(ab|c)a?",
        ];
        let mut answered = [0; WAYS];
        for expression in EXPRESSIONS {
            for round in 0..90usize {
                let letters: [&[u8]; 3] = [b"abc", b"abcB \n", b"aabbbc"];
                let length = round % 40;
                let object =
                    drawn(letters.get(round % 3).unwrap(), length + round).split_off(round);
                let expected = found_by_the_library(expression, &object);
                for parts_of_a_turn in [1, 5_000, u64::MAX] {
                    let turns = || WaysInTurn::taking(0, parts_of_a_turn);
                    let work = WorkMeter::unlimited();
                    let searched = (expression, object.as_slice());
                    let in_turn = found_by(EVERY_WAY, turns(), searched, &work).unwrap();
                    assert_eq!(in_turn, expected, "{expression} in {object:?}");
                    for (alone, answered) in ALONE.into_iter().zip(&mut answered) {
                        match found_by(alone, turns(), searched, &work) {
                            Ok(found) => {
                                *answered += 1;
                                assert_eq!(found, expected, "{alone:?} {expression} {object:?}");
                            }
                            Err(ExpressionSearchFailure::Unsearchable) => {}
                            Err(other) => panic!("{other:?}"),
                        }
                    }
                }
            }
        }
        let searches = EXPRESSIONS.len() * 90 * 3;
        assert!(
            answered.iter().all(|count| *count > searches / 2),
            "{answered:?}"
        );
    }

    fn words_with(
        words: &[&str],
        bytes: usize,
        (put, apart): (&[u8], usize),
        last: &[u8],
    ) -> Vec<u8> {
        let mut object = drawn(words, bytes / 3).concat().into_bytes();
        object.truncate(bytes);
        if !put.is_empty() {
            for place in (700..bytes - put.len()).step_by(apart) {
                object
                    .get_mut(place..place + put.len())
                    .unwrap()
                    .copy_from_slice(put);
            }
        }
        object.extend_from_slice(last);
        object
    }

    #[test]
    fn taking_turns_costs_no_more_than_each_way_spending_what_the_cheapest_alone_costs() {
        const PROSE: [&str; 8] = [
            "the ", "scan ", "reads ", "an ", "object ", "of ", "many ", "words ",
        ];
        const SHORT: [&str; 7] = ["the ", "scan ", "reads ", "an ", "object ", "aab ", "b "];
        const MOST_UNITS: u64 = 40_000_000;
        let no_text: (&[u8], usize) = (b"", 1);
        let scripts = drawn(&WORDS, 6_000).join(" ").into_bytes();
        let addresses = drawn(&[".js", "http://", "e"], 6_000).concat().into_bytes();
        let two_letters = drawn(b"ab", 20_000);
        let ended_by_a_z = [drawn(b"ab", 100_000), b"Z".to_vec()].concat();
        let after_other_bytes = [
            drawn(b"ab", 2_300),
            b"\x80ab".repeat(300_000),
            b"zz".to_vec(),
        ]
        .concat();
        let rare_text_early = words_with(&PROSE, 200_000, (b"#", 1_300), b" a rare # that reads7");
        let rare_first = words_with(&PROSE, 200_000, (b"Zonce", 1_300), b" Zonce then reads7");
        let plain_words = words_with(
            &SHORT,
            700_000,
            no_text,
            &[b" ".as_slice(), &b"x".repeat(100), b"bea7"].concat(),
        );
        let alike = texts_alike_in_all_but_their_last_byte();
        let nearly_held = nearly_holding_them(300_000);
        let one_line_over_and_over = a_line_over_and_over(3_600, 300_000);
        for (expression, object) in [
            (r"(?is)eval\(.{0,900}document.{0,901}window\s", &scripts),
            (
                r"(?i)eval\([^\n]{0,900}document[^\n]{0,901}window\s",
                &scripts,
            ),
            (r"(?s).{20,900}\bif.{0,900}(window|=).{300}\n", &scripts),
            (r"[ -~]+\bdocument[^x]{0,300}eval\(", &scripts),
            (r"(?s)[a-z].{900}window[^x]{0,300}zz", &scripts),
            (r"(?i)\w{0,500}\s*[ab]{0,1000}http://", &addresses),
            (r"(?i)\w{0,500}\s*[ab]{0,1000}http://", &two_letters),
            (r"[ab]{0,900}ab[ab]{900}?a", &two_letters),
            (r"[ab]*a[ab]{12}Z", &ended_by_a_z),
            (r"[ab]*a[ab]{15}Z", &ended_by_a_z),
            (r"(?s-u)[ -~]*?[ab]{0,4000}Q[ab]{3}zz", &after_other_bytes),
            (
                r"[a-m][a-z ]{29,900}#[^\n]{0,300}reads[0-9]",
                &rare_text_early,
            ),
            (
                r"[a-m][a-z ]{29,900}#[^\n]{0,900}reads[0-9]",
                &rare_text_early,
            ),
            (
                r"[a-m][a-z ]{0,300}#[^\n]{0,300}(reads){2}",
                &rare_text_early,
            ),
            (r"Zonce[^\n]{0,900}reads[0-9]", &rare_first),
            (r"\w[a-z ]{0,900}Zonce[^\n]{0,300}reads[0-9]", &rare_first),
            (
                r"(?s)the.{0,900}object.{0,900}words.{0,900}#",
                &rare_text_early,
            ),
            (r"(?s)[a-m].{0,60}reads.{0,60}scan[0-9]", &rare_text_early),
            (r"[^#]{87,900}b[a-m]{0,100}e[a-m]+[0-9]", &plain_words),
            (r"[^#]{87,2000}b[a-m]{0,100}e[a-m]+[0-9]", &plain_words),
            (&alike, &nearly_held),
            (r"a[^\n]{900}[0-9]", &one_line_over_and_over),
        ] {
            let (found, cheapest) = ALONE
                .into_iter()
                .filter_map(|way| found_and_units(way, expression, object, MOST_UNITS))
                .min_by_key(|(_, units)| *units)
                .unwrap();
            assert_eq!(
                found,
                found_by_the_library(expression, object),
                "{expression}"
            );
            let states = compile_text_lazily(expression)
                .unwrap()
                .forward()
                .get_nfa()
                .states()
                .len();
            let compiling_it = ExpressionWork::TextCompiled {
                states: u32::try_from(states).unwrap(),
            };
            let fixed_share = 20_000 + compiling_it.parts() / PARTS_OF_A_UNIT;
            let ways = u64::try_from(WAYS).unwrap();
            let most_units = ways * cheapest + fixed_share;
            let in_turn = found_and_units(EVERY_WAY, expression, object, most_units);
            let (found_in_turn, _) = in_turn.unwrap_or_else(|| {
                panic!("{expression}: more than {most_units} units, {cheapest} for the cheapest")
            });
            assert_eq!(found_in_turn, found, "{expression}");
        }
    }

    fn texts_alike_in_all_but_their_last_byte() -> String {
        let texts: Vec<String> = ('g'..='v')
            .map(|last| format!("{}{last}", "a".repeat(31)))
            .collect();
        format!(
            r"[b-m][^\n]{{0,900}}(?:{})[^\n]{{900}}[0-9]",
            texts.join("|")
        )
    }

    fn holding_one_of_them() -> Vec<u8> {
        [b"c".as_slice(), &b"a".repeat(31), b"q", &b"x".repeat(900)].concat()
    }

    fn nearly_holding_them(bytes: usize) -> Vec<u8> {
        let held = holding_one_of_them();
        [
            &held,
            b"\n".as_slice(),
            &b"a".repeat(bytes),
            b"\n",
            &held,
            b"7",
        ]
        .concat()
    }

    fn a_line_over_and_over(line: usize, bytes: usize) -> Vec<u8> {
        [
            drawn(b"ab", line).repeat(bytes / line).as_slice(),
            &b"a".repeat(909),
            b"7",
        ]
        .concat()
    }

    #[test]
    fn what_every_way_has_to_do_costs_little_for_a_byte() {
        let nearly_held_first = [
            b"a".repeat(300_000),
            b"\n".to_vec(),
            holding_one_of_them(),
            b"7".to_vec(),
        ]
        .concat();
        let lines = a_line_over_and_over(3_600, 1_800_000);
        for (expression, object, most_units_for_a_byte) in [
            (
                texts_alike_in_all_but_their_last_byte(),
                &nearly_held_first,
                4,
            ),
            (String::from(r"a[^\n]{900}[0-9]"), &lines, 40),
        ] {
            let most_units = u64::try_from(object.len()).unwrap() * most_units_for_a_byte;
            let found = found_and_units(EVERY_WAY, &expression, object, most_units);
            assert!(
                found.is_some_and(|(found, _)| found.len() == 1),
                "{expression}"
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
            let found = found_and_units(EVERY_WAY, expression, &letters, 10_000);
            assert!(found.is_some_and(|(found, _)| found.is_empty()));
        }
    }

    #[test]
    fn a_start_whose_automaton_makes_too_many_states_is_followed_by_threads() {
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
            for ways in ALONE {
                let work = WorkMeter::unlimited();
                match found_by(ways, WaysInTurn::new(), (expression, &object), &work) {
                    Ok(found) => assert_eq!(found, [(2, object.len() - 4)], "{expression}"),
                    Err(ExpressionSearchFailure::Unsearchable) => {}
                    Err(other) => panic!("{other:?}"),
                }
            }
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
        let work = WorkMeter::unlimited();
        let by_threads = without_turns(ThreadSearch::of(lazy.forward().get_nfa()).search(
            &mut HeldSubject(&object),
            0,
            Anchored::No,
            SearchedFor::WhereTheMatchEnds,
            &SearchedWork::charging(&work),
        ))
        .unwrap();
        let (found, units) = found_and_units(WHOLE, EXPRESSION, &object, u64::MAX / 2).unwrap();
        assert!(by_threads.is_none() && found.is_empty());
        assert!(3 * units < 2 * work.spent(), "{units} of {}", work.spent());
    }

    #[test]
    fn a_search_that_threads_joined_is_cheap_again_once_few_states_serve_for_the_rest() {
        const EXPRESSION: &str = r"a[^\n]{900}[0-9]";
        let hard = drawn(b"ab", 20_000);
        let object = [hard.as_slice(), &b"a".repeat(2_000_000), b"7"].concat();
        let (_, for_the_hard_part) =
            found_and_units(WHOLE, EXPRESSION, &hard, u64::MAX / 2).unwrap();
        let (found, units) = found_and_units(WHOLE, EXPRESSION, &object, u64::MAX / 2).unwrap();
        assert_eq!(found, [(object.len() - 902, object.len())]);
        assert!(
            units < 4 * for_the_hard_part,
            "{units}, {for_the_hard_part}"
        );
    }
}
