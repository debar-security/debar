use regex_automata::dfa::{StartKind, dense};
use regex_automata::nfa::thompson::{self, NFA, WhichCaptures};
use regex_automata::util::syntax;
use regex_automata::{MatchKind, hybrid, meta};
use regex_syntax::hir::{Hir, HirKind, Repetition};

use crate::expression_text::expression_text;

pub const LARGEST_AUTOMATON_IN_IMAGE: usize = 256 * 1024;
const REPEATS_REQUIRED_BY_A_WIDER_AUTOMATON: [u32; 4] = [64, 16, 4, 1];
const LARGEST_DETERMINIZATION: usize = 16 * 1024 * 1024;
const LARGEST_COMPILED_EXPRESSION: usize = 16 * 1024 * 1024;
const TIMES_CLEARED_BEFORE_GIVING_UP: usize = 3;
const FEWEST_BYTES_SEARCHED_FOR_A_STATE: usize = 10;
pub const AUTOMATON_ALIGNMENT: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpressionNotCompiled {
    TooLarge,
}

pub enum CompiledExpression {
    InImage { forward: Vec<u8>, reverse: Vec<u8> },
    FromText { wider: Option<Vec<u8>> },
}

pub struct BuiltExpression {
    pub text: String,
    pub states: usize,
    pub compiled: CompiledExpression,
}

fn nfa_of(hir: &Hir, reverse: bool) -> Result<NFA, ExpressionNotCompiled> {
    thompson::Compiler::new()
        .configure(
            thompson::Config::new()
                .utf8(false)
                .reverse(reverse)
                .which_captures(WhichCaptures::None)
                .nfa_size_limit(Some(LARGEST_COMPILED_EXPRESSION)),
        )
        .build_from_hir(hir)
        .map_err(|_| ExpressionNotCompiled::TooLarge)
}

fn dense_automaton(nfa: &NFA, reverse: bool) -> Option<Vec<u8>> {
    let config = dense::Config::new()
        .minimize(false)
        .byte_classes(true)
        .dfa_size_limit(Some(LARGEST_AUTOMATON_IN_IMAGE))
        .determinize_size_limit(Some(LARGEST_DETERMINIZATION));
    let config = if reverse {
        config
            .prefilter(None)
            .start_kind(StartKind::Anchored)
            .match_kind(MatchKind::All)
    } else {
        config
            .start_kind(StartKind::Both)
            .match_kind(MatchKind::LeftmostFirst)
    };
    let automaton = dense::Builder::new()
        .configure(config)
        .build_from_nfa(nfa)
        .ok()?;
    let mut bytes = vec![0u8; automaton.write_to_len()];
    automaton.write_to_little_endian(&mut bytes).ok()?;
    (bytes.len() <= LARGEST_AUTOMATON_IN_IMAGE).then_some(bytes)
}

pub fn build(hir: &Hir) -> Result<BuiltExpression, ExpressionNotCompiled> {
    let forward_nfa = nfa_of(hir, false)?;
    let reverse_nfa = nfa_of(hir, true)?;
    let compiled = match (
        dense_automaton(&forward_nfa, false),
        dense_automaton(&reverse_nfa, true),
    ) {
        (Some(forward), Some(reverse))
            if forward.len().saturating_add(reverse.len()) <= LARGEST_AUTOMATON_IN_IMAGE =>
        {
            CompiledExpression::InImage { forward, reverse }
        }
        _ => CompiledExpression::FromText {
            wider: narrowest_wider_automaton(hir)?,
        },
    };
    Ok(BuiltExpression {
        text: expression_text(hir),
        states: forward_nfa
            .states()
            .len()
            .saturating_add(reverse_nfa.states().len()),
        compiled,
    })
}

fn narrowest_wider_automaton(hir: &Hir) -> Result<Option<Vec<u8>>, ExpressionNotCompiled> {
    for most_required in REPEATS_REQUIRED_BY_A_WIDER_AUTOMATON {
        let wider = with_repeats_unbounded(hir, most_required);
        if let Some(automaton) = dense_automaton(&nfa_of(&wider, false)?, false) {
            return Ok(Some(automaton));
        }
    }
    Ok(None)
}

fn with_repeats_unbounded(hir: &Hir, most_required: u32) -> Hir {
    let with_repeats_unbounded = |hir: &Hir| with_repeats_unbounded(hir, most_required);
    match hir.kind() {
        HirKind::Empty | HirKind::Literal(_) | HirKind::Class(_) | HirKind::Look(_) => hir.clone(),
        HirKind::Capture(capture) => with_repeats_unbounded(&capture.sub),
        HirKind::Concat(parts) => Hir::concat(parts.iter().map(with_repeats_unbounded).collect()),
        HirKind::Alternation(choices) => {
            Hir::alternation(choices.iter().map(with_repeats_unbounded).collect())
        }
        HirKind::Repetition(repetition) => {
            let is_counted = repetition.min > 1 || repetition.max.is_some_and(|most| most > 1);
            let (min, max) = if is_counted {
                (repetition.min.min(most_required), None)
            } else {
                (repetition.min, repetition.max)
            };
            Hir::repetition(Repetition {
                min,
                max,
                greedy: repetition.greedy,
                sub: Box::new(with_repeats_unbounded(&repetition.sub)),
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutomatonMalformed;

pub fn compile_text(text: &str) -> Result<meta::Regex, AutomatonMalformed> {
    meta::Builder::new()
        .configure(
            meta::Config::new()
                .match_kind(MatchKind::LeftmostFirst)
                .utf8_empty(false)
                .nfa_size_limit(Some(LARGEST_COMPILED_EXPRESSION)),
        )
        .syntax(syntax::Config::new().unicode(false).utf8(false))
        .build(text)
        .map_err(|_| AutomatonMalformed)
}

pub type LazyExpression = hybrid::regex::Regex;

pub fn compile_text_lazily(text: &str) -> Result<LazyExpression, AutomatonMalformed> {
    hybrid::regex::Builder::new()
        .syntax(syntax::Config::new().unicode(false).utf8(false))
        .thompson(lazily_compiled())
        .dfa(lazily_built())
        .build(text)
        .map_err(|_| AutomatonMalformed)
}

pub(crate) fn lazily_compiled() -> thompson::Config {
    thompson::Config::new()
        .utf8(false)
        .which_captures(WhichCaptures::None)
        .nfa_size_limit(Some(LARGEST_COMPILED_EXPRESSION))
}

pub(crate) fn lazily_built() -> hybrid::dfa::Config {
    hybrid::dfa::Config::new()
        .match_kind(MatchKind::LeftmostFirst)
        .byte_classes(true)
        .minimum_cache_clear_count(Some(TIMES_CLEARED_BEFORE_GIVING_UP))
        .minimum_bytes_per_state(Some(FEWEST_BYTES_SEARCHED_FOR_A_STATE))
        .skip_cache_capacity_check(true)
}

pub fn compile_text_for_one_search(text: &str) -> Result<hybrid::dfa::DFA, AutomatonMalformed> {
    hybrid::dfa::Builder::new()
        .syntax(syntax::Config::new().unicode(false).utf8(false))
        .thompson(lazily_compiled())
        .configure(lazily_built())
        .build(text)
        .map_err(|_| AutomatonMalformed)
}

pub fn compile_text_read_backwards(text: &str) -> Result<hybrid::dfa::DFA, AutomatonMalformed> {
    hybrid::dfa::Builder::new()
        .syntax(syntax::Config::new().unicode(false).utf8(false))
        .thompson(lazily_compiled().reverse(true))
        .configure(
            hybrid::dfa::Config::new()
                .match_kind(MatchKind::All)
                .skip_cache_capacity_check(true),
        )
        .build(text)
        .map_err(|_| AutomatonMalformed)
}

pub type InPlaceAutomaton<'m> = dense::DFA<&'m [u32]>;

pub fn automaton_in_place(bytes: &[u8]) -> Result<InPlaceAutomaton<'_>, AutomatonMalformed> {
    dense::DFA::from_bytes(bytes)
        .map(|(automaton, _)| automaton)
        .map_err(|_| AutomatonMalformed)
}

pub struct BuiltSearch {
    pub text: String,
    pub automaton: Option<Vec<u8>>,
}

pub fn build_search(hir: &Hir) -> Result<BuiltSearch, ExpressionNotCompiled> {
    let nfa = nfa_of(hir, false)?;
    Ok(BuiltSearch {
        text: expression_text(hir),
        automaton: dense_automaton(&nfa, false),
    })
}

pub fn build_text(hir: &Hir) -> Result<String, ExpressionNotCompiled> {
    nfa_of(hir, true)?;
    Ok(expression_text(hir))
}

pub struct BuiltNameSearch {
    pub text: String,
    pub states: usize,
    pub automaton: BuiltNameAutomaton,
}

pub enum BuiltNameAutomaton {
    MatchesTheSame(Vec<u8>),
    MatchesMore(Vec<u8>),
    TooLarge,
}

pub fn build_name_search(hir: &Hir) -> Result<BuiltNameSearch, ExpressionNotCompiled> {
    let nfa = nfa_of(hir, false)?;
    let automaton = match dense_automaton(&nfa, false) {
        Some(same) => BuiltNameAutomaton::MatchesTheSame(same),
        None => narrowest_wider_automaton(hir)?.map_or(
            BuiltNameAutomaton::TooLarge,
            BuiltNameAutomaton::MatchesMore,
        ),
    };
    Ok(BuiltNameSearch {
        text: expression_text(hir),
        states: nfa.states().len(),
        automaton,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use regex_automata::meta;

    use regex_automata::nfa::thompson::pikevm::PikeVM;
    use regex_automata::util::syntax;

    use super::{REPEATS_REQUIRED_BY_A_WIDER_AUTOMATON, compile_text, with_repeats_unbounded};

    const PARTS: [&str; 10] = [
        "a", "b", "[ab]", "[^a]", "[^a]*", "[^b]+", "[^a]*?", "[ab]?", "(?:ab|b)", "[^a]{2}",
    ];
    const LETTERS: [u8; 3] = *b"abx";
    const PARTS_IN_AN_EXPRESSION: usize = 4;
    const LONGEST_SUBJECT: u32 = 5;

    fn every_expression() -> Vec<String> {
        let mut expressions = vec![String::new()];
        for _ in 0..PARTS_IN_AN_EXPRESSION {
            expressions = expressions
                .iter()
                .flat_map(|expression| PARTS.map(|part| format!("{expression}{part}")))
                .collect();
        }
        expressions
            .into_iter()
            .map(|expression| format!("(?s-u:{expression})"))
            .collect()
    }

    fn every_subject() -> Vec<Vec<u8>> {
        let mut subjects = vec![Vec::new()];
        let mut longest = subjects.clone();
        for _ in 0..LONGEST_SUBJECT {
            longest = longest
                .iter()
                .flat_map(|subject| LETTERS.map(|letter| [subject.as_slice(), &[letter]].concat()))
                .collect();
            subjects.extend_from_slice(&longest);
        }
        subjects
    }

    #[test]
    fn an_expression_compiled_from_text_finds_what_a_thread_for_each_choice_finds() {
        let subjects = every_subject();
        for expression in every_expression() {
            let compiled = compile_text(&expression).unwrap();
            let threads = PikeVM::builder()
                .syntax(syntax::Config::new().unicode(false).utf8(false))
                .build(&expression)
                .unwrap();
            let mut cache = threads.create_cache();
            for subject in &subjects {
                assert_eq!(
                    compiled.find(subject),
                    threads.find_iter(&mut cache, subject).next(),
                    "{expression} on {subject:?}"
                );
            }
        }
    }

    #[test]
    fn choices_that_start_alike_are_still_tried_in_their_order() {
        for (expression, subject, end) in [
            ("(?-u:ab*b|ab*c)", "abbc", 3),
            ("(?-u:a*?b|a*?a)", "aab", 3),
            ("(?-u:(?:a|ab)c?x|(?:a|ab)c?)", "abx", 3),
        ] {
            assert_eq!(
                compile_text(expression)
                    .unwrap()
                    .find(subject)
                    .map(|found| found.end()),
                Some(end),
                "{expression} on {subject}"
            );
        }
    }

    #[test]
    fn a_wider_automaton_matches_whatever_the_expression_matches() {
        for most_required in REPEATS_REQUIRED_BY_A_WIDER_AUTOMATON {
            for least in [most_required, most_required.saturating_add(1), 2] {
                let expression = format!("xa{{{least}}}y");
                let wider = with_repeats_unbounded(
                    &regex_syntax::parse(&expression).unwrap(),
                    most_required,
                );
                let object = format!("x{}y", "a".repeat(usize::try_from(least).unwrap()));
                assert!(
                    meta::Regex::builder()
                        .build_from_hir(&wider)
                        .unwrap()
                        .is_match(&object),
                    "{expression} asking for {most_required}"
                );
            }
        }
    }
}
