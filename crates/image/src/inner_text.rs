use regex_automata::hybrid;
use regex_automata::nfa::thompson;
use regex_automata::util::syntax;
use regex_automata::{MatchKind, util::syntax::parse_with};
use regex_syntax::hir::{Class, Hir, HirKind};

use crate::expression_automata::{AutomatonMalformed, lazily_built, lazily_compiled};
use crate::required_text::only_letter_of;

const MOST_TEXTS_TOLD_APART: usize = 16;
const MOST_BYTES_OF_A_TEXT: usize = 32;
const MOST_BYTES_OF_A_CLASS_TAKEN_FOR_TEXTS: usize = 3;

pub struct InnerText {
    pub before: hybrid::dfa::DFA,
    pub longest_before: Option<usize>,
}

pub struct RequiredText {
    pub one_of: Vec<Vec<u8>>,
    pub starts_a_match: bool,
    at: usize,
}

pub struct ExpressionTexts {
    pub first: Vec<Vec<u8>>,
    pub in_order: Vec<RequiredText>,
    parts: Vec<Hir>,
}

pub fn texts_of(expression: &str) -> Result<ExpressionTexts, AutomatonMalformed> {
    let syntax = syntax::Config::new().unicode(false).utf8(false);
    let expression = parse_with(expression, &syntax).map_err(|_| AutomatonMalformed)?;
    let parts = parts_of(expression);
    Ok(ExpressionTexts {
        first: first_texts(&parts),
        in_order: texts_in_order(&parts),
        parts,
    })
}

impl ExpressionTexts {
    #[must_use]
    pub fn longest_before(&self, text: &RequiredText) -> Option<usize> {
        self.parts
            .iter()
            .take(text.at)
            .try_fold(0usize, |longest, part| {
                longest.checked_add(part.properties().maximum_len()?)
            })
    }

    #[must_use]
    pub fn before(&self, text: &RequiredText) -> Option<InnerText> {
        if text.at == 0 {
            return None;
        }
        let before = Hir::concat(self.parts.iter().take(text.at).cloned().collect());
        let before = thompson::Compiler::new()
            .configure(lazily_compiled().reverse(true))
            .build_from_hir(&before)
            .ok()?;
        let before = hybrid::dfa::Builder::new()
            .configure(lazily_built().match_kind(MatchKind::All))
            .build_from_nfa(before)
            .ok()?;
        Some(InnerText {
            before,
            longest_before: self.longest_before(text),
        })
    }
}

fn looks_starting(parts: &[Hir]) -> usize {
    parts
        .iter()
        .take_while(|part| matches!(part.kind(), HirKind::Look(_)))
        .count()
}

fn first_texts(parts: &[Hir]) -> Vec<Vec<u8>> {
    parts
        .get(looks_starting(parts)..)
        .and_then(texts_starting)
        .unwrap_or_default()
}

fn texts_in_order(parts: &[Hir]) -> Vec<RequiredText> {
    let looks = looks_starting(parts);
    let mut texts = Vec::new();
    let mut at = 0usize;
    while let Some(ahead) = parts.get(at..).filter(|ahead| !ahead.is_empty()) {
        if let Some(one_of) = texts_starting(ahead) {
            texts.push(RequiredText {
                one_of,
                starts_a_match: at <= looks,
                at,
            });
        }
        let one_text = ahead.iter().take_while(|part| holds_one_text(part)).count();
        at = at.saturating_add(one_text.max(1));
    }
    texts
}

fn holds_one_text(part: &Hir) -> bool {
    match part.kind() {
        HirKind::Literal(_) => true,
        HirKind::Class(class) => only_letter_of(class).is_some(),
        _ => false,
    }
}

fn parts_of(expression: Hir) -> Vec<Hir> {
    match expression.into_kind() {
        HirKind::Capture(capture) => parts_of(*capture.sub),
        HirKind::Concat(parts) => parts.into_iter().flat_map(parts_of).collect(),
        HirKind::Empty => Vec::new(),
        HirKind::Literal(literal) => vec![Hir::literal(literal.0)],
        HirKind::Class(class) => vec![Hir::class(class)],
        HirKind::Look(look) => vec![Hir::look(look)],
        HirKind::Repetition(repetition) => vec![Hir::repetition(repetition)],
        HirKind::Alternation(choices) => vec![Hir::alternation(choices)],
    }
}

fn texts_starting(parts: &[Hir]) -> Option<Vec<Vec<u8>>> {
    let (first, after) = parts.split_first()?;
    let texts = texts_starting_with(first, after)?;
    let mut texts: Vec<Vec<u8>> = texts.into_iter().map(|text| text.held).collect();
    if texts.iter().any(Vec::is_empty) {
        return None;
    }
    texts.sort_unstable();
    texts.dedup();
    Some(texts)
}

fn texts_starting_with(first: &Hir, after: &[Hir]) -> Option<Vec<Text>> {
    match first.kind() {
        HirKind::Capture(capture) => texts_starting_with(&capture.sub, after),
        HirKind::Alternation(choices) if choices.len() <= MOST_TEXTS_TOLD_APART => Some(
            choices
                .iter()
                .map(|choice| Text::default().followed_by(choice))
                .collect(),
        ),
        HirKind::Alternation(_) => None,
        HirKind::Class(class) if only_letter_of(class).is_none() => {
            let texts = few_bytes_of(class)?.into_iter().map(|byte| {
                let start = Text {
                    held: vec![byte],
                    is_over: false,
                };
                start.followed_by_each(after)
            });
            Some(texts.collect())
        }
        _ => Some(vec![
            Text::default().followed_by(first).followed_by_each(after),
        ]),
    }
}

fn few_bytes_of(class: &Class) -> Option<Vec<u8>> {
    let Class::Bytes(bytes) = class else {
        return None;
    };
    let few: Vec<u8> = bytes
        .iter()
        .flat_map(|range| range.start()..=range.end())
        .take(MOST_BYTES_OF_A_CLASS_TAKEN_FOR_TEXTS.saturating_add(1))
        .map(|byte| byte.to_ascii_lowercase())
        .collect();
    (few.len() <= MOST_BYTES_OF_A_CLASS_TAKEN_FOR_TEXTS).then_some(few)
}

#[derive(Default)]
struct Text {
    held: Vec<u8>,
    is_over: bool,
}

impl Text {
    fn followed_by_each(mut self, parts: &[Hir]) -> Self {
        for part in parts {
            if self.is_over {
                break;
            }
            self = self.followed_by(part);
        }
        self
    }

    fn followed_by(mut self, part: &Hir) -> Self {
        if self.is_over {
            return self;
        }
        match part.kind() {
            HirKind::Empty => {}
            HirKind::Literal(literal) => {
                self.held
                    .extend(literal.0.iter().map(u8::to_ascii_lowercase));
            }
            HirKind::Class(class) => match only_letter_of(class) {
                Some(letter) => self.held.push(letter),
                None => self.is_over = true,
            },
            HirKind::Capture(capture) => self = self.followed_by(&capture.sub),
            HirKind::Concat(parts) => self = self.followed_by_each(parts),
            HirKind::Repetition(repetition) if repetition.min > 0 => {
                self = self.followed_by(&repetition.sub);
                self.is_over = true;
            }
            HirKind::Look(_) | HirKind::Repetition(_) | HirKind::Alternation(_) => {
                self.is_over = true;
            }
        }
        if self.held.len() >= MOST_BYTES_OF_A_TEXT {
            self.held.truncate(MOST_BYTES_OF_A_TEXT);
            self.is_over = true;
        }
        self
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::texts_of;

    fn inside(expression: &str) -> Vec<Vec<String>> {
        let texts = texts_of(expression).unwrap().in_order;
        texts
            .into_iter()
            .filter(|text| !text.starts_a_match)
            .map(|text| as_strings(text.one_of))
            .collect()
    }

    fn as_strings(texts: Vec<Vec<u8>>) -> Vec<String> {
        texts
            .into_iter()
            .map(|text| String::from_utf8(text).unwrap())
            .collect()
    }

    #[test]
    fn the_texts_one_of_which_every_match_starts_with_are_first() {
        let first = |expression| as_strings(texts_of(expression).unwrap().first);
        assert_eq!(first(r"\bword[a-z]"), ["word"]);
        assert_eq!(first("(?i)((Eval|(script)x).*)y"), ["eval", "scriptx"]);
        assert_eq!(first("(ab)+c"), ["ab"]);
        for nothing in ["[a-z]word", "(word)?x", "(word|.x)y", "word|.x", ""] {
            assert_eq!(first(nothing), Vec::<String>::new(), "{nothing}");
        }
    }

    #[test]
    fn the_texts_every_match_holds_are_in_the_order_it_holds_them_in() {
        let in_order = |expression| {
            let texts = texts_of(expression).unwrap().in_order;
            texts
                .into_iter()
                .map(|text| as_strings(text.one_of))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            in_order(r"(?i)\beval.(on|if(ice)?)[a-z](x|yy)(zz)?9"),
            [vec!["eval"], vec!["if", "on"], vec!["x", "yy"], vec!["9"]]
        );
        assert_eq!(in_order("ab(cd)+ef.g"), [["abcd"], ["cd"], ["ef"], ["g"]]);
        assert_eq!(in_order("(ab|.)(c)*[d-g]"), Vec::<Vec<String>>::new());
        assert_eq!(
            in_order(".[!#]a.[xXy]"),
            [vec!["!a", "#a"], vec!["a"], vec!["x", "y"]]
        );
    }

    #[test]
    fn every_text_a_match_holds_after_its_first_part_is_inside() {
        assert_eq!(inside("[a-z]{9}abc[0-9]wordy"), [["abc"], ["wordy"]]);
        assert_eq!(inside("[a-z]{9}(eval)+x"), [["eval"], ["x"]]);
        assert_eq!(inside("(.{0,9}((?i)Word))x"), [["wordx"]]);
        assert_eq!(
            inside(".+(eval|(script)x)y"),
            [vec!["eval", "scriptx"], vec!["y"]]
        );
    }

    #[test]
    fn text_a_match_starts_with_or_may_lack_is_not_inside() {
        for nothing in [
            "word[a-z]",
            r"\bword[a-z]",
            ".+(word)?",
            ".+(word|[a-z])",
            ".+[a-d]",
            ".+(ab)*",
            "(word|other).|.x",
        ] {
            assert_eq!(inside(nothing), Vec::<Vec<String>>::new(), "{nothing}");
        }
    }

    #[test]
    fn a_text_is_told_by_its_first_bytes_and_each_only_once() {
        let long = "a".repeat(1_000);
        let texts = texts_of(&format!("({long}b|{long}c|.*)|{long}")).unwrap();
        assert_eq!(texts.first, Vec::<Vec<u8>>::new());
        let texts = texts_of(&format!("({long}b|{long}c)[0-9]{long}")).unwrap();
        let told: Vec<Vec<String>> = texts
            .in_order
            .into_iter()
            .map(|text| as_strings(text.one_of))
            .collect();
        assert_eq!(told, [["a".repeat(32)], ["a".repeat(32)]]);
    }

    #[test]
    fn the_part_before_a_text_ends_where_the_text_begins() {
        let texts = texts_of("a.{0,7}bc[0-9]*(de|f)").unwrap();
        let before: Vec<Option<usize>> = texts
            .in_order
            .iter()
            .map(|text| texts.longest_before(text))
            .collect();
        assert_eq!(before, [Some(0), Some(8), None]);
        let compiled: Vec<bool> = texts
            .in_order
            .iter()
            .map(|text| texts.before(text).is_some())
            .collect();
        assert_eq!(compiled, [false, true, true]);
    }
}
