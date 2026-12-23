use regex_automata::hybrid;
use regex_automata::nfa::thompson;
use regex_automata::util::syntax;
use regex_automata::{MatchKind, util::syntax::parse_with};
use regex_syntax::hir::{Hir, HirKind};

use crate::expression_automata::{AutomatonMalformed, lazily_built, lazily_compiled};
use crate::required_text::only_letter_of;

const MOST_INNER_TEXTS: usize = 16;

pub struct InnerText {
    pub one_of: Vec<Vec<u8>>,
    pub before: hybrid::dfa::DFA,
    pub longest_before: Option<usize>,
}

pub struct ExpressionTexts {
    pub first: Vec<Vec<u8>>,
    pub in_order: Vec<Vec<Vec<u8>>>,
    pub inside: Option<InnerText>,
}

pub fn texts_of(expression: &str) -> Result<ExpressionTexts, AutomatonMalformed> {
    let syntax = syntax::Config::new().unicode(false).utf8(false);
    let expression = parse_with(expression, &syntax).map_err(|_| AutomatonMalformed)?;
    let parts = parts_of(expression);
    Ok(ExpressionTexts {
        first: first_texts(&parts),
        in_order: texts_in_order(&parts),
        inside: text_inside(parts)?,
    })
}

fn first_texts(parts: &[Hir]) -> Vec<Vec<u8>> {
    let looks = parts
        .iter()
        .take_while(|part| matches!(part.kind(), HirKind::Look(_)))
        .count();
    parts
        .get(looks..)
        .and_then(texts_starting)
        .unwrap_or_default()
}

fn texts_in_order(parts: &[Hir]) -> Vec<Vec<Vec<u8>>> {
    let mut texts = Vec::new();
    let mut parts = parts;
    while let Some((first, rest)) = parts.split_first() {
        texts.extend(texts_starting(parts));
        parts = rest;
        if holds_one_text(first) {
            let joined = parts.iter().take_while(|part| holds_one_text(part)).count();
            parts = parts.get(joined..).unwrap_or_default();
        }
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

fn text_inside(parts: Vec<Hir>) -> Result<Option<InnerText>, AutomatonMalformed> {
    let Some((at, one_of)) = longest_text(&parts) else {
        return Ok(None);
    };
    let before = Hir::concat(parts.into_iter().take(at).collect());
    let longest_before = before.properties().maximum_len();
    let before = thompson::Compiler::new()
        .configure(lazily_compiled().reverse(true))
        .build_from_hir(&before)
        .map_err(|_| AutomatonMalformed)?;
    let before = hybrid::dfa::Builder::new()
        .configure(lazily_built().match_kind(MatchKind::All))
        .build_from_nfa(before)
        .map_err(|_| AutomatonMalformed)?;
    Ok(Some(InnerText {
        one_of,
        before,
        longest_before,
    }))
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

fn longest_text(parts: &[Hir]) -> Option<(usize, Vec<Vec<u8>>)> {
    (1..parts.len())
        .filter_map(|at| Some((at, texts_starting(parts.get(at..)?)?)))
        .max_by_key(|(at, texts)| {
            (
                texts.iter().map(Vec::len).min().unwrap_or(0),
                usize::MAX.saturating_sub(*at),
            )
        })
}

fn texts_starting(parts: &[Hir]) -> Option<Vec<Vec<u8>>> {
    let texts = match parts.first()?.kind() {
        HirKind::Alternation(choices) => choices
            .iter()
            .map(|choice| text_starting(&parts_of(choice.clone())))
            .collect(),
        _ => vec![text_starting(parts)],
    };
    (texts.len() <= MOST_INNER_TEXTS && texts.iter().all(|text| !text.is_empty())).then_some(texts)
}

fn text_starting(parts: &[Hir]) -> Vec<u8> {
    let mut text = Vec::new();
    for part in parts {
        match part.kind() {
            HirKind::Literal(literal) => {
                text.extend(literal.0.iter().map(u8::to_ascii_lowercase));
            }
            HirKind::Class(class) => match only_letter_of(class) {
                Some(letter) => text.push(letter),
                None => break,
            },
            HirKind::Repetition(repetition) if repetition.min > 0 => {
                text.extend(text_starting(&parts_of((*repetition.sub).clone())));
                break;
            }
            _ => break,
        }
    }
    text
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::texts_of;

    fn inside(expression: &str) -> Option<Vec<String>> {
        let texts = texts_of(expression).unwrap();
        texts.inside.map(|inner| as_strings(inner.one_of))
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
            texts.into_iter().map(as_strings).collect::<Vec<_>>()
        };
        assert_eq!(
            in_order(r"(?i)\beval.(on|if(ice)?)[a-z](x|yy)(zz)?9"),
            [vec!["eval"], vec!["on", "if"], vec!["x", "yy"], vec!["9"]]
        );
        assert_eq!(in_order("ab(cd)+ef.g"), [["abcd"], ["cd"], ["ef"], ["g"]]);
        assert_eq!(in_order("(ab|.)(c)*[de]"), Vec::<Vec<String>>::new());
    }

    #[test]
    fn the_longest_text_a_match_holds_after_its_first_part_is_inside() {
        assert_eq!(inside("[a-z]{9}abc[0-9]wordy"), Some(vec!["wordy".into()]));
        assert_eq!(inside("[a-z]{9}(eval)+x"), Some(vec!["eval".into()]));
        assert_eq!(inside("(.{0,9}((?i)Word))x"), Some(vec!["wordx".into()]));
        assert_eq!(
            inside(".+(eval|(script)x)y"),
            Some(vec!["eval".into(), "scriptx".into()])
        );
    }

    #[test]
    fn text_a_match_starts_with_or_may_lack_is_not_inside() {
        assert_eq!(inside("word[a-z]"), None);
        assert_eq!(inside(".+(word)?"), None);
        assert_eq!(inside(".+(word|[a-z])"), None);
        assert_eq!(inside(".+[ab]"), None);
        assert_eq!(inside(".+(ab)*"), None);
        assert_eq!(inside("(word|other).|.x"), None);
    }
}
