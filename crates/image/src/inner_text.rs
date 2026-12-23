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

pub fn text_inside(expression: &str) -> Result<Option<InnerText>, AutomatonMalformed> {
    let syntax = syntax::Config::new().unicode(false).utf8(false);
    let expression = parse_with(expression, &syntax).map_err(|_| AutomatonMalformed)?;
    let parts = parts_of(expression);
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
    use super::text_inside;

    fn inside(expression: &str) -> Option<Vec<String>> {
        text_inside(expression).unwrap().map(|inner| {
            inner
                .one_of
                .into_iter()
                .map(|text| String::from_utf8(text).unwrap())
                .collect()
        })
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
