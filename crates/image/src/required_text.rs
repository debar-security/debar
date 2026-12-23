use regex_syntax::hir::{Class, Hir, HirKind};

pub const REQUIRED_PIECE_BYTES: usize = 4;
pub const PIECES_OF_AN_ALTERNATIVE: usize = 4;
const MOST_ALTERNATIVES: usize = 16;

pub type RequiredPiece = [u8; REQUIRED_PIECE_BYTES];
pub type Alternative = [RequiredPiece; PIECES_OF_AN_ALTERNATIVE];

#[derive(Default)]
struct Runs {
    ended: Vec<Vec<Vec<u8>>>,
    current: Vec<u8>,
}

#[must_use]
pub fn required_text(expression: &Hir) -> Vec<Alternative> {
    required_runs(expression)
        .unwrap_or_default()
        .iter()
        .map(|run| pieces_of(run))
        .collect()
}

fn pieces_of(run: &[u8]) -> Alternative {
    let starts = run.len().saturating_sub(REQUIRED_PIECE_BYTES);
    let last = PIECES_OF_AN_ALTERNATIVE.saturating_sub(1);
    std::array::from_fn(|piece| {
        let start = starts.saturating_mul(piece).checked_div(last).unwrap_or(0);
        run.get(start..)
            .and_then(|from| from.first_chunk())
            .copied()
            .unwrap_or_default()
    })
}

fn required_runs(expression: &Hir) -> Option<Vec<Vec<u8>>> {
    let mut runs = Runs::default();
    runs.read(expression);
    runs.end();
    runs.ended
        .into_iter()
        .filter(|alternatives| alternatives.len() <= MOST_ALTERNATIVES)
        .max_by_key(|alternatives| {
            (
                alternatives.iter().map(Vec::len).min().unwrap_or(0),
                usize::MAX.saturating_sub(alternatives.len()),
            )
        })
}

impl Runs {
    fn end(&mut self) {
        let run = std::mem::take(&mut self.current);
        if run.len() >= REQUIRED_PIECE_BYTES {
            self.ended.push(vec![run]);
        }
    }

    fn read(&mut self, expression: &Hir) {
        match expression.kind() {
            HirKind::Empty | HirKind::Look(_) => {}
            HirKind::Literal(literal) => self
                .current
                .extend(literal.0.iter().map(u8::to_ascii_lowercase)),
            HirKind::Class(class) => match only_letter_of(class) {
                Some(letter) => self.current.push(letter),
                None => self.end(),
            },
            HirKind::Capture(capture) => self.read(&capture.sub),
            HirKind::Concat(parts) => {
                for part in parts {
                    self.read(part);
                }
            }
            HirKind::Repetition(repetition) => {
                if repetition.min == 1 && repetition.max == Some(1) {
                    self.read(&repetition.sub);
                    return;
                }
                self.end();
                if repetition.min > 0 {
                    self.ended.extend(required_runs(&repetition.sub));
                }
            }
            HirKind::Alternation(choices) => {
                self.end();
                let every_choice: Option<Vec<Vec<Vec<u8>>>> =
                    choices.iter().map(required_runs).collect();
                self.ended
                    .extend(every_choice.map(|choices| choices.concat()));
            }
        }
    }
}

pub(crate) fn only_letter_of(class: &Class) -> Option<u8> {
    let Class::Bytes(bytes) = class else {
        return None;
    };
    let mut letters = bytes
        .iter()
        .flat_map(|range| range.start()..=range.end())
        .take(3)
        .map(|byte| byte.to_ascii_lowercase());
    let first = letters.next()?;
    letters.all(|letter| letter == first).then_some(first)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use regex_syntax::hir::Hir;

    use super::required_runs;

    fn hir(expression: &str) -> Hir {
        regex_syntax::ParserBuilder::new()
            .unicode(false)
            .utf8(false)
            .build()
            .parse(expression)
            .unwrap()
    }

    fn required(expression: &str) -> Vec<String> {
        required_runs(&hir(expression))
            .unwrap_or_default()
            .into_iter()
            .map(|run| String::from_utf8(run).unwrap())
            .collect()
    }

    #[test]
    fn the_longest_text_every_match_holds_is_required() {
        assert_eq!(required("ab[0-9]+cdef.*ghijkl"), ["ghijkl"]);
        assert_eq!(required("(?i)Invoice[a-z]"), ["invoice"]);
        assert_eq!(required(r"\bword\b"), ["word"]);
        assert_eq!(required("(eval)+x"), ["eval"]);
        assert_eq!(required("([a-z]{2}text){3}"), ["text"]);
    }

    #[test]
    fn a_choice_requires_one_of_what_its_branches_require() {
        assert_eq!(required("a(first|second)"), ["first", "second"]);
        assert_eq!(required("(first|[0-9]+)"), Vec::<String>::new());
    }

    #[test]
    fn text_a_match_may_lack_is_not_required() {
        assert_eq!(required("(optional)?"), Vec::<String>::new());
        assert_eq!(required("(never){0}abc"), Vec::<String>::new());
        assert_eq!(required("abc[0-9]def"), Vec::<String>::new());
        assert_eq!(required("maybe*x"), ["mayb"]);
    }
}
