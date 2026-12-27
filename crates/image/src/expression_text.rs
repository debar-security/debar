use regex_syntax::hir::{Class, Hir, HirKind, Repetition};

#[must_use]
pub fn expression_text(expression: &Hir) -> String {
    let mut text = String::new();
    write_expression(expression, &mut text);
    text
}

fn write_expression(expression: &Hir, text: &mut String) {
    match expression.kind() {
        HirKind::Empty
        | HirKind::Literal(_)
        | HirKind::Class(Class::Bytes(_))
        | HirKind::Look(_) => text.push_str(&expression.to_string()),
        HirKind::Class(Class::Unicode(_)) => {
            text.push_str("(?u:");
            text.push_str(&expression.to_string());
            text.push(')');
        }
        HirKind::Capture(capture) => write_expression(&capture.sub, text),
        HirKind::Concat(parts) => write_group(text, |text| write_parts(parts, text)),
        HirKind::Alternation(choices) => write_group(text, |text| {
            for (number, choice) in choices.iter().enumerate() {
                if number > 0 {
                    text.push('|');
                }
                match choice.kind() {
                    HirKind::Concat(parts) => write_parts(parts, text),
                    _ => write_expression(choice, text),
                }
            }
        }),
        HirKind::Repetition(repetition) => write_repetition(repetition, text),
    }
}

fn write_parts(parts: &[Hir], text: &mut String) {
    for part in parts {
        write_expression(part, text);
    }
}

fn write_group(text: &mut String, write: impl FnOnce(&mut String)) {
    text.push_str("(?:");
    write(text);
    text.push(')');
}

fn write_repetition(repetition: &Repetition, text: &mut String) {
    if would_read_the_next_quantifier_as_its_own(&repetition.sub) {
        write_group(text, |text| write_expression(&repetition.sub, text));
    } else {
        write_expression(&repetition.sub, text);
    }
    text.push_str(&quantifier(repetition.min, repetition.max));
    if !repetition.greedy {
        text.push('?');
    }
}

fn would_read_the_next_quantifier_as_its_own(repeated: &Hir) -> bool {
    match repeated.kind() {
        HirKind::Repetition(_) | HirKind::Look(_) => true,
        HirKind::Capture(capture) => would_read_the_next_quantifier_as_its_own(&capture.sub),
        HirKind::Empty
        | HirKind::Literal(_)
        | HirKind::Class(_)
        | HirKind::Concat(_)
        | HirKind::Alternation(_) => false,
    }
}

fn quantifier(min: u32, max: Option<u32>) -> String {
    let mut quantifier = format!("{{{min}");
    match max {
        Some(max) if max == min => {}
        Some(max) => {
            quantifier.push(',');
            quantifier.push_str(&max.to_string());
        }
        None => quantifier.push(','),
    }
    quantifier.push('}');
    quantifier
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use regex_automata::util::syntax;
    use regex_automata::{MatchKind, meta};
    use regex_syntax::hir::{Class, ClassBytes, ClassBytesRange, Hir, Look, Repetition};

    use super::expression_text;
    use crate::expression_automata::compile_text;

    const LOOKS: [Look; 6] = [
        Look::Start,
        Look::End,
        Look::StartLF,
        Look::EndLF,
        Look::WordAscii,
        Look::WordAsciiNegate,
    ];
    const LITERALS: [&[u8]; 7] = [b"a", b"b", b"ab", b"\n", b".", b"\xc3\xa9", b"\xff"];
    const HAYSTACK_PIECES: [&[u8]; 8] = [
        b"a",
        b"b",
        b"ab",
        b"\n",
        b".",
        b"\xc3\xa9",
        b"\xff",
        b"\xa9",
    ];

    struct Drawn(u64);

    impl Drawn {
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 % u64::try_from(bound).unwrap()).unwrap()
        }

        fn expression(&mut self, depth: usize) -> Hir {
            match self.below(if depth == 0 { 3 } else { 9 }) {
                0 => Hir::literal(LITERALS[self.below(LITERALS.len())]),
                1 => Hir::class(Class::Bytes(ClassBytes::new([ClassBytesRange::new(
                    b'a', b'b',
                )]))),
                2 => Hir::look(LOOKS[self.below(LOOKS.len())]),
                3 => Hir::concat(self.expressions(depth)),
                4 => Hir::alternation(self.expressions(depth)),
                _ => {
                    let min = u32::try_from(self.below(3)).unwrap();
                    let more = u32::try_from(self.below(4)).unwrap();
                    Hir::repetition(Repetition {
                        min,
                        max: (more < 3).then_some(min + more),
                        greedy: self.below(2) == 0,
                        sub: Box::new(self.expression(depth - 1)),
                    })
                }
            }
        }

        fn expressions(&mut self, depth: usize) -> Vec<Hir> {
            (0..=self.below(3))
                .map(|_| self.expression(depth - 1))
                .collect()
        }

        fn haystack(&mut self) -> Vec<u8> {
            (0..self.below(9))
                .flat_map(|_| HAYSTACK_PIECES[self.below(HAYSTACK_PIECES.len())])
                .copied()
                .collect()
        }
    }

    #[test]
    fn an_expression_written_as_text_matches_what_the_expression_matches() {
        let mut drawn = Drawn(0x5eed_1e55);
        for _ in 0..3_000 {
            let expression = drawn.expression(4);
            let text = expression_text(&expression);
            let direct = meta::Builder::new()
                .configure(
                    meta::Config::new()
                        .match_kind(MatchKind::LeftmostFirst)
                        .utf8_empty(false),
                )
                .syntax(syntax::Config::new().unicode(false).utf8(false))
                .build_from_hir(&expression)
                .unwrap();
            let written = compile_text(&text)
                .unwrap_or_else(|_| panic!("{expression:?} written as {text:?}"));
            for _ in 0..20 {
                let haystack = drawn.haystack();
                let found = |expression: &meta::Regex| {
                    expression
                        .find(&haystack)
                        .map(|found| (found.start(), found.end()))
                };
                assert_eq!(
                    found(&written),
                    found(&direct),
                    "{expression:?} written as {text} in {haystack:?}"
                );
            }
        }
    }

    #[test]
    fn a_choice_of_characters_beyond_ascii_is_written_as_text_that_compiles() {
        let hir = regex_syntax::ParserBuilder::new()
            .unicode(false)
            .utf8(false)
            .build()
            .parse("(\u{e9}|b)x")
            .unwrap();
        let written = compile_text(&expression_text(&hir)).unwrap();

        assert!(written.is_match("\u{e9}x".as_bytes()));
        assert!(!written.is_match(b"\xe9x"));
    }

    #[test]
    fn an_optional_counted_group_stays_optional() {
        for expression in ["([0-9]{2})?x", "([0-9]+)?x", "([0-9]?)?x", r"(\b){2}x"] {
            let hir = regex_syntax::ParserBuilder::new()
                .unicode(false)
                .utf8(false)
                .build()
                .parse(expression)
                .unwrap();

            assert!(
                compile_text(&expression_text(&hir)).unwrap().is_match(b"x"),
                "{expression}"
            );
        }
    }
}
