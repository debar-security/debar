#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use debar_clamav_signatures::{
    DatabaseError, DatabaseFile, LineOutcome, MalformedLogicalLine, MalformedPosixExpression,
    MalformedUrlLine, compile,
};
use debar_image::ImageBuilder;
use debar_platform::threads::done_on_a_stack_of;

#[derive(Debug, PartialEq, Eq)]
enum Read {
    Compiled,
    LeftOut,
    Malformed,
    AnotherOutcome(String),
}

fn read(expression: &str) -> Read {
    let line = format!("Test.Form;Target:0;0&1;4d41524b;0/{expression}/\n");
    let files = [DatabaseFile {
        name: "local.ldb",
        contents: line.as_bytes(),
    }];
    let mut builder = ImageBuilder::new();
    match compile(&files, &mut builder) {
        Ok(account) => match account.files[0].lines[0] {
            LineOutcome::Compiled => match builder.finish() {
                Ok(_) => Read::Compiled,
                Err(refusal) => Read::AnotherOutcome(refusal.to_string()),
            },
            LineOutcome::NotYetCompiled => Read::LeftOut,
            outcome => Read::AnotherOutcome(format!("{outcome:?}")),
        },
        Err(DatabaseError::MalformedLogicalLine {
            reason: MalformedLogicalLine::Subsignature { .. },
            ..
        }) => Read::Malformed,
        Err(refusal) => Read::AnotherOutcome(refusal.to_string()),
    }
}

const SMALL_STACK: usize = 1024 * 1024;
const LONGEST_EXPRESSION: usize = 32_000;
const DEEPEST: usize = 250;

const NESTED: [(&str, &str, usize); 24] = [
    ("(", ")", 1),
    ("(?:", ")", 1),
    ("(?>", ")", 1),
    ("(?|", ")", 1),
    ("(?=", ")", 1),
    ("(?!", ")", 1),
    ("(?<=", ")", 1),
    ("(?<!", ")", 1),
    ("(?i:", ")", 1),
    ("(?^:", ")", 1),
    ("(?xx-s: ", ")+?", 1),
    ("a|(?:b|", "|c)?", 1),
    ("(?#(()(", ")", 1),
    ("(?*", ")", 1),
    ("(?<*", ")", 1),
    ("(*pla:", ")", 1),
    ("(*atomic:", ")", 1),
    ("(*sr:", ")", 1),
    ("(?(1)", ")", 1),
    ("(?(R)a|", ")", 1),
    ("(?(DEFINE)", ")", 1),
    ("(?(?=", "))", 2),
    ("(?(?#a)(?<!", ")b|c)", 2),
    ("(?(?C1)(*nlb:", "))", 2),
];

fn on_a_small_stack(read: impl FnOnce() + Send) {
    done_on_a_stack_of(SMALL_STACK, read).unwrap();
}

fn nested(constructs: &[(&str, &str, usize)], depth: usize) -> String {
    let mut opened = Vec::new();
    let mut nesting = 0;
    for (opening, closing, deeper) in constructs.iter().cycle().take(depth) {
        nesting += deeper;
        if nesting > depth {
            break;
        }
        opened.push((*opening, *closing));
    }
    let mut expression = String::from("()");
    expression.extend(opened.iter().map(|(opening, _)| *opening));
    expression.push('a');
    expression.extend(opened.iter().rev().map(|(_, closing)| *closing));
    expression
}

#[test]
fn every_construct_that_nests_is_read_to_the_bound_and_refused_past_it_on_a_small_stack() {
    on_a_small_stack(|| {
        for construct in NESTED {
            let (opening, _, nesting) = construct;
            let to_the_bound = read(&nested(&[construct], DEEPEST));
            assert_ne!(to_the_bound, Read::Malformed, "{opening}");
            assert_eq!(
                read(&nested(&[construct], DEEPEST + nesting)),
                Read::Malformed,
                "{opening}"
            );
        }
    });
}

#[test]
fn constructs_opened_without_end_are_refused_on_a_small_stack() {
    let opened_without_end = |openings: &[&str]| {
        let turn: usize = openings.iter().map(|opening| opening.len()).sum();
        openings.concat().repeat(LONGEST_EXPRESSION / turn)
    };
    on_a_small_stack(|| {
        for (opening, ..) in NESTED {
            assert_eq!(
                read(&opened_without_end(&[opening])),
                Read::Malformed,
                "{opening}"
            );
            for (inner, ..) in NESTED {
                assert_eq!(
                    read(&opened_without_end(&[opening, inner])),
                    Read::Malformed,
                    "{opening}{inner}"
                );
            }
        }
        for opening in [
            "(?", "(?(?", "(?(?#a)", "(?(?C1)", "(?[(", "(?[!", "(*", "(?P<n>",
        ] {
            assert_eq!(
                read(&opened_without_end(&[opening])),
                Read::Malformed,
                "{opening}"
            );
        }
    });
}

#[test]
fn constructs_nested_in_any_order_are_read_to_the_bound_on_a_small_stack() {
    on_a_small_stack(|| {
        for step in 1..NESTED.len() {
            let mixed: Vec<_> = (0..NESTED.len())
                .map(|at| NESTED[at * step % NESTED.len()])
                .collect();
            let deepest = nested(&mixed, DEEPEST);
            assert_ne!(read(&deepest), Read::Malformed, "{deepest}");
            let too_deep = nested(&mixed, 2 * DEEPEST);
            assert_eq!(read(&too_deep), Read::Malformed, "{too_deep}");
        }
    });
}

#[test]
fn an_expression_whose_text_nests_far_deeper_than_its_parentheses_loads() {
    on_a_small_stack(|| {
        let expression = format!("{}[cd]{}", "(?:a|b".repeat(DEEPEST), ")*".repeat(DEEPEST));
        assert_eq!(read(&expression), Read::Compiled);
    });
}

#[test]
fn assertions_and_atomic_groups_nested_to_the_bound_load() {
    on_a_small_stack(|| {
        for opening in ["(?=", "(?!", "(?<=", "(?<!", "(?>"] {
            let expression = format!("{}a{}", opening.repeat(DEEPEST), ")".repeat(DEEPEST));
            assert_eq!(read(&expression), Read::Compiled, "{opening}");
        }
    });
}

#[test]
fn a_lookbehind_through_a_long_chain_of_references_is_measured_on_a_small_stack() {
    let chain = |groups: u32, last: &str| {
        let links: Vec<_> = (1..groups).map(|group| format!(r"(\{group})")).collect();
        format!(r"({last}){}(?<=\{groups})", links.concat())
    };
    on_a_small_stack(|| {
        assert_eq!(read(&chain(999, "a")), Read::Compiled);
        assert_eq!(read(&chain(999, "a?")), Read::Compiled);
        assert_eq!(read(&chain(999, "a{0,256}")), Read::Malformed);
        assert_eq!(read(&chain(999, r"a\999")), Read::Malformed);
    });
}

#[test]
fn a_url_pattern_of_parentheses_nested_past_the_bound_is_refused_on_a_small_stack() {
    let refused = |pattern: String| {
        let line = format!("R:{pattern}\n");
        let files = [DatabaseFile {
            name: "local.pdb",
            contents: line.as_bytes(),
        }];
        matches!(
            compile(&files, &mut ImageBuilder::new()),
            Err(DatabaseError::MalformedUrlLine {
                reason: MalformedUrlLine::Expression(MalformedPosixExpression::TooDeep),
                ..
            })
        )
    };
    on_a_small_stack(|| {
        for opening in ["(", "(a|", "a(b", "[[:alpha:]]("] {
            assert!(refused(opening.repeat(8_000 / opening.len())), "{opening}");
        }
        let to_the_bound = format!("^shop{}{}org", "(".repeat(250), "[.]|c.)".repeat(250));
        assert!(!refused(to_the_bound));
    });
}
