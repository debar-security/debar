#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use debar_clamav_signatures::{
    DatabaseError, DatabaseFile, LineOutcome, MalformedLogicalLine, compile,
};
use debar_image::ImageBuilder;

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

fn all_are(expected: &Read, expressions: &[&str]) {
    for expression in expressions {
        assert_eq!(read(expression), *expected, "{expression}");
    }
}

#[test]
fn forms_the_backtracking_or_the_linear_matcher_runs_compile() {
    all_are(
        &Read::Compiled,
        &[
            r"\Qa.b\E+c\E",
            r"a\Q",
            r"a{,3}b{ 1 , 2 }c{3 , }d{,}{x}{1",
            r"[]a][^]a][\Qa]\E-z][\b\8\g\k][a-\x{ 7a }][\d-]",
            r"(?[ [a-z] - [aeiou] & ! ( \d | [:upper:] ) ])+",
            r"\N\C\h\H\v\V",
            r"\o{101}\x{41}\x4\cA\07\101\g{+1}(a)\1",
            r"(?|(a)|(?<n>b)(c))(?<m>d)?\2",
            r"(?|(?<n>a)|(?'n'b))\k{ n }\g{n}(?P=n)",
            r"(?^:a)(?^i)(?xx)(?mx-sU:(a))\1",
            r"(?<=a?|b{0,255})c(?<=(ab|c)d)",
            "[[:<:]]a+[[:>:]]",
            r"(a|b\1)+",
            r"(?:a{65535}){0}b",
            r"(?<=(a{256}|b{256}))c",
            r"((?<=(a))\1b)",
            r"(a(?<=(b)\2)b)",
            r"(?<m>(?<n>a)(?<=\k<n>)b)",
            r"(a+)(?<=(?=\1)b)",
            "(*UCP)a",
            "(*LIMIT_MATCH=1)a",
            "a(*F)",
            r"(?<!(*F)\1?)(b*)",
            "(*pla:(a)b)c",
            "(*sr:a)b",
            "(?(DEFINE)(a))b",
            "(?(VERSION>=10)a|b)",
            r"\R",
            r"\X",
            r"\p{Lu}\PL[\p{L}]",
            "(?C)(?C255)(?C{a}}b})(?C'a''b')a",
            "(?=a)*b",
            "(?<!a){2}b",
            "a[[:>:]]?",
            "(?n:(a))",
            "(?J)(?<n>a)|(?<n>b)",
            "(?aD)(?a)(?aP-aW)a",
            "(?r)a(?-r)",
            "(*CR)a$",
            r"(a)\g<1>",
            r"(a)\g'1'",
            r"(a)\g<-1>",
            r"(?<n>a)\g<n>",
            r"\g<+1>(a)",
            r"\g<0>?a",
            "(a)(?1)(?R)(?+1)(b)(?-1)",
            "(?<n>a)(?&n)(?P>n)",
            "(a){0}(?1)",
            "(?:(a){0})*(?1)",
            "(?(VERSION>=11)(a)|b)(?1)",
            "(a)?(?(1)b|c)",
            "(?(?=a)b|c)",
            "(?(?#c)(?<=a)b)",
            "(?(*plb:a)b|c)",
            "(?(*positive_lookbehind:a)b|c)",
            r"(?x)(?(?C1) \E(?#c)(*nla:a)b|c)",
            "(?(?#c)(?!a)(?(?=b)c)|d)",
            r"a\Kb",
            r"\Ga",
            "(*NO_JIT)(*NOTEMPTY)(*BSR_ANYCRLF)a*",
        ],
    );
}

#[test]
fn forms_debar_does_not_support_are_left_out_when_the_signature_format_loads_them() {
    all_are(
        &Read::LeftOut,
        &[
            r"(*UTF)\x{100}",
            "(*CRLF)a",
            "(*ANYCRLF)a",
            "(*ANY)a",
            "a(*COMMIT)b(*PRUNE:n)(*SKIP)(*THEN)",
            "a(*ACCEPT)?b(*:n)",
            "(*napla:a)b(?*c)(?<*d)",
            "(a)(*scs:(1)b)",
            "(?(DEFINE)(a(*COMMIT)))(?1)",
        ],
    );
}

#[test]
fn an_expression_the_signature_format_refuses_is_malformed() {
    all_are(
        &Read::Malformed,
        &[
            r"(a|(?<=(?1))b)",
            r"(a(?(DEFINE)(b(?<=(?1)))))",
            r"(?(DEFINE)a|b)",
            "*a",
            "a**",
            "a+?+",
            "^*",
            r"\b+",
            "(?C1)?",
            "a{2,1}",
            "a{65536}",
            "(",
            ")",
            "(?#a",
            "[a",
            "[z-a]",
            r"[\d-z]",
            r"[a-\d]",
            r"[\R]",
            "[[:nothing:]]",
            "[:alpha:]",
            "(?[ a ])",
            "(?[ [a] [b] ])",
            "(?[ [a] - ])",
            "(?[ [a] ]",
            r"\q",
            r"\x",
            r"\x{100}",
            r"\400",
            r"\N{U+41}",
            r"\2(a)",
            r"\g{0}",
            r"\g{-1}(a)",
            r"\g<1>",
            r"\k<n>",
            "(?<1>a)",
            "(?<n>a)(?<n>b)",
            "(?|(?<n>a)|(?<m>b))",
            "(?z)",
            "(?i-s-m)",
            "(?^-i)",
            "(?C256)",
            "(?C{a)",
            "(a)(?2)",
            "(?<=a+)b",
            r"(?<=a\1)(b)c(?|d)",
            "(?<=a{0,256})b",
            "(?<=(a|b{256}))c",
            r"(a(?<=\1)b)",
            r"(?<n>a(?<=\k<n>)b)",
            r"(a(?<=(b)\1)c)",
            r"(\2)(a(?<=\1))",
            r"(?<n>\g{+1})\1(a(?<!\1))",
            r"(\2)(?=(?<=\1)a)(\1)",
            "(?(?:a)b)",
            "(?(?i)b)",
            "(?(?#c)b)",
            "(?(?#c)(1)b)",
            "(?(?C1)b)",
            "(?(?C1)(?C2)(?=a)b)",
            "(?(*napla:a)b)",
            "(?(*atomic:a)b)",
            r"(?(?C1)\Q(?=a)\Eb)",
            r"\Ka*?+",
        ],
    );
}

fn image_of(expression: &str) -> Vec<u8> {
    let line = format!("T;Target:0;0&1;414243;0/{expression}/\n");
    let files = [DatabaseFile {
        name: "local.ldb",
        contents: line.as_bytes(),
    }];
    let mut builder = ImageBuilder::new();
    let account = compile(&files, &mut builder).unwrap();
    assert_eq!(account.files[0].lines[0], LineOutcome::Compiled);
    builder.finish().unwrap()
}

#[test]
fn an_option_or_a_set_says_the_same_as_the_expression_written_without_it() {
    for (expression, written_out, told_apart_from) in [
        ("a(?i)b", "a[Bb]", "ab"),
        ("a(?i:b)c", "a[Bb]c", "abc"),
        ("(?i)a(?-i)b", "[Aa]b", "ab"),
        ("a(?m)^b", "a(?m:^)b", "a^b"),
        ("a(?s).", r"a[\x00-\xff]", "a."),
        ("a(?x) b", "ab", "a b"),
        ("(?[ [a-e] - [^ac] ])", "[ac]", "[bde]"),
        ("(?[ [^b-\\xff] & [`a] ])", "[`a]", "b"),
    ] {
        assert!(
            image_of(expression) == image_of(written_out),
            "{expression} is not read as {written_out}"
        );
        assert!(
            image_of(expression) != image_of(told_apart_from),
            "{expression} is read as {told_apart_from}"
        );
    }
}

#[test]
fn nesting_up_to_its_bound_is_read_and_past_it_is_malformed() {
    let nested =
        |opening: &str, times: usize| format!("{}a{}", opening.repeat(times), ")".repeat(times));
    for opening in ["(", "(?:", "(?|", "(?i:b|"] {
        assert_eq!(read(&nested(opening, 250)), Read::Compiled, "{opening}");
        assert_eq!(read(&nested(opening, 251)), Read::Malformed, "{opening}");
    }
    assert_eq!(read(&"(".repeat(32_000)), Read::Malformed);
}

#[test]
fn an_expression_whose_names_stand_for_too_many_groups_is_malformed() {
    let named = |groups, references| {
        [
            "(?J)".to_owned(),
            "(?<n>a)".repeat(groups),
            r"\k<n>".repeat(references),
        ]
        .concat()
    };
    all_are(&Read::Compiled, &[&named(20, 20)]);
    all_are(&Read::Malformed, &[&named(400, 400)]);
}
