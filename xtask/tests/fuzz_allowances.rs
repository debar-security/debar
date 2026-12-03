#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use xtask::fuzz_allowances::{FuzzSource, fuzz_allowance_findings, is_fuzz_source};

const TARGET_PATH: &str = "crates/formats/fuzz_targets/zip_members.rs";

const A_TARGET: &str = r"
#[expect(clippy::unwrap_used, clippy::expect_used)]
fn opened_image() {}

fn fuzzed(data: &[u8]) {}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
";

fn findings_of(files: &[(&str, &str)], root: &str) -> usize {
    let texts: BTreeMap<String, String> = files
        .iter()
        .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
        .collect();
    let sources = [FuzzSource {
        path: root.to_owned(),
        text: texts.get(root).cloned().unwrap_or_default(),
    }];
    fuzz_allowance_findings(&sources, &|path| texts.get(path).cloned()).len()
}

fn findings_in(text: &str) -> usize {
    findings_of(&[(TARGET_PATH, text)], TARGET_PATH)
}

#[test]
fn a_target_that_expects_the_panicking_lints_on_items_and_allows_the_types_on_its_entry_module_is_accepted()
 {
    assert_eq!(findings_in(A_TARGET), 0);
}

#[test]
fn an_allowance_of_the_types_anywhere_but_the_entry_module_is_refused() {
    let on_a_function = A_TARGET.replace(
        "fn fuzzed(data: &[u8]) {}",
        "#[allow(clippy::disallowed_types)]\nfn fuzzed(data: &[u8]) {}",
    );
    let at_the_top = format!("#![allow(clippy::disallowed_types)]\n{A_TARGET}");

    assert_eq!(findings_in(&on_a_function), 1);
    assert_eq!(findings_in(&at_the_top), 1);
}

#[test]
fn a_module_whose_name_only_begins_with_entry_does_not_take_the_allowance() {
    let text = A_TARGET.replace("mod entry {", "mod entryway {");

    assert!(findings_in(&text) >= 1);
}

#[test]
fn an_entry_module_holding_more_than_the_fuzz_target_call_does_not_take_the_allowance() {
    let more = A_TARGET.replace(
        "    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));",
        "    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));\n    fn smuggled() {}",
    );
    let another_call = A_TARGET.replace("super::fuzzed(data)", "super::elsewhere(data)");
    let nested = A_TARGET.replace(
        "#[allow(clippy::disallowed_types)]\nmod entry {",
        "mod outer {\n#[allow(clippy::disallowed_types)]\nmod entry {",
    ) + "}\n";

    assert!(findings_in(&more) >= 1);
    assert!(findings_in(&another_call) >= 1);
    assert!(findings_in(&nested) >= 1);
}

#[test]
fn an_allowance_that_names_more_than_the_types_on_the_entry_module_is_refused() {
    let text = A_TARGET.replace(
        "#[allow(clippy::disallowed_types)]",
        "#[allow(clippy::disallowed_types, clippy::indexing_slicing)]",
    );

    assert_eq!(findings_in(&text), 1);
}

#[test]
fn an_inner_expect_over_the_whole_file_is_refused() {
    let text = format!("#![expect(clippy::unwrap_used)]\n{A_TARGET}");

    assert_eq!(findings_in(&text), 1);
}

#[test]
fn an_expect_of_a_lint_beyond_the_panicking_ones_is_refused() {
    for lint in [
        "clippy::indexing_slicing",
        "clippy::arithmetic_side_effects",
        "clippy::as_conversions",
        "clippy::too_many_lines",
        "dead_code",
    ] {
        let text = A_TARGET.replace("clippy::expect_used", lint);

        assert_eq!(findings_in(&text), 1, "{lint}");
    }
}

#[test]
fn an_allow_or_warn_of_a_panicking_lint_instead_of_an_expect_is_refused() {
    for relaxing in ["allow", "warn"] {
        let text = A_TARGET.replace(
            "#[expect(clippy::unwrap_used, clippy::expect_used)]",
            &format!("#[{relaxing}(clippy::unwrap_used)]"),
        );

        assert_eq!(findings_in(&text), 1, "{relaxing}");
    }
}

#[test]
fn an_expect_with_a_reason_is_read_like_one_without() {
    let text = A_TARGET.replace(
        "#[expect(clippy::unwrap_used, clippy::expect_used)]",
        "#[expect(clippy::unwrap_used, reason = \"a fixed image opens\")]",
    );

    assert_eq!(findings_in(&text), 0);
}

#[test]
fn a_bracket_hash_inside_a_string_or_a_comment_hides_nothing_after_it() {
    let in_a_string = format!(
        "const HIDING: &str = \"#[\";\n#[allow(clippy::indexing_slicing)]\nfn relaxed() {{}}\n{A_TARGET}"
    );
    let in_a_comment = format!(
        "// #[ is only a comment\n/* and #![ here */\n#[allow(clippy::indexing_slicing)]\nfn relaxed() {{}}\n{A_TARGET}"
    );

    assert_eq!(findings_in(&in_a_string), 1);
    assert_eq!(findings_in(&in_a_comment), 1);
}

#[test]
fn an_attribute_built_by_a_macro_is_refused_whether_defined_or_invoked() {
    let text = format!(
        "macro_rules! relax {{ ($lint:meta) => {{ #[$lint] fn relaxed() {{}} }}; }}\nrelax!(allow(clippy::indexing_slicing));\n{A_TARGET}"
    );

    assert_eq!(findings_in(&text), 2);
}

#[test]
fn conditional_compilation_on_a_module_or_an_item_is_refused() {
    for conditional in [
        "#[cfg(feature = \"other\")]\nfn selected() {}",
        "#[cfg(not(test))]\nmod elsewhere {}",
        "#[cfg_attr(feature = \"other\", path = \"other.rs\")]\nmod shared;",
        "#[cfg_attr(test, derive(Debug))]\nstruct S;",
        "#[cfg(test)]\nmod out_of_line;",
    ] {
        let text = format!("{conditional}\n{A_TARGET}");

        assert!(findings_in(&text) >= 1, "{conditional}");
    }
    let inner = format!("#![cfg(test)]\n{A_TARGET}");
    assert!(findings_in(&inner) >= 1);
}

#[test]
fn a_test_module_written_inline_under_a_bare_cfg_test_is_accepted() {
    let text =
        format!("#[cfg(test)]\nmod tests {{\n    #[test]\n    fn it_works() {{}}\n}}\n{A_TARGET}");

    assert_eq!(findings_in(&text), 0);
}

const A_ROOT: &str = "crates/scan/fuzz_targets/scan_core.rs";

fn root_including(declaration: &str) -> String {
    format!("{declaration}\n{A_TARGET}")
}

#[test]
fn a_module_a_crate_root_includes_by_a_plain_path_is_read_too() {
    let root = root_including("#[path = \"../tests/modules/shared.rs\"]\nmod shared;");
    let shared = "#![allow(dead_code)]\npub fn used() {}";

    assert_eq!(
        findings_of(
            &[
                (A_ROOT, &root),
                ("crates/scan/tests/modules/shared.rs", shared)
            ],
            A_ROOT
        ),
        1
    );
    assert_eq!(
        findings_of(
            &[
                (A_ROOT, &root),
                ("crates/scan/tests/modules/shared.rs", "pub fn used() {}"),
            ],
            A_ROOT
        ),
        0
    );
}

const A_LIB: &str = "fuzz/src/lib.rs";

#[test]
fn a_module_a_crate_root_declares_without_a_path_is_read_from_the_file_the_compiler_picks() {
    let root = root_including("mod shared;");

    for shared_path in ["fuzz/src/shared.rs", "fuzz/src/shared/mod.rs"] {
        assert_eq!(
            findings_of(&[(A_LIB, &root), (shared_path, "fn x() {}")], A_LIB),
            0
        );
        let relaxing = "#[allow(clippy::indexing_slicing)]\nfn x() {}";
        assert_eq!(
            findings_of(&[(A_LIB, &root), (shared_path, relaxing)], A_LIB),
            1
        );
    }
}

#[test]
fn an_include_that_cannot_be_resolved_exactly_is_refused() {
    let both = findings_of(
        &[
            (A_LIB, &root_including("mod shared;")),
            ("fuzz/src/shared.rs", "fn x() {}"),
            ("fuzz/src/shared/mod.rs", "fn x() {}"),
        ],
        A_LIB,
    );
    let neither = findings_of(&[(A_LIB, &root_including("mod shared;"))], A_LIB);
    let not_a_string = findings_of(
        &[(
            A_LIB,
            &root_including("#[path = concat!(\"a\", \".rs\")]\nmod shared;"),
        )],
        A_LIB,
    );
    let twice = findings_of(
        &[(
            A_LIB,
            &root_including("#[path = \"a.rs\"]\n#[path = \"b.rs\"]\nmod shared;"),
        )],
        A_LIB,
    );

    assert!(both >= 1 && neither >= 1 && not_a_string >= 1 && twice >= 1);
}

#[test]
fn an_out_of_line_module_inside_an_inline_one_or_outside_a_crate_root_is_refused() {
    let inside_an_inline_module = root_including("mod outer {\n#[path = \"a.rs\"]\nmod shared;\n}");
    let outside_a_root = "mod shared;";

    assert!(
        findings_of(
            &[
                (A_ROOT, &inside_an_inline_module),
                ("crates/scan/fuzz_targets/a.rs", "fn x() {}"),
            ],
            A_ROOT
        ) >= 1
    );
    assert!(
        findings_of(
            &[("fuzz/src/helper.rs", outside_a_root)],
            "fuzz/src/helper.rs"
        ) >= 1
    );
}

#[test]
fn a_file_a_crate_root_includes_cannot_include_another_transitively() {
    let root = root_including("#[path = \"../helpers/one.rs\"]\nmod one;");
    let files = [
        (A_LIB, root.as_str()),
        ("fuzz/helpers/one.rs", "#[path = \"two.rs\"]\nmod two;"),
        ("fuzz/helpers/two.rs", "fn x() {}"),
    ];
    let a_crate_root_as_the_include = [
        (
            A_LIB,
            root_including("#[path = \"../fuzz_targets/one.rs\"]\nmod one;"),
        ),
        ("fuzz/fuzz_targets/one.rs", "fn x() {}".to_owned()),
    ];

    assert!(findings_of(&files, A_LIB) >= 1);
    assert!(
        findings_of(
            &[
                (
                    a_crate_root_as_the_include[0].0,
                    a_crate_root_as_the_include[0].1.as_str()
                ),
                (
                    a_crate_root_as_the_include[1].0,
                    a_crate_root_as_the_include[1].1.as_str()
                ),
            ],
            A_LIB
        ) >= 1
    );
}

#[test]
fn a_lint_cfg_or_path_attribute_inside_a_macro_invocation_is_refused() {
    for hidden in [
        "let _ = vec![{ #[allow(clippy::indexing_slicing)] 1 }];",
        "let _ = vec![{ #[expect(clippy::indexing_slicing)] 1 }];",
        "let _ = vec![{ #[warn(clippy::unwrap_used)] 1 }];",
        "assert!({ #![allow(clippy::indexing_slicing)] true });",
        "let _ = format!(\"{}\", { #[cfg(test)] 1 });",
        "let _ = vec![[ #[path = \"x.rs\"] 1 ]];",
    ] {
        let text = format!("fn hiding() {{ {hidden} }}\n{A_TARGET}");

        assert!(findings_in(&text) >= 1, "{hidden}");
    }
    let plain = format!("fn plain() {{ let _ = vec![1, 2]; assert!(true); }}\n{A_TARGET}");
    assert_eq!(findings_in(&plain), 0);
}

#[test]
fn a_macro_that_could_expand_to_attributes_is_refused_as_a_statement_and_include_anywhere() {
    for macro_call in [
        "fn f() { elsewhere::generate!(); }",
        "fn f() { thread_local! { static X: u8 = 0; } }",
        "fn f() { let _ = include!(\"x.rs\"); }",
        "fn f() { let _ = std::include!(\"x.rs\"); }",
    ] {
        let text = format!("{macro_call}\n{A_TARGET}");

        assert!(findings_in(&text) >= 1, "{macro_call}");
    }
}

#[test]
fn a_source_that_does_not_parse_is_refused() {
    assert_eq!(findings_in("fn ("), 1);
}

#[test]
fn fuzz_sources_are_the_fuzz_library_and_every_fuzz_target_file() {
    assert!(is_fuzz_source("fuzz/src/produced_bytes_oracle.rs"));
    assert!(is_fuzz_source("fuzz/fuzz_targets/image_open.rs"));
    assert!(is_fuzz_source("crates/scan/fuzz_targets/scan_core.rs"));
    assert!(!is_fuzz_source("crates/scan/src/scan.rs"));
    assert!(!is_fuzz_source("fuzz/Cargo.toml"));
}
