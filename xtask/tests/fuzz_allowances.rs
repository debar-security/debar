#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use xtask::fuzz_allowances::{FuzzSource, fuzz_allowance_findings, is_fuzz_source};

const TARGET_PATH: &str = "crates/formats/fuzz_targets/zip_members.rs";
const A_LIB: &str = "fuzz/src/lib.rs";
const A_ROOT: &str = "crates/scan/fuzz_targets/scan_core.rs";

const A_TARGET: &str = r"
#[expect(clippy::unwrap_used, clippy::expect_used)]
fn opened_image() {}

fn fuzzed(data: &[u8]) {}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
";

fn reasons_of(files: &[(&str, &str)], root: &str) -> Vec<String> {
    let texts: BTreeMap<String, String> = files
        .iter()
        .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
        .collect();
    let sources = [FuzzSource {
        path: root.to_owned(),
        text: texts.get(root).cloned().unwrap_or_default(),
    }];
    fuzz_allowance_findings(&sources, &|path| texts.get(path).cloned())
        .iter()
        .map(ToString::to_string)
        .collect()
}

fn reasons_in(text: &str) -> Vec<String> {
    reasons_of(&[(TARGET_PATH, text)], TARGET_PATH)
}

fn reasons_in_a_lib(text: &str, others: &[(&str, &str)]) -> Vec<String> {
    let mut files = vec![(A_LIB, text)];
    files.extend_from_slice(others);
    reasons_of(&files, A_LIB)
}

#[track_caller]
fn assert_refused_only_for(reasons: &[String], why: &str) {
    assert!(!reasons.is_empty(), "nothing was refused; wanted {why}");
    assert!(
        reasons.iter().all(|reason| reason.contains(why)),
        "wanted only {why}, got {reasons:#?}"
    );
}

#[track_caller]
fn assert_refused_for(reasons: &[String], why: &str) {
    assert!(
        reasons.iter().any(|reason| reason.contains(why)),
        "wanted {why}, got {reasons:#?}"
    );
}

#[track_caller]
fn assert_accepted(reasons: &[String]) {
    assert!(reasons.is_empty(), "{reasons:#?}");
}

#[test]
fn a_target_that_expects_the_panicking_lints_on_items_and_allows_the_types_on_its_entry_module_is_accepted()
 {
    assert_accepted(&reasons_in(A_TARGET));
}

#[test]
fn an_allowance_of_the_types_anywhere_but_the_entry_module_is_refused() {
    let on_a_function = A_TARGET.replace(
        "fn fuzzed(data: &[u8]) {}",
        "#[allow(clippy::disallowed_types)]\nfn fuzzed(data: &[u8]) {}",
    );
    let at_the_top = format!("#![allow(clippy::disallowed_types)]\n{A_TARGET}");

    assert_refused_only_for(
        &reasons_in(&on_a_function),
        "carries the `allow(clippy::disallowed_types)`",
    );
    assert_refused_only_for(
        &reasons_in(&at_the_top),
        "carries the inner `allow(clippy::disallowed_types)`",
    );
}

#[test]
fn a_module_whose_name_only_begins_with_entry_does_not_take_the_allowance() {
    let text = A_TARGET.replace("mod entry {", "mod entryway {");

    assert_refused_for(
        &reasons_in(&text),
        "carries the `allow(clippy::disallowed_types)`",
    );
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

    for text in [more, another_call, nested] {
        assert_refused_for(
            &reasons_in(&text),
            "carries the `allow(clippy::disallowed_types)`",
        );
    }
}

#[test]
fn an_allowance_that_names_more_than_the_types_on_the_entry_module_is_refused() {
    let text = A_TARGET.replace(
        "#[allow(clippy::disallowed_types)]",
        "#[allow(clippy::disallowed_types, clippy::indexing_slicing)]",
    );

    assert_refused_only_for(
        &reasons_in(&text),
        "carries the `allow(clippy::disallowed_types, clippy::indexing_slicing)`",
    );
}

#[test]
fn an_inner_expect_over_the_whole_file_is_refused() {
    let text = format!("#![expect(clippy::unwrap_used)]\n{A_TARGET}");

    assert_refused_only_for(
        &reasons_in(&text),
        "carries the inner `expect(clippy::unwrap_used)`",
    );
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

        assert_refused_only_for(
            &reasons_in(&text),
            &format!("carries the `expect(clippy::unwrap_used, {lint})`"),
        );
    }
}

#[test]
fn an_allow_or_warn_of_a_panicking_lint_instead_of_an_expect_is_refused() {
    for relaxing in ["allow", "warn"] {
        let text = A_TARGET.replace(
            "#[expect(clippy::unwrap_used, clippy::expect_used)]",
            &format!("#[{relaxing}(clippy::unwrap_used)]"),
        );

        assert_refused_only_for(
            &reasons_in(&text),
            &format!("carries the `{relaxing}(clippy::unwrap_used)`"),
        );
    }
}

#[test]
fn an_expect_with_a_reason_is_read_like_one_without() {
    let text = A_TARGET.replace(
        "#[expect(clippy::unwrap_used, clippy::expect_used)]",
        "#[expect(clippy::unwrap_used, reason = \"a fixed image opens\")]",
    );

    assert_accepted(&reasons_in(&text));
}

#[test]
fn a_bracket_hash_inside_a_string_or_a_comment_hides_nothing_after_it() {
    let in_a_string = format!(
        "const HIDING: &str = \"#[\";\n#[allow(clippy::indexing_slicing)]\nfn relaxed() {{}}\n{A_TARGET}"
    );
    let in_a_comment = format!(
        "// #[ is only a comment\n/* and #![ here */\n#[allow(clippy::indexing_slicing)]\nfn relaxed() {{}}\n{A_TARGET}"
    );

    for text in [in_a_string, in_a_comment] {
        assert_refused_only_for(
            &reasons_in(&text),
            "carries the `allow(clippy::indexing_slicing)`",
        );
    }
}

#[test]
fn an_attribute_built_by_a_macro_is_refused_whether_defined_or_invoked() {
    let text = format!(
        "macro_rules! relax {{ ($lint:meta) => {{ #[$lint] fn relaxed() {{}} }}; }}\nrelax!(allow(clippy::indexing_slicing));\n{A_TARGET}"
    );

    let reasons = reasons_in(&text);

    assert_eq!(reasons.len(), 2, "{reasons:#?}");
    assert_refused_for(&reasons, "defines a macro");
    assert_refused_for(&reasons, "invokes a macro where items go");
}

#[test]
fn conditional_compilation_on_a_module_or_an_item_is_refused_for_the_cfg_itself() {
    let shared = ("fuzz/src/shared.rs", "fn x() {}");
    let out_of_line = ("fuzz/src/out_of_line.rs", "fn x() {}");
    for (conditional, why, others) in [
        (
            "#[cfg(feature = \"other\")]\nfn selected() {}",
            "carries a `cfg`,",
            vec![],
        ),
        (
            "#[cfg(not(test))]\nmod elsewhere {}",
            "carries a `cfg`,",
            vec![],
        ),
        (
            "#[cfg_attr(feature = \"other\", path = \"other.rs\")]\nmod shared;",
            "carries a `cfg_attr`,",
            vec![shared],
        ),
        (
            "#[cfg(test)]\nmod out_of_line;",
            "carries a `cfg`,",
            vec![out_of_line],
        ),
        (
            "#[cfg_attr(test, derive(Debug))]\nstruct S;",
            "carries a `cfg_attr`,",
            vec![],
        ),
    ] {
        let text = format!("{conditional}\n{A_TARGET}");

        assert_refused_only_for(&reasons_in_a_lib(&text, &others), why);
    }
    let inner = format!("#![cfg(test)]\n{A_TARGET}");
    assert_refused_only_for(&reasons_in(&inner), "carries a `cfg`,");
}

#[test]
fn a_test_module_written_inline_under_a_bare_cfg_test_is_accepted() {
    let text =
        format!("#[cfg(test)]\nmod tests {{\n    #[test]\n    fn it_works() {{}}\n}}\n{A_TARGET}");

    assert_accepted(&reasons_in(&text));
}

fn root_including(declaration: &str) -> String {
    format!("{declaration}\n{A_TARGET}")
}

#[test]
fn a_module_a_crate_root_includes_by_a_plain_path_is_read_too() {
    let root = root_including("#[path = \"../tests/modules/shared.rs\"]\nmod shared;");
    let shared_path = "crates/scan/tests/modules/shared.rs";

    let relaxed = reasons_of(
        &[
            (A_ROOT, &root),
            (shared_path, "#![allow(dead_code)]\npub fn used() {}"),
        ],
        A_ROOT,
    );
    let clean = reasons_of(
        &[(A_ROOT, &root), (shared_path, "pub fn used() {}")],
        A_ROOT,
    );

    assert_refused_only_for(&relaxed, "carries the inner `allow(dead_code)`");
    assert_refused_only_for(&relaxed, shared_path);
    assert_accepted(&clean);
}

#[test]
fn a_module_a_crate_root_declares_without_a_path_is_read_from_the_file_the_compiler_picks() {
    let root = root_including("mod shared;");

    for shared_path in ["fuzz/src/shared.rs", "fuzz/src/shared/mod.rs"] {
        assert_accepted(&reasons_in_a_lib(&root, &[(shared_path, "fn x() {}")]));
        let relaxing = "#[allow(clippy::indexing_slicing)]\nfn x() {}";
        let reasons = reasons_in_a_lib(&root, &[(shared_path, relaxing)]);
        assert_refused_only_for(&reasons, "carries the `allow(clippy::indexing_slicing)`");
        assert_refused_only_for(&reasons, shared_path);
    }
}

#[test]
fn an_include_that_cannot_be_resolved_exactly_is_refused_for_that() {
    let both = reasons_in_a_lib(
        &root_including("mod shared;"),
        &[
            ("fuzz/src/shared.rs", "fn x() {}"),
            ("fuzz/src/shared/mod.rs", "fn x() {}"),
        ],
    );
    let neither = reasons_in_a_lib(&root_including("mod shared;"), &[]);
    let not_a_string = reasons_in_a_lib(
        &root_including("#[path = concat!(\"a\", \".rs\")]\nmod shared;"),
        &[
            ("fuzz/src/a.rs", "fn x() {}"),
            ("fuzz/src/shared.rs", "fn x() {}"),
        ],
    );
    let twice = reasons_in_a_lib(
        &root_including("#[path = \"a.rs\"]\n#[path = \"b.rs\"]\nmod shared;"),
        &[
            ("fuzz/src/a.rs", "fn x() {}"),
            ("fuzz/src/b.rs", "fn x() {}"),
        ],
    );

    assert_refused_only_for(&both, "which is ambiguous");
    assert_refused_only_for(&neither, "which cannot be read");
    assert_refused_only_for(&not_a_string, "is not a plain string");
    assert_refused_only_for(&twice, "more than one `path` attribute");
}

#[test]
fn an_out_of_line_module_inside_an_inline_one_or_outside_a_crate_root_is_refused_for_that() {
    let inside_an_inline_module = root_including("mod outer {\n#[path = \"a.rs\"]\nmod shared;\n}");
    let why = "declares an out-of-line module outside the top level of a crate root";

    assert_refused_only_for(
        &reasons_of(
            &[
                (A_ROOT, &inside_an_inline_module),
                ("crates/scan/fuzz_targets/a.rs", "fn x() {}"),
            ],
            A_ROOT,
        ),
        why,
    );
    assert_refused_only_for(
        &reasons_of(
            &[
                ("fuzz/src/helper.rs", "mod shared;"),
                ("fuzz/src/shared.rs", "fn x() {}"),
            ],
            "fuzz/src/helper.rs",
        ),
        why,
    );
}

#[test]
fn a_file_a_crate_root_includes_cannot_include_another_or_be_a_crate_root_itself() {
    let root = root_including("#[path = \"../helpers/one.rs\"]\nmod one;");
    let transitive = reasons_in_a_lib(
        &root,
        &[
            ("fuzz/helpers/one.rs", "#[path = \"two.rs\"]\nmod two;"),
            ("fuzz/helpers/two.rs", "fn x() {}"),
        ],
    );
    let a_root_as_the_include = reasons_in_a_lib(
        &root_including("#[path = \"../fuzz_targets/one.rs\"]\nmod one;"),
        &[("fuzz/fuzz_targets/one.rs", "fn x() {}")],
    );

    assert_refused_only_for(
        &transitive,
        "declares an out-of-line module outside the top level of a crate root",
    );
    assert_refused_only_for(&a_root_as_the_include, "which is itself a crate root");
}

#[test]
fn a_lint_cfg_or_path_attribute_inside_a_macro_invocation_is_refused_for_that() {
    for hidden in [
        "let _ = vec![{ #[allow(clippy::indexing_slicing)] 1 }];",
        "let _ = vec![{ #[expect(clippy::indexing_slicing)] 1 }];",
        "let _ = vec![{ #[warn(clippy::unwrap_used)] 1 }];",
        "assert!({ #![allow(clippy::indexing_slicing)] true });",
        "let _ = format!(\"{}\", { #[cfg(test)] 1 });",
        "let _ = vec![[ #[path = \"x.rs\"] 1 ]];",
    ] {
        let text = format!("fn hiding() {{ {hidden} }}\n{A_TARGET}");

        assert_refused_only_for(&reasons_in(&text), "inside a macro invocation");
    }
    let plain = format!("fn plain() {{ let _ = vec![1, 2]; assert!(true); }}\n{A_TARGET}");
    assert_accepted(&reasons_in(&plain));
}

#[test]
fn a_macro_that_could_expand_to_attributes_is_refused_as_a_statement() {
    for macro_call in [
        "fn f() { elsewhere::generate!(); }",
        "fn f() { thread_local! { static X: u8 = 0; } }",
    ] {
        let text = format!("{macro_call}\n{A_TARGET}");

        assert_refused_only_for(&reasons_in(&text), "invokes a macro as a statement");
    }
}

#[test]
fn a_macro_that_pulls_in_a_file_is_refused_by_any_path_or_spelling() {
    for call in [
        "include!(\"x.in\")",
        "std::include!(\"x.in\")",
        "r#include!(\"x.in\")",
        "include_str!(\"x.in\")",
        "core::include_bytes!(\"x.in\")",
    ] {
        let text = format!("fn f() {{ let _ = {call}; }}\n{A_TARGET}");

        assert_refused_only_for(&reasons_in(&text), "invokes a macro that pulls in a file");
    }
}

#[test]
fn a_raw_identifier_in_an_attribute_path_is_refused_for_that() {
    for attribute in [
        "#[r#allow(clippy::indexing_slicing)]",
        "#[r#expect(clippy::indexing_slicing)]",
        "#[r#cfg(test)]",
        "#[r#cfg_attr(test, allow(dead_code))]",
        "#[r#warn(dead_code)]",
    ] {
        let text = format!("{attribute}\nfn relaxed() {{}}\n{A_TARGET}");

        assert_refused_only_for(&reasons_in(&text), "named with a raw identifier");
    }
    let on_a_module = format!("#[r#path = \"../x.rs\"]\nmod x;\n{A_TARGET}");
    assert_refused_only_for(
        &reasons_in_a_lib(&on_a_module, &[("fuzz/src/x.rs", "fn x() {}")]),
        "named with a raw identifier",
    );
}

#[test]
fn a_raw_identifier_in_a_macro_s_attribute_tokens_is_refused_for_that() {
    for hidden in [
        "let _ = vec![{ #[r#allow(clippy::indexing_slicing)] 1 }];",
        "let _ = vec![{ #[r#cfg(test)] 1 }];",
        "let _ = vec![{ #[r#path = \"x.rs\"] 1 }];",
    ] {
        let text = format!("fn hiding() {{ {hidden} }}\n{A_TARGET}");

        assert_refused_only_for(&reasons_in(&text), "inside a macro invocation");
    }
}

#[test]
fn an_import_renamed_with_as_is_refused_for_that_and_an_extern_crate_for_that() {
    for import in [
        "use std::include as inc;",
        "use std::include as assert;",
        "use std::{assert_eq, include as inc};",
        "use std::io::Write as _;",
    ] {
        let text = format!("{import}\n{A_TARGET}");

        assert_refused_only_for(&reasons_in(&text), "renames an import with `as`");
    }
    let aliased_then_used =
        format!("use std::include as inc;\nfn f() {{ let _ = inc!(\"x.in\"); }}\n{A_TARGET}");
    assert_refused_only_for(
        &reasons_in(&aliased_then_used),
        "renames an import with `as`",
    );
    for import in ["extern crate std as elsewhere;", "extern crate alloc;"] {
        let text = format!("{import}\n{A_TARGET}");

        assert_refused_only_for(&reasons_in(&text), "declares an `extern crate`");
    }
    let plain = format!("use std::io::Write;\n{A_TARGET}");
    assert_accepted(&reasons_in(&plain));
}

#[test]
fn a_path_the_check_resolves_exactly_is_followed_and_any_other_is_refused_for_that() {
    let including = |path: &str| format!("#[path = \"{path}\"]\nmod shared;\n{A_TARGET}");
    assert_accepted(&reasons_in_a_lib(
        &including("../../acceptance/src/shared.rs"),
        &[("acceptance/src/shared.rs", "fn x() {}")],
    ));

    for refused in [
        "/etc/shared.rs",
        "../../../shared.rs",
        "../../../../shared.rs",
        "./shared.rs",
        "dir//shared.rs",
        "dir\\\\shared.rs",
        "",
    ] {
        let reasons = reasons_in_a_lib(
            &including(refused),
            &[("shared.rs", "fn x() {}"), ("fuzz/shared.rs", "fn x() {}")],
        );

        assert_refused_only_for(
            &reasons,
            "carries a `path` that is absolute, empty-stepped or leaves the repository",
        );
    }
}

#[test]
fn an_expect_on_a_module_or_on_fuzzed_itself_is_refused_for_that() {
    let on_the_entry_module = A_TARGET.replace(
        "#[allow(clippy::disallowed_types)]\nmod entry",
        "#[expect(clippy::unwrap_used)]\n#[allow(clippy::disallowed_types)]\nmod entry",
    );
    let on_an_inline_module =
        format!("#[expect(clippy::unwrap_used)]\nmod helpers {{}}\n{A_TARGET}");
    let on_fuzzed = A_TARGET.replace(
        "fn fuzzed(data: &[u8]) {}",
        "#[expect(clippy::unwrap_used)]\nfn fuzzed(data: &[u8]) {}",
    );

    assert_refused_only_for(
        &reasons_in(&on_the_entry_module),
        "carries an `expect` on a module",
    );
    assert_refused_only_for(
        &reasons_in(&on_an_inline_module),
        "carries an `expect` on a module",
    );
    assert_refused_only_for(
        &reasons_in(&on_fuzzed),
        "carries an `expect` on `fn fuzzed`",
    );
}

#[test]
fn an_attribute_inside_the_fuzz_target_call_is_refused_for_that() {
    let on_the_closure_parameter = A_TARGET.replace(
        "|data: &[u8]| super::fuzzed(data)",
        "|#[allow(clippy::indexing_slicing)] data: &[u8]| super::fuzzed(data)",
    );
    let in_the_argument = A_TARGET.replace(
        "super::fuzzed(data)",
        "super::fuzzed(#[allow(clippy::indexing_slicing)] data)",
    );
    let in_the_closure_body = A_TARGET.replace(
        "|data: &[u8]| super::fuzzed(data)",
        "|data: &[u8]| { #[allow(clippy::indexing_slicing)] super::fuzzed(data) }",
    );

    assert_refused_only_for(
        &reasons_in(&on_the_closure_parameter),
        "holds an attribute inside the fuzz_target! call",
    );
    assert_refused_for(
        &reasons_in(&in_the_argument),
        "carries the `allow(clippy::disallowed_types)`",
    );
    assert_refused_for(
        &reasons_in(&in_the_closure_body),
        "carries the `allow(clippy::disallowed_types)`",
    );
}

#[test]
fn a_source_that_does_not_parse_is_refused() {
    assert_refused_only_for(&reasons_in("fn ("), "does not parse");
}

#[test]
fn fuzz_sources_are_the_fuzz_library_and_every_fuzz_target_file() {
    assert!(is_fuzz_source("fuzz/src/produced_bytes_oracle.rs"));
    assert!(is_fuzz_source("fuzz/fuzz_targets/image_open.rs"));
    assert!(is_fuzz_source("crates/scan/fuzz_targets/scan_core.rs"));
    assert!(!is_fuzz_source("crates/scan/src/scan.rs"));
    assert!(!is_fuzz_source("fuzz/Cargo.toml"));
}
