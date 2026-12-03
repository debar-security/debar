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
fn a_cfg_attr_that_relaxes_a_lint_is_refused_however_deep() {
    for relaxing in [
        "#[cfg_attr(not(test), allow(clippy::indexing_slicing))]",
        "#[cfg_attr(all(), cfg_attr(all(), warn(clippy::unwrap_used)))]",
    ] {
        let text = format!("{relaxing}\nfn relaxed() {{}}\n{A_TARGET}");

        assert_eq!(findings_in(&text), 1, "{relaxing}");
    }
    let harmless = format!("#[cfg_attr(test, derive(Debug))]\nstruct S;\n{A_TARGET}");
    assert_eq!(findings_in(&harmless), 0);
}

#[test]
fn a_file_pulled_in_with_a_path_attribute_is_read_too() {
    let root = format!("#[path = \"../tests/modules/shared.rs\"]\nmod shared;\n{A_TARGET}");
    let shared = "#![allow(dead_code)]\npub fn used() {}";

    assert_eq!(
        findings_of(
            &[
                ("crates/scan/fuzz_targets/scan_core.rs", &root),
                ("crates/scan/tests/modules/shared.rs", shared),
            ],
            "crates/scan/fuzz_targets/scan_core.rs"
        ),
        1
    );
    assert_eq!(
        findings_of(
            &[
                ("crates/scan/fuzz_targets/scan_core.rs", &root),
                ("crates/scan/tests/modules/shared.rs", "pub fn used() {}"),
            ],
            "crates/scan/fuzz_targets/scan_core.rs"
        ),
        0
    );
}

#[test]
fn a_file_pulled_in_through_another_pulled_in_file_is_read_and_one_that_cannot_be_read_is_refused()
{
    let root = format!("#[path = \"one.rs\"]\nmod one;\n{A_TARGET}");
    let files = [
        ("fuzz/fuzz_targets/a.rs", root.as_str()),
        ("fuzz/fuzz_targets/one.rs", "#[path = \"two.rs\"]\nmod two;"),
        (
            "fuzz/fuzz_targets/two.rs",
            "#[expect(dead_code)]\nfn x() {}",
        ),
    ];

    assert_eq!(findings_of(&files, "fuzz/fuzz_targets/a.rs"), 1);
    assert_eq!(findings_of(&files[..2], "fuzz/fuzz_targets/a.rs"), 1);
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
