#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use xtask::bound_ledger::{Basis, RecordedBound};
use xtask::bounds::{BoundFinding, bound_findings, is_a_study_note};
use xtask::requirements::TextFile;

const FORMAT_PATH: &str = "crates/formats/src/archive.rs";
const SCAN_PATH: &str = "crates/scan/src/walk.rs";

fn source(path: &str, text: &str) -> TextFile {
    TextFile {
        path: path.to_owned(),
        text: text.to_owned(),
    }
}

fn format_bound(path: &'static str, name: &'static str) -> RecordedBound {
    RecordedBound {
        path,
        name,
        basis: Basis::Format {
            fact: "the format fixes it",
        },
    }
}

fn checked(sources: &[TextFile], ledger: &[RecordedBound]) -> Vec<BoundFinding> {
    let unsettled = ledger
        .iter()
        .filter(|entry| matches!(entry.basis, Basis::Unsettled { .. }))
        .count();
    bound_findings(sources, ledger, unsettled)
}

fn findings_of(text: &str) -> Vec<String> {
    checked(&[source(FORMAT_PATH, text)], &[])
        .iter()
        .map(ToString::to_string)
        .collect()
}

fn unrecorded(path: &str, name: &str) -> BoundFinding {
    BoundFinding::Unrecorded {
        path: path.to_owned(),
        name: name.to_owned(),
    }
}

#[test]
fn a_bound_in_a_format_module_that_the_ledger_does_not_record_is_refused_by_name() {
    for name in [
        "MOST_FILES",
        "LARGEST_HEADER",
        "LONGEST_NAME",
        "DEEPEST_LEVEL",
    ] {
        let found = checked(
            &[source(FORMAT_PATH, &format!("const {name}: u32 = 7;\n"))],
            &[],
        );

        assert_eq!(found, vec![unrecorded(FORMAT_PATH, name)], "{name}");
    }
}

#[test]
fn a_bound_in_the_scan_core_is_refused_like_one_in_a_format_module() {
    let found = checked(
        &[source(SCAN_PATH, "pub static MOST_STEPS: u64 = 7;\n")],
        &[],
    );

    assert_eq!(found, vec![unrecorded(SCAN_PATH, "MOST_STEPS")]);
}

#[test]
fn a_bound_held_in_an_impl_or_a_trait_is_found_too() {
    let found = checked(
        &[source(
            FORMAT_PATH,
            "struct Holder;\nimpl Holder { const MOST_KEPT: u32 = 1; }\ntrait Reads { const LONGEST_RUN: u32; }\n",
        )],
        &[],
    );

    assert_eq!(
        found,
        vec![
            unrecorded(FORMAT_PATH, "LONGEST_RUN"),
            unrecorded(FORMAT_PATH, "MOST_KEPT"),
        ]
    );
}

#[test]
fn a_recorded_bound_is_accepted() {
    let found = checked(
        &[source(FORMAT_PATH, "const MOST_GROUPS: u32 = 6;\n")],
        &[format_bound(FORMAT_PATH, "MOST_GROUPS")],
    );

    assert_eq!(found, Vec::new());
}

#[test]
fn a_setting_default_a_test_constant_and_a_source_outside_the_two_crates_are_left_alone() {
    let text = "pub const DEFAULT_MOST_FILES: u64 = 10;\n\
                const BLOCK_LENGTH: u64 = 512;\n\
                #[cfg(test)]\nmod tests { const MOST_CASES: u32 = 3; }\n\
                #[test]\nfn a_case() { const LARGEST_INPUT: u32 = 3; }\n";
    let found = checked(
        &[
            source(FORMAT_PATH, text),
            source(
                "crates/matching/src/limits.rs",
                "const MOST_STEPS: u32 = 1;\n",
            ),
            source(
                "crates/formats/tests/archive.rs",
                "const MOST_STEPS: u32 = 1;\n",
            ),
        ],
        &[],
    );

    assert_eq!(found, Vec::new());
}

#[test]
fn an_entry_for_a_bound_that_is_gone_is_refused() {
    let found = checked(
        &[source(FORMAT_PATH, "const BLOCK_LENGTH: u64 = 512;\n")],
        &[format_bound(FORMAT_PATH, "MOST_GROUPS")],
    );

    assert_eq!(
        found,
        vec![BoundFinding::Stale {
            path: FORMAT_PATH.to_owned(),
            name: "MOST_GROUPS".to_owned(),
        }]
    );
}

#[test]
fn an_entry_recorded_twice_is_refused() {
    let found = checked(
        &[source(FORMAT_PATH, "const MOST_GROUPS: u32 = 6;\n")],
        &[
            format_bound(FORMAT_PATH, "MOST_GROUPS"),
            format_bound(FORMAT_PATH, "MOST_GROUPS"),
        ],
    );

    assert_eq!(
        found,
        vec![BoundFinding::Recorded {
            path: FORMAT_PATH.to_owned(),
            name: "MOST_GROUPS".to_owned(),
        }]
    );
}

#[test]
fn an_entry_without_a_reason_or_a_study_note_is_refused() {
    let text = "const MOST_A: u32 = 1;\nconst MOST_B: u32 = 1;\nconst MOST_C: u32 = 1;\nconst MOST_D: u32 = 1;\n";
    let entry = |name, basis| RecordedBound {
        path: FORMAT_PATH,
        name,
        basis,
    };
    let found = checked(
        &[source(FORMAT_PATH, text)],
        &[
            entry("MOST_A", Basis::Format { fact: " " }),
            entry("MOST_B", Basis::Security { risk: "" }),
            entry(
                "MOST_C",
                Basis::Observed {
                    note: "somewhere.md",
                },
            ),
            entry(
                "MOST_D",
                Basis::Observed {
                    note: "knowledge/../scan-limits.md",
                },
            ),
        ],
    );

    let finding = |name: &str, empty: bool| {
        let (path, name) = (FORMAT_PATH.to_owned(), name.to_owned());
        if empty {
            BoundFinding::NoReason { path, name }
        } else {
            BoundFinding::NotACitation { path, name }
        }
    };
    assert_eq!(
        found,
        vec![
            finding("MOST_A", true),
            finding("MOST_B", true),
            finding("MOST_C", false),
            finding("MOST_D", false),
        ]
    );
}

#[test]
fn an_entry_that_points_at_a_study_note_or_names_an_issue_is_accepted() {
    let text = "const MOST_A: u32 = 1;\nconst MOST_B: u32 = 1;\n";
    let found = checked(
        &[source(FORMAT_PATH, text)],
        &[
            RecordedBound {
                path: FORMAT_PATH,
                name: "MOST_A",
                basis: Basis::Observed {
                    note: "knowledge/scan-limits.md",
                },
            },
            RecordedBound {
                path: FORMAT_PATH,
                name: "MOST_B",
                basis: Basis::Unsettled { issue: 7 },
            },
        ],
    );

    assert_eq!(found, Vec::new());
}

#[test]
fn a_dropped_admission_is_refused_however_it_is_dropped() {
    for dropped in [
        "let _ = context.admit(needed);",
        "let _unused = context.admit(needed);",
        "let _ = context.admit(needed).ok();",
        "let _ = context.admit(needed).err();",
        "let _: Option<()> = context.admit(needed).ok();",
        "std::mem::drop(context.admit(needed));",
        "core::mem::drop(context.admit(needed));",
        "mem::drop(context.admit(needed).ok());",
        "_ = context.admit(needed);",
        "drop(context.admit(needed));",
        "context.admit(needed).ok();",
        "context.admit(needed).err();",
        "let _ = (context.admit(needed));",
    ] {
        let found = findings_of(&format!("fn f() {{\n    {dropped}\n}}\n"));

        assert_eq!(
            found,
            vec![format!(
                "{FORMAT_PATH}:2 drops what the context's admission returned; a refusal is handled, or returned to the caller (Constitution §15)"
            )],
            "{dropped}"
        );
    }
}

#[test]
fn an_admission_that_is_asked_returned_or_kept_is_accepted() {
    for kept in [
        "if context.admit(needed).is_err() { return; }",
        "context.admit(needed)?;",
        "let admitted = context.admit(needed); drop(admitted);",
        "match context.admit(needed) { Ok(()) => {} Err(limit) => return Err(limit) }",
        "let _ = context.room();",
        "let _ = admit_all();",
        "context.admit_many(needed).ok();",
        "let admitted = context.admit(needed).ok();",
        "let _admitted = context.admit(needed); _admitted?;",
        "let _admitted = context.admit(needed); report!(\"{_admitted:?}\");",
        "other::drop(context.admit(needed));",
    ] {
        assert_eq!(
            findings_of(&format!("fn f() {{\n    {kept}\n}}\n")),
            Vec::<String>::new(),
            "{kept}"
        );
    }
}

#[test]
fn a_source_that_is_not_rust_is_refused_by_name_rather_than_skipped() {
    let found = checked(&[source(FORMAT_PATH, "fn (")], &[]);

    assert!(
        matches!(found.as_slice(), [BoundFinding::NotParsed { path, .. }] if path == FORMAT_PATH),
        "{found:?}"
    );
}

#[test]
fn the_refusal_of_an_unrecorded_bound_says_how_to_record_it() {
    let found = checked(&[source(FORMAT_PATH, "const MOST_GROUPS: u32 = 6;\n")], &[]);

    let message = found.first().map_or_default(ToString::to_string);
    for wanted in [
        "xtask/src/bound_ledger.rs",
        "Basis::Observed",
        "Basis::Format",
        "Basis::Security",
        "a `DEFAULT_` constant",
        FORMAT_PATH,
        "MOST_GROUPS",
    ] {
        assert!(message.contains(wanted), "{wanted}: {message}");
    }
}

#[test]
fn every_word_that_names_a_bound_is_recognised() {
    for name in [
        "FARTHEST_JUMP",
        "MAX_FILES",
        "MAXIMUM_FILES",
        "TRAILER_SEARCHED_WITHIN",
    ] {
        let found = checked(
            &[source(FORMAT_PATH, &format!("const {name}: u32 = 7;\n"))],
            &[],
        );

        assert_eq!(found, vec![unrecorded(FORMAT_PATH, name)], "{name}");
    }
}

#[test]
fn code_only_built_for_tests_is_left_alone_however_its_condition_is_written() {
    for text in [
        "#[cfg(all(test))]\nmod tests { const MOST_CASES: u32 = 3; }\n",
        "#[cfg(all(test, feature = \"slow\"))]\nmod tests { const MOST_CASES: u32 = 3; }\n",
        "#[cfg(any(test, all(test, unix)))]\nmod tests { const MOST_CASES: u32 = 3; }\n",
        "struct Holder;\n#[cfg(test)]\nimpl Holder { const MOST_CASES: u32 = 1; }\n",
        "#[cfg(test)]\ntrait Cases { const MOST_CASES: u32 = 1; }\n",
    ] {
        assert_eq!(
            checked(&[source(FORMAT_PATH, text)], &[]),
            Vec::new(),
            "{text}"
        );
    }
}

#[test]
fn code_a_condition_can_build_outside_tests_is_still_read() {
    for text in [
        "#[cfg(any(test, unix))]\nmod sometimes { const MOST_CASES: u32 = 3; }\n",
        "#[cfg(not(test))]\nmod sometimes { const MOST_CASES: u32 = 3; }\n",
        "#[cfg(unix)]\nmod sometimes { const MOST_CASES: u32 = 3; }\n",
    ] {
        assert_eq!(
            checked(&[source(FORMAT_PATH, text)], &[]),
            vec![unrecorded(FORMAT_PATH, "MOST_CASES")],
            "{text}"
        );
    }
}

#[test]
fn a_test_module_kept_in_its_own_file_is_left_alone_and_its_production_siblings_are_read() {
    let bound = "const MOST_CASES: u32 = 3;\n";
    let found = checked(
        &[
            source(
                "crates/scan/src/byte_store.rs",
                "mod pages;\n#[cfg(test)]\nmod tests;\n",
            ),
            source("crates/scan/src/byte_store/tests.rs", bound),
            source("crates/scan/src/byte_store/tests/cases.rs", bound),
            source("crates/scan/src/byte_store/pages.rs", bound),
            source("crates/scan/src/lib.rs", "#[cfg(test)]\nmod helpers;\n"),
            source("crates/scan/src/helpers/mod.rs", bound),
            source(
                "crates/formats/src/archive.rs",
                "mod inner {\n    #[cfg(test)]\n    #[path = \"checks.rs\"]\n    mod checks;\n}\n",
            ),
            source("crates/formats/src/archive/inner/checks.rs", bound),
        ],
        &[],
    );

    assert_eq!(
        found,
        vec![unrecorded(
            "crates/scan/src/byte_store/pages.rs",
            "MOST_CASES"
        )]
    );
}

#[test]
fn a_study_note_is_a_markdown_file_inside_the_notes_folder() {
    for note in ["knowledge/scan-limits.md", "knowledge/archives/zip.md"] {
        assert!(is_a_study_note(note), "{note}");
    }
    for note in [
        "knowledge/../README.md",
        "knowledge/./scan-limits.md",
        "/knowledge/scan-limits.md",
        "knowledge/scan-limits.txt",
        "knowledge.md",
        "notes/scan-limits.md",
    ] {
        assert!(!is_a_study_note(note), "{note}");
    }
}

#[test]
fn the_count_of_unsettled_bounds_must_match_its_allowance_so_it_only_comes_down() {
    let text = "const MOST_A: u32 = 1;\n";
    let ledger = [RecordedBound {
        path: FORMAT_PATH,
        name: "MOST_A",
        basis: Basis::Unsettled { issue: 7 },
    }];
    let sources = [source(FORMAT_PATH, text)];

    assert_eq!(bound_findings(&sources, &ledger, 1), Vec::new());
    for allowed in [0, 2] {
        assert_eq!(
            bound_findings(&sources, &ledger, allowed),
            vec![BoundFinding::UnsettledCountMoved {
                recorded: 1,
                allowed,
            }]
        );
    }
}
