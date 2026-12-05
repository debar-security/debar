#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use xtask::bound_ledger::{Basis, RecordedBound};
use xtask::bounds::{BoundFinding, bound_findings};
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

fn findings_of(text: &str) -> Vec<String> {
    bound_findings(&[source(FORMAT_PATH, text)], &[])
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
        let found = bound_findings(
            &[source(FORMAT_PATH, &format!("const {name}: u32 = 7;\n"))],
            &[],
        );

        assert_eq!(found, vec![unrecorded(FORMAT_PATH, name)], "{name}");
    }
}

#[test]
fn a_bound_in_the_scan_core_is_refused_like_one_in_a_format_module() {
    let found = bound_findings(
        &[source(SCAN_PATH, "pub static MOST_STEPS: u64 = 7;\n")],
        &[],
    );

    assert_eq!(found, vec![unrecorded(SCAN_PATH, "MOST_STEPS")]);
}

#[test]
fn a_bound_held_in_an_impl_or_a_trait_is_found_too() {
    let found = bound_findings(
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
    let found = bound_findings(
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
    let found = bound_findings(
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
    let found = bound_findings(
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
    let found = bound_findings(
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
    let found = bound_findings(
        &[source(FORMAT_PATH, text)],
        &[
            entry("MOST_A", Basis::Format { fact: " " }),
            entry("MOST_B", Basis::Security { risk: "" }),
            entry(
                "MOST_C",
                Basis::Reference {
                    note: "somewhere.md",
                    claim: "uses it",
                },
            ),
            entry(
                "MOST_D",
                Basis::Reference {
                    note: "knowledge/scan-limits.md",
                    claim: "",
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
            finding("MOST_D", true),
        ]
    );
}

#[test]
fn an_entry_that_points_at_a_study_note_or_names_an_issue_is_accepted() {
    let text = "const MOST_A: u32 = 1;\nconst MOST_B: u32 = 1;\n";
    let found = bound_findings(
        &[source(FORMAT_PATH, text)],
        &[
            RecordedBound {
                path: FORMAT_PATH,
                name: "MOST_A",
                basis: Basis::Reference {
                    note: "knowledge/scan-limits.md",
                    claim: "the limit table lists it",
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
    let found = bound_findings(&[source(FORMAT_PATH, "fn (")], &[]);

    assert!(
        matches!(found.as_slice(), [BoundFinding::NotParsed { path, .. }] if path == FORMAT_PATH),
        "{found:?}"
    );
}

#[test]
fn the_refusal_of_an_unrecorded_bound_says_how_to_record_it() {
    let found = bound_findings(&[source(FORMAT_PATH, "const MOST_GROUPS: u32 = 6;\n")], &[]);

    let message = found.first().map_or_default(ToString::to_string);
    for wanted in [
        "xtask/src/bound_ledger.rs",
        "Basis::Reference",
        "Basis::Format",
        "Basis::Security",
        "a `DEFAULT_` constant",
        FORMAT_PATH,
        "MOST_GROUPS",
    ] {
        assert!(message.contains(wanted), "{wanted}: {message}");
    }
}
