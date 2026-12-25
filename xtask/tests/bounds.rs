#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use xtask::bound_ledger::{Basis, RecordedBound, UNSETTLED, UnsettledBound};
use xtask::bounds::{
    BoundFinding, REPORTING_ONLY_HELPERS, bound_findings, is_a_bounds_file, is_a_study_note,
    recorded_bounds,
};
use xtask::requirements::TextFile;
use xtask::setting_defaults::SETTINGS_TABLE;

const FORMAT_PATH: &str = "crates/formats/src/archive.rs";
const SCAN_PATH: &str = "crates/scan/src/walk.rs";

fn source(path: &str, text: &str) -> TextFile {
    TextFile {
        path: path.to_owned(),
        text: text.to_owned(),
    }
}

fn format_bound(path: &str, name: &str) -> RecordedBound {
    RecordedBound {
        path: path.to_owned(),
        name: name.to_owned(),
        basis: Basis::Format {
            fact: "the format fixes it".to_owned(),
        },
    }
}

const SETTINGS_TABLE_TEXT: &str = "use debar_formats::archive::{DEFAULT_HEADER_SEARCHED_WITHIN, DEFAULT_MAX_FILES, DEFAULT_MOST_FILES};\npub fn settings_table() -> [Setting; 2] {\n    [\n        Setting { setting: \"files\", kind: Kind::Count { default: Amount::Bounded(DEFAULT_MOST_FILES) } },\n        Setting { setting: \"time\", kind: Kind::Time { default: DEFAULT_HEADER_SEARCHED_WITHIN.milliseconds() } },\n    ]\n}\nconst NOT_A_SETTING: Other = Other { default: DEFAULT_MAX_FILES };\n";

fn settings_table() -> TextFile {
    source(SETTINGS_TABLE, SETTINGS_TABLE_TEXT)
}

fn checked(sources: &[TextFile], ledger: &[RecordedBound]) -> Vec<BoundFinding> {
    bound_findings(sources, &settings_table(), ledger, &[])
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
    let entry = |name: &str, basis| RecordedBound {
        path: FORMAT_PATH.to_owned(),
        name: name.to_owned(),
        basis,
    };
    let found = checked(
        &[source(FORMAT_PATH, text)],
        &[
            entry(
                "MOST_A",
                Basis::Format {
                    fact: " ".to_owned(),
                },
            ),
            entry(
                "MOST_B",
                Basis::Security {
                    risk: String::new(),
                },
            ),
            entry(
                "MOST_C",
                Basis::Observed {
                    note: "somewhere.md".to_owned(),
                },
            ),
            entry(
                "MOST_D",
                Basis::Observed {
                    note: "knowledge/../scan-limits.md".to_owned(),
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
fn an_entry_that_points_at_a_study_note_is_accepted() {
    let text = "const MOST_A: u32 = 1;\n";
    let found = checked(
        &[source(FORMAT_PATH, text)],
        &[RecordedBound {
            path: FORMAT_PATH.to_owned(),
            name: "MOST_A".to_owned(),
            basis: Basis::Observed {
                note: "knowledge/scan-limits.md".to_owned(),
            },
        }],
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
        "let _ = context.admit_a_part(needed);",
        "context.admit_a_view(needed).ok();",
        "let _ = context.admit_a_declared_size(None);",
        "let _ = self.admission_a_level_below(length);",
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

fn empty_refusal(path: &str, line: usize) -> BoundFinding {
    BoundFinding::EmptyRefusalArm {
        path: path.to_owned(),
        line,
    }
}

#[test]
fn an_empty_arm_over_a_refusal_is_refused_however_it_is_written() {
    for silent in [
        "match context.admit(needed) { Ok(()) | Err(_) => {} }",
        "match context.admit(needed) { Ok(()) => work(), Err(_) => {} }",
        "match context.admit(needed) { Ok(()) => work(), Err(_) => () }",
        "match context.admit(needed) { Ok(()) => work(), Err(limit) => { () } }",
        "match context.admit(needed) { Ok(()) => work(), _ => {} }",
        "match context.admit(needed) { Ok(()) => work(), refused => {} }",
        "match context.admit(needed) { Ok(()) => work(), Err(_) if quiet => {} Err(limit) => return Err(limit) }",
        "match context.admit_a_part(needed) { Ok(()) => work(), Err(_) => {} }",
        "match context.admit_a_view(needed) { Ok(()) => work(), Err(_) => {} }",
        "match context.admit_a_declared_size(None) { Ok(()) => work(), Err(_) => {} }",
        "match self.admission(needed) { Ok(()) => work(), Err(_) => {} }",
        "match (context.admit(needed)) { Ok(()) => work(), Err(_) => {} }",
        "match context.admit(needed).ok() { Some(()) => work(), None => {} }",
        "match context.admit(needed).err() { Some(_) => {} None => work() }",
        "if let Err(_) = context.admit(needed) {}",
        "if let Err(limit) = context.admit(needed) { () }",
        "if let Ok(()) = context.admit(needed) { work(); } else {}",
        "if context.admit(needed).is_err() {}",
        "if !context.admit(needed).is_ok() {}",
        "if context.admit(needed).is_ok() { work(); } else {}",
        "if context.admit(needed).is_err() || read < length {}",
        "if context.admit(needed).is_ok() && read < length { work(); } else {}",
    ] {
        assert_eq!(
            checked(
                &[source(
                    FORMAT_PATH,
                    &format!("fn f() {{\n    {silent}\n}}\n")
                )],
                &[]
            ),
            vec![empty_refusal(FORMAT_PATH, 2)],
            "{silent}"
        );
    }
}

#[test]
fn a_refusal_that_stops_or_is_acted_on_is_accepted() {
    for handled in [
        "match context.admit(needed) { Ok(()) => {} Err(limit) => return Err(limit) }",
        "match context.admit(needed) { Ok(()) => (), Err(_) => return }",
        "match context.admit(needed) { Ok(()) => work(), Err(_) => { skip(); } }",
        "match context.admit(needed) { Ok(_) => {} Err(_) => return Ok(Step::Ended) }",
        "match context.admit(needed).ok() { Some(()) => {} None => return }",
        "match context.admit(needed).err() { Some(limit) => return Err(limit), None => {} }",
        "if let Err(limit) = context.admit(needed) { return Err(limit); }",
        "if let Ok(()) = context.admit(needed) { work(); }",
        "if context.admit(needed).is_err() { return; }",
        "if context.admit(needed).is_ok() { work(); }",
        "if context.admit(needed).is_ok() { work(); } else { return; }",
        "match context.admit_many(needed) { Ok(()) | Err(_) => {} }",
        "match context.room() { Ok(()) | Err(_) => {} }",
        "if context.room().is_err() {}",
    ] {
        assert_eq!(
            findings_of(&format!("fn f() {{\n    {handled}\n}}\n")),
            Vec::<String>::new(),
            "{handled}"
        );
    }
}

fn the_helper(path: &str, function: &str, caller_after: &str) -> TextFile {
    source(
        path,
        &format!(
            "impl ModuleContext {{\n    pub fn {function}(&mut self, needed: u64) {{\n        match self.admit(needed) {{ Ok(()) | Err(_) => {{}} }}\n    }}\n}}\n{caller_after}"
        ),
    )
}

#[test]
fn a_reporting_only_helper_may_hold_the_empty_arm() {
    for (path, function) in REPORTING_ONLY_HELPERS {
        assert_eq!(
            checked(&[the_helper(path, function, "")], &[]),
            Vec::new(),
            "{path} {function}"
        );
    }
}

#[test]
fn the_helper_name_earns_nothing_in_another_file() {
    for (_, function) in REPORTING_ONLY_HELPERS {
        assert_eq!(
            checked(&[the_helper(FORMAT_PATH, function, "")], &[]),
            vec![empty_refusal(FORMAT_PATH, 3)],
            "{function}"
        );
    }
}

#[test]
fn a_must_stop_caller_with_an_empty_refusal_arm_is_refused_even_beside_the_helper() {
    for (path, function) in REPORTING_ONLY_HELPERS {
        let caller = "fn must_stop(context: &mut ModuleContext) {\n    match context.admit(needed) { Ok(()) | Err(_) => {} }\n    read_everything();\n}\n";

        assert_eq!(
            checked(&[the_helper(path, function, caller)], &[]),
            vec![empty_refusal(path, 7)],
            "{path} {function}"
        );
    }
}

#[test]
fn an_empty_refusal_arm_in_any_other_function_of_the_helpers_file_is_refused() {
    for (path, function) in REPORTING_ONLY_HELPERS {
        let found = checked(&[the_helper(path, "charge_and_carry_on", "")], &[]);

        assert_eq!(
            found,
            vec![
                empty_refusal(path, 3),
                BoundFinding::StaleReportingOnlyHelper {
                    path: path.to_owned(),
                    function: function.to_owned(),
                },
            ],
            "{path} {function}"
        );
    }
}

#[test]
fn a_reporting_only_helper_that_is_gone_from_its_file_is_refused() {
    for (path, function) in REPORTING_ONLY_HELPERS {
        assert_eq!(
            checked(&[source(path, "fn other() {}\n")], &[]),
            vec![BoundFinding::StaleReportingOnlyHelper {
                path: path.to_owned(),
                function: function.to_owned(),
            }],
            "{path} {function}"
        );
    }
}

#[test]
fn a_reporting_only_helper_whose_file_is_not_among_the_sources_is_not_called_gone() {
    assert_eq!(
        checked(&[source(FORMAT_PATH, "fn other() {}\n")], &[]),
        Vec::new()
    );
}

#[test]
fn an_empty_refusal_arm_says_where_and_how_to_report_without_stopping() {
    let found = findings_of("fn f() {\n    if let Err(_) = context.admit(needed) {}\n}\n");

    assert_eq!(
        found,
        vec![format!(
            "{FORMAT_PATH}:2 carries on when the context's admission refuses, with an empty arm for the refusal (Constitution §15). Stop on the refusal: return it, or end the object. Only where the context has already recorded the refusal and nothing here may stop, call a reporting-only helper; the check accepts an empty refusal arm only in charge_noting_any_refusal in crates/formats/src/context.rs"
        )]
    );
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
        "crates/formats/src/archive/bounds.toml",
        "`format`",
        "`observed`",
        "`security`",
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

const BOUNDS_FILE: &str = "crates/formats/src/archive/bounds.toml";
const ENTRY: &str = "[[bound]]\npath = \"crates/formats/src/archive.rs\"\nname = \"MOST_GROUPS\"\n";

#[test]
fn a_bounds_file_records_each_bound_with_its_one_basis() {
    let text = format!(
        "{ENTRY}format = \"a fact\"\n\n[[bound]]\npath = \"crates/formats/src/archive/names.rs\"\nname = \"MOST_NAMES\"\nobserved = \"knowledge/names.md\"\n\n[[bound]]\npath = \"crates/formats/src/archive.rs\"\nname = \"MOST_LEVELS\"\nsecurity = \"a risk\"\n"
    );

    let (ledger, findings) = recorded_bounds(&[source(BOUNDS_FILE, &text)]);

    let recorded = |path: &str, name: &str, basis| RecordedBound {
        path: path.to_owned(),
        name: name.to_owned(),
        basis,
    };
    assert_eq!(findings, Vec::new());
    assert_eq!(
        ledger,
        vec![
            recorded(
                FORMAT_PATH,
                "MOST_GROUPS",
                Basis::Format {
                    fact: "a fact".to_owned()
                }
            ),
            recorded(
                "crates/formats/src/archive/names.rs",
                "MOST_NAMES",
                Basis::Observed {
                    note: "knowledge/names.md".to_owned()
                }
            ),
            recorded(
                FORMAT_PATH,
                "MOST_LEVELS",
                Basis::Security {
                    risk: "a risk".to_owned()
                }
            ),
        ]
    );
}

#[test]
fn a_bounds_file_that_does_not_record_bounds_as_agreed_is_refused_by_name() {
    for text in [
        String::new(),
        "not toml".to_owned(),
        "bound = 1\n".to_owned(),
        "bound = []\n".to_owned(),
        "bound = [1]\n".to_owned(),
        ENTRY.to_owned(),
        format!("{ENTRY}format = 7\n"),
        format!("{ENTRY}reason = \"a fact\"\n"),
        format!("{ENTRY}format = \"a fact\"\nsecurity = \"a risk\"\n"),
        format!("{ENTRY}format = \"a fact\"\nnote = \"more\"\n"),
        format!("also = 1\n{ENTRY}format = \"a fact\"\n"),
        "[[bound]]\nname = \"MOST_GROUPS\"\nformat = \"a fact\"\n".to_owned(),
        format!("[[bound]]\npath = \"{FORMAT_PATH}\"\nformat = \"a fact\"\n"),
    ] {
        let (ledger, findings) = recorded_bounds(&[source(BOUNDS_FILE, &text)]);

        assert_eq!(ledger, Vec::new(), "{text}");
        assert!(
            matches!(findings.as_slice(), [BoundFinding::NotALedger { path, .. }] if path == BOUNDS_FILE),
            "{text}: {findings:?}"
        );
    }
}

#[test]
fn a_bound_recorded_anywhere_but_beside_its_own_module_is_refused() {
    for elsewhere in [
        "crates/formats/src/bounds.toml",
        "crates/formats/src/tar/bounds.toml",
        "crates/formats/src/archive/names/bounds.toml",
        "crates/scan/src/archive/bounds.toml",
    ] {
        assert!(is_a_bounds_file(elsewhere), "{elsewhere}");
        let text = format!("{ENTRY}format = \"a fact\"\n");

        let (_, findings) = recorded_bounds(&[source(elsewhere, &text)]);

        assert_eq!(
            findings,
            vec![BoundFinding::RecordedElsewhere {
                path: FORMAT_PATH.to_owned(),
                name: "MOST_GROUPS".to_owned(),
                file: elsewhere.to_owned(),
            }],
            "{elsewhere}"
        );
    }
}

#[test]
fn only_a_file_named_for_bounds_in_a_checked_crate_is_read_as_one() {
    assert!(is_a_bounds_file(BOUNDS_FILE));
    assert!(is_a_bounds_file("crates/scan/src/settings/bounds.toml"));
    for other in [
        "crates/formats/src/archive.rs",
        "crates/formats/src/archive/reasons.toml",
        "crates/formats/src/archive/my-bounds.toml",
        "crates/matching/src/archive/bounds.toml",
        "bounds.toml",
    ] {
        assert!(!is_a_bounds_file(other), "{other}");
    }
}

const UNSETTLED_SOURCE: &str = "const MOST_A: u32 = 1;\nconst MOST_B: u32 = 1;\n";

fn unsettled(name: &'static str) -> UnsettledBound {
    UnsettledBound {
        path: FORMAT_PATH,
        name,
    }
}

#[test]
fn a_bound_held_as_unsettled_by_name_is_accepted() {
    let found = bound_findings(
        &[source(FORMAT_PATH, UNSETTLED_SOURCE)],
        &settings_table(),
        &[format_bound(FORMAT_PATH, "MOST_A")],
        &[unsettled("MOST_B")],
    );

    assert_eq!(found, Vec::new());
}

#[test]
fn settling_one_unsettled_bound_does_not_make_room_for_another() {
    let found = bound_findings(
        &[source(FORMAT_PATH, UNSETTLED_SOURCE)],
        &settings_table(),
        &[format_bound(FORMAT_PATH, "MOST_A")],
        &[unsettled("MOST_A")],
    );

    assert_eq!(
        found,
        vec![
            BoundFinding::Settled {
                path: FORMAT_PATH.to_owned(),
                name: "MOST_A".to_owned(),
            },
            unrecorded(FORMAT_PATH, "MOST_B"),
        ]
    );
}

#[test]
fn an_unsettled_bound_that_is_gone_or_listed_twice_is_refused() {
    let found = bound_findings(
        &[source(FORMAT_PATH, "const MOST_A: u32 = 1;\n")],
        &settings_table(),
        &[],
        &[
            unsettled("MOST_A"),
            unsettled("MOST_A"),
            unsettled("MOST_GONE"),
        ],
    );

    assert_eq!(
        found,
        vec![
            BoundFinding::Recorded {
                path: FORMAT_PATH.to_owned(),
                name: "MOST_A".to_owned(),
            },
            BoundFinding::Stale {
                path: FORMAT_PATH.to_owned(),
                name: "MOST_GONE".to_owned(),
            },
        ]
    );
}

#[test]
fn the_unsettled_bounds_are_only_ever_the_fourteen_that_predate_the_check() {
    let predating = [
        ("crates/formats/src/bzip2_stream.rs", "LONGEST_RUN_WEIGHT"),
        ("crates/formats/src/mail.rs", "DEEPEST_MIME_NESTING"),
        ("crates/formats/src/mail/similarity.rs", "LONGEST_COMPARED"),
        ("crates/formats/src/pulled.rs", "MOST_WINDOWS_READ_AGAIN"),
        (
            "crates/formats/src/pdf/object_dictionary.rs",
            "LONGEST_NAME",
        ),
        ("crates/formats/src/pdf/filters.rs", "MOST_OUTPUT_PER_STEP"),
        (
            "crates/formats/src/xz/headers.rs",
            "LARGEST_FILTER_PROPERTIES",
        ),
        (
            "crates/formats/src/seven_zip/archive_header.rs",
            "MOST_CODERS",
        ),
        (
            "crates/formats/src/seven_zip/archive_header.rs",
            "MOST_CODER_STREAMS",
        ),
        (
            "crates/formats/src/seven_zip/header_reader.rs",
            "LARGEST_COUNT",
        ),
        (
            "crates/formats/src/seven_zip/archive_header.rs",
            "LARGEST_PROPERTY_ID",
        ),
        (
            "crates/formats/src/seven_zip/archive_header.rs",
            "LARGEST_HEADER_TABLE",
        ),
        (
            "crates/formats/src/executable_layout/version_information.rs",
            "LONGEST_BLOCK",
        ),
        (
            "crates/scan/src/settings.rs",
            "LARGEST_DECODER_HISTORY_TAKEN",
        ),
    ];

    for bound in UNSETTLED {
        assert!(
            predating.contains(&(bound.path, bound.name)),
            "{} in {} is not one of the bounds that predate the check; make it a setting or record its basis",
            bound.name,
            bound.path
        );
    }
}

#[test]
fn a_file_built_only_for_tests_is_left_alone() {
    let bound = "const MOST_CASES: u32 = 1;\n";

    assert_eq!(
        checked(
            &[source(FORMAT_PATH, &format!("#![cfg(test)]\n{bound}"))],
            &[]
        ),
        Vec::new()
    );
    assert_eq!(
        checked(&[source(FORMAT_PATH, bound)], &[]),
        vec![unrecorded(FORMAT_PATH, "MOST_CASES")]
    );
}

#[test]
fn a_file_built_only_for_tests_takes_its_child_modules_with_it() {
    let found = checked(
        &[
            source(
                "crates/formats/src/archive.rs",
                "#![cfg(all(test))]\nmod cases;\n",
            ),
            source(
                "crates/formats/src/archive/cases.rs",
                "const MOST_CASES: u32 = 1;\n",
            ),
        ],
        &[],
    );

    assert_eq!(found, Vec::new());
}

#[test]
fn a_method_built_only_for_tests_is_left_alone_and_its_production_twin_is_read() {
    let body = "{ const MOST_CASES: u32 = 1; }";
    for text in [
        format!("struct Holder;\nimpl Holder {{ #[cfg(test)] fn cases() {body} }}\n"),
        format!("trait Cases {{ #[cfg(test)] fn cases() {body} }}\n"),
        format!("fn f() {{ #[cfg(test)] let _cases = {body}; }}\n"),
    ] {
        assert_eq!(
            checked(&[source(FORMAT_PATH, &text)], &[]),
            Vec::new(),
            "{text}"
        );
    }
    for text in [
        format!("struct Holder;\nimpl Holder {{ fn cases() {body} }}\n"),
        format!("trait Cases {{ fn cases() {body} }}\n"),
    ] {
        assert_eq!(
            checked(&[source(FORMAT_PATH, &text)], &[]),
            vec![unrecorded(FORMAT_PATH, "MOST_CASES")],
            "{text}"
        );
    }
}

#[test]
fn everything_inside_a_test_module_is_left_alone_at_any_depth() {
    let bound = "const MOST_CASES: u32 = 1;\n";
    let found = checked(
        &[
            source(
                "crates/scan/src/lib.rs",
                "#[cfg(test)]\nmod tests {\n    mod child;\n    mod inner { mod deeper; const MOST_INLINE: u32 = 1; }\n}\n",
            ),
            source("crates/scan/src/tests/child.rs", bound),
            source("crates/scan/src/tests/child/grandchild.rs", bound),
            source("crates/scan/src/tests/inner/deeper.rs", bound),
            source(
                "crates/formats/src/lib.rs",
                "#[cfg(test)]\n#[path = \"helpers/mod.rs\"]\nmod helpers;\n",
            ),
            source("crates/formats/src/helpers/mod.rs", "mod nested;\n"),
            source("crates/formats/src/helpers/nested.rs", bound),
            source("crates/formats/src/helpers_beside.rs", bound),
        ],
        &[],
    );

    assert_eq!(
        found,
        vec![unrecorded(
            "crates/formats/src/helpers_beside.rs",
            "MOST_CASES"
        )]
    );
}

fn checked_against(table: &str, sources: &[TextFile]) -> Vec<BoundFinding> {
    bound_findings(sources, &source(SETTINGS_TABLE, table), &[], &[])
}

fn unregistered(path: &str, name: &str) -> BoundFinding {
    BoundFinding::UnregisteredDefault {
        path: path.to_owned(),
        name: name.to_owned(),
    }
}

fn table_with_default(imports: &str, default: &str) -> String {
    format!(
        "{imports}\npub fn settings_table() -> [Setting; 1] {{\n    [Setting {{ setting: \"files\", kind: Kind::Count {{ default: {default} }} }}]\n}}\n"
    )
}

const SCAN_LIB: &str = "crates/scan/src/lib.rs";
const SCAN_SETTINGS: &str = "crates/scan/src/settings.rs";
const DEFAULT_IN_SCAN_SETTINGS: &str = "pub const DEFAULT_MOST_FILES: u64 = 10_000;\n";

#[test]
fn a_default_the_settings_table_names_is_exempt_at_the_path_it_resolves_to_through_reexports() {
    let table = table_with_default(
        "use debar_scan::DEFAULT_MOST_FILES;",
        "Amount::Bounded(DEFAULT_MOST_FILES)",
    );
    let found = checked_against(
        &table,
        &[
            source(
                SCAN_LIB,
                "mod settings;\npub use settings::DEFAULT_MOST_FILES;\n",
            ),
            source(SCAN_SETTINGS, DEFAULT_IN_SCAN_SETTINGS),
        ],
    );

    assert_eq!(found, Vec::new());
}

#[test]
fn a_default_named_by_its_full_path_or_a_method_on_it_is_exempt_too() {
    for default in [
        "debar_scan::settings::DEFAULT_MOST_FILES",
        "DEFAULT_MOST_FILES.milliseconds()",
    ] {
        let table = table_with_default("use debar_scan::settings::DEFAULT_MOST_FILES;", default);
        let found = checked_against(&table, &[source(SCAN_SETTINGS, DEFAULT_IN_SCAN_SETTINGS)]);

        assert_eq!(found, Vec::new(), "{default}");
    }
}

#[test]
fn a_constant_of_the_same_name_anywhere_else_is_not_exempt() {
    let table = table_with_default(
        "use debar_scan::DEFAULT_MOST_FILES;",
        "Amount::Bounded(DEFAULT_MOST_FILES)",
    );
    let found = checked_against(
        &table,
        &[
            source(
                SCAN_LIB,
                "mod settings;\npub use settings::DEFAULT_MOST_FILES;\n",
            ),
            source(SCAN_SETTINGS, DEFAULT_IN_SCAN_SETTINGS),
            source(FORMAT_PATH, DEFAULT_IN_SCAN_SETTINGS),
            source(
                "crates/scan/src/walk.rs",
                "mod inner { pub const DEFAULT_MOST_FILES: u64 = 1; }\n",
            ),
        ],
    );

    assert_eq!(
        found,
        vec![
            unregistered(FORMAT_PATH, "DEFAULT_MOST_FILES"),
            unregistered("crates/scan/src/walk.rs", "DEFAULT_MOST_FILES"),
        ]
    );
}

#[test]
fn a_name_in_a_default_that_is_not_a_default_earns_no_exemption() {
    let table = table_with_default(
        "use debar_scan::settings::MOST_FILES;",
        "Amount::Bounded(MOST_FILES)",
    );
    let found = checked_against(
        &table,
        &[source(
            SCAN_SETTINGS,
            "pub const MOST_FILES: u64 = 10_000;\n",
        )],
    );

    assert_eq!(found, vec![unrecorded(SCAN_SETTINGS, "MOST_FILES")]);
}

#[test]
fn a_default_named_only_by_a_setting_built_for_tests_or_never_imported_earns_no_exemption() {
    for table in [
        format!(
            "use debar_scan::settings::DEFAULT_MOST_FILES;\n#[cfg(test)]\n{}",
            table_with_default("", "DEFAULT_MOST_FILES")
        ),
        table_with_default("", "DEFAULT_MOST_FILES"),
    ] {
        let found = checked_against(&table, &[source(SCAN_SETTINGS, DEFAULT_IN_SCAN_SETTINGS)]);

        assert_eq!(
            found,
            vec![unregistered(SCAN_SETTINGS, "DEFAULT_MOST_FILES")],
            "{table}"
        );
    }
}

#[test]
fn a_bound_named_as_a_default_that_no_setting_uses_is_refused() {
    for name in [
        "DEFAULT_MAX_FILES",
        "DEFAULT_LONGEST_RUN",
        "DEFAULT_TRAILER_SEARCHED_WITHIN",
    ] {
        let found = checked(
            &[source(FORMAT_PATH, &format!("const {name}: u64 = 7;\n"))],
            &[],
        );

        assert_eq!(
            found,
            vec![BoundFinding::UnregisteredDefault {
                path: FORMAT_PATH.to_owned(),
                name: name.to_owned(),
            }],
            "{name}"
        );
        assert!(
            found
                .first()
                .map_or_default(ToString::to_string)
                .contains(SETTINGS_TABLE),
            "{name}"
        );
    }
}

#[test]
fn a_settings_table_that_is_not_rust_is_refused_rather_than_trusted() {
    let found = bound_findings(
        &[source(FORMAT_PATH, "const DEFAULT_MOST_FILES: u64 = 7;\n")],
        &source(SETTINGS_TABLE, "fn ("),
        &[],
        &[],
    );

    assert!(
        matches!(found.as_slice(), [BoundFinding::NotParsed { path, .. }, BoundFinding::UnregisteredDefault { .. }] if path == SETTINGS_TABLE),
        "{found:?}"
    );
}
