#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use acceptance::workspace_root;

const WHERE_THE_ACCOUNTS_ARE_KEPT: &str = "accounts.rs";
const NEVER_OF_THIS_FORMAT: &str = ".was_never_of_this_format(";
const HOLDS_NOTHING_OF_ITS_FORMAT: &str = "HeaderCheck::HoldsNothingOfItsFormat {";
const FREE_IN_A_RUN: &str = ".is_free(";
const NOT_YET: &str = "AccountsForItself::NotYet {";
const SETTLED_BY_THE_SCAN: &str = ".settled_by_the_scan(";
const REASONS_FILE: &str = "reasons.toml";
const SAID_NEVER_TO_BE_OF_ITS_FORMAT: &str = "never-of-its-format";
const FOUND_BY_ITS_MARK_AND_HOLDING_NOTHING: &str = "found-by-its-mark-and-holding-nothing";
const FREED_IN_A_DECODED_RUN: &str = "freed-in-a-decoded-run";
const NOT_YET_ON_THE_ACCOUNTS: &str = "not-yet-on-the-accounts";
const KINDS_OF_REASON: [&str; 4] = [
    SAID_NEVER_TO_BE_OF_ITS_FORMAT,
    FOUND_BY_ITS_MARK_AND_HOLDING_NOTHING,
    FREED_IN_A_DECODED_RUN,
    NOT_YET_ON_THE_ACCOUNTS,
];

struct ListedReason {
    module: String,
    kind: String,
    reason: String,
}

fn sources_in(folder: &Path) -> Vec<PathBuf> {
    fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .flat_map(|path| {
            if path.is_dir() {
                sources_in(&path)
            } else {
                vec![path]
            }
        })
        .collect()
}

fn files_of_the_format_modules(wanted: impl Fn(&str) -> bool) -> Vec<(String, String)> {
    let modules = workspace_root().join("crates/formats/src");
    let mut files: Vec<(String, String)> = sources_in(&modules)
        .iter()
        .map(|path| (path.strip_prefix(&modules).unwrap().to_str().unwrap(), path))
        .filter(|(name, _)| wanted(name))
        .map(|(name, path)| (name.to_owned(), fs::read_to_string(path).unwrap()))
        .collect();
    files.sort_unstable();
    files
}

fn sources_of_the_format_modules() -> Vec<(String, String)> {
    files_of_the_format_modules(|name| {
        Path::new(name).extension().is_some_and(|it| it == "rs")
            && name != WHERE_THE_ACCOUNTS_ARE_KEPT
    })
}

fn module_of(name: &str) -> &str {
    name.split('/').next().unwrap().trim_end_matches(".rs")
}

fn listed_reasons() -> Vec<ListedReason> {
    files_of_the_format_modules(|name| Path::new(name).ends_with(REASONS_FILE))
        .iter()
        .flat_map(|(file, text)| {
            let table: toml::Table = text.parse().unwrap();
            assert_eq!(table.len(), 1, "{file}");
            let entries = table.get("reason").unwrap().as_array().unwrap().clone();
            assert!(!entries.is_empty(), "{file}");
            entries.into_iter().map(move |entry| {
                let entry = entry.as_table().unwrap();
                assert_eq!(entry.len(), 2, "{file}: {entry:?}");
                let path = entry.get("path").unwrap().as_str().unwrap();
                let module = path.strip_prefix("crates/formats/src/").unwrap();
                assert_eq!(
                    *file,
                    format!("{}/{REASONS_FILE}", module_of(module)),
                    "{path} is listed in another module's file"
                );
                let kind = KINDS_OF_REASON
                    .into_iter()
                    .find(|kind| entry.contains_key(*kind))
                    .unwrap();
                ListedReason {
                    module: module.to_owned(),
                    kind: kind.to_owned(),
                    reason: entry.get(kind).unwrap().as_str().unwrap().to_owned(),
                }
            })
        })
        .collect()
}

fn assert_each_is_listed(marked: &str, kind: &str) {
    let sources = sources_of_the_format_modules();
    let given = reasons_given_after(&sources, marked);
    let mut listed = listed_reasons();
    listed.sort_by(|one, other| one.module.cmp(&other.module));
    let listed: Vec<(&str, &str)> = listed
        .iter()
        .filter(|listed| listed.kind == kind)
        .map(|listed| (listed.module.as_str(), listed.reason.as_str()))
        .collect();
    assert_eq!(
        given, listed,
        "{kind}, in crates/formats/src/<module>/{REASONS_FILE}"
    );
}

fn reasons_given_after<'s>(
    sources: &'s [(String, String)],
    marked: &str,
) -> Vec<(&'s str, &'s str)> {
    sources
        .iter()
        .flat_map(|(name, source)| {
            source
                .split(marked)
                .skip(1)
                .map(|after| (name.as_str(), after.split('"').nth(1).unwrap_or_default()))
        })
        .collect()
}

#[test]
fn each_place_that_says_content_was_never_of_its_format_is_listed_with_its_reason() {
    assert_each_is_listed(NEVER_OF_THIS_FORMAT, SAID_NEVER_TO_BE_OF_ITS_FORMAT);
}

#[test]
fn each_reason_to_say_nothing_of_a_find_refused_is_listed() {
    assert_each_is_listed(
        HOLDS_NOTHING_OF_ITS_FORMAT,
        FOUND_BY_ITS_MARK_AND_HOLDING_NOTHING,
    );
}

#[test]
fn each_place_that_frees_part_of_a_decoded_run_is_listed_with_its_reason() {
    assert_each_is_listed(FREE_IN_A_RUN, FREED_IN_A_DECODED_RUN);
}

#[test]
fn each_module_not_yet_on_the_accounts_is_listed_by_name() {
    assert_each_is_listed(NOT_YET, NOT_YET_ON_THE_ACCOUNTS);
}

#[test]
fn no_format_module_settles_what_it_owes_in_the_scans_place() {
    for (name, source) in sources_of_the_format_modules() {
        assert!(!source.contains(SETTLED_BY_THE_SCAN), "{name}");
    }
}

#[test]
fn no_file_beside_a_module_goes_unread() {
    const BOUNDS_FILE: &str = "bounds.toml";
    let crates = workspace_root().join("crates");
    for (folder, read) in fs::read_dir(&crates).unwrap().map(|entry| {
        let folder = entry.unwrap().path();
        let read: &[&str] = match folder.file_name().unwrap().to_str().unwrap() {
            "formats" => &[BOUNDS_FILE, REASONS_FILE],
            "scan" => &[BOUNDS_FILE],
            _ => &[],
        };
        (folder.join("src"), read)
    }) {
        if !folder.is_dir() {
            continue;
        }
        for path in sources_in(&folder) {
            let name = path.file_name().unwrap().to_str().unwrap();
            assert!(
                path.extension().is_none_or(|it| it != "toml") || read.contains(&name),
                "nothing reads {}",
                path.display()
            );
        }
    }
}
