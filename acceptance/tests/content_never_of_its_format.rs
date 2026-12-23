#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use acceptance::workspace_root;

const SAID_NEVER_TO_BE_OF_ITS_FORMAT: [(&str, &str); 1] = [(
    "ole2/streams.rs",
    "a dir stream that is no compressed container",
)];
const WHERE_THE_ACCOUNTS_ARE_KEPT: &str = "accounts.rs";
const NEVER_OF_THIS_FORMAT: &str = ".was_never_of_this_format(";
const SETTLED_BY_THE_SCAN: &str = ".settled_by_the_scan(";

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

fn sources_of_the_format_modules() -> Vec<(String, String)> {
    let modules = workspace_root().join("crates/formats/src");
    let mut sources: Vec<(String, String)> = sources_in(&modules)
        .iter()
        .map(|path| {
            let name = path.strip_prefix(&modules).unwrap().to_str().unwrap();
            (name.to_owned(), fs::read_to_string(path).unwrap())
        })
        .filter(|(name, _)| name != WHERE_THE_ACCOUNTS_ARE_KEPT)
        .collect();
    sources.sort_unstable();
    sources
}

#[test]
fn each_place_that_says_content_was_never_of_its_format_is_listed_with_its_reason() {
    let sources = sources_of_the_format_modules();
    let said: Vec<(&str, &str)> = sources
        .iter()
        .flat_map(|(name, source)| {
            source
                .split(NEVER_OF_THIS_FORMAT)
                .skip(1)
                .map(|after| (name.as_str(), after.split('"').nth(1).unwrap_or_default()))
        })
        .collect();
    assert_eq!(said, SAID_NEVER_TO_BE_OF_ITS_FORMAT);
}

#[test]
fn no_format_module_settles_what_it_owes_in_the_scans_place() {
    for (name, source) in sources_of_the_format_modules() {
        assert!(!source.contains(SETTLED_BY_THE_SCAN), "{name}");
    }
}
