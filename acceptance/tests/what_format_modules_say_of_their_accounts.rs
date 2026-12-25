#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use acceptance::workspace_root;

const SAID_NEVER_TO_BE_OF_ITS_FORMAT: [(&str, &str); 18] = [
    ("alz/members.rs", "a file of no bytes"),
    (
        "apple_disk_image.rs",
        "a block table the property list holds as well",
    ),
    (
        "apple_disk_image.rs",
        "a resource of an image that was handed on before",
    ),
    (
        "apple_disk_image.rs",
        "a block table whose runs hold no bytes",
    ),
    (
        "apple_disk_image.rs",
        "a resource of an image's property list that is empty",
    ),
    ("arj/members.rs", "a member of no bytes"),
    (
        "binhex/stream_as_the_reference_reads.rs",
        "a fork of no bytes",
    ),
    (
        "binhex/stream_as_the_reference_reads.rs",
        "a fork read again with the whole file",
    ),
    (
        "binhex/streams_as_the_format_defines.rs",
        "a fork of no bytes",
    ),
    (
        "binhex/streams_as_the_format_defines.rs",
        "a few bytes or zeros behind the forks",
    ),
    ("cabinet/files.rs", "a file of no bytes"),
    ("egg/files.rs", "a file of no bytes"),
    ("lha/members.rs", "a member of no bytes"),
    (
        "ole2/stream_decoding.rs",
        "a Hangul stream that was never compressed",
    ),
    (
        "ole2/stream_decoding.rs",
        "a dir stream that is no compressed container",
    ),
    ("rar/entries.rs", "a directory or a link"),
    ("rar/entries.rs", "a file of no bytes"),
    ("zip/members.rs", "a ZIP entry said to hold no data"),
];
const FOUND_BY_ITS_MARK_AND_HOLDING_NOTHING: [(&str, &str); 6] = [
    (
        "arj.rs",
        "an ARJ mark with no main header after it that holds",
    ),
    (
        "cabinet.rs",
        "four letters with no cabinet header after them",
    ),
    (
        "windows_executable_sections.rs",
        "two letters with no Windows program header where they point",
    ),
    ("zip.rs", "a header whose entry ended the scan"),
    ("zip.rs", "a ZIP entry that holds nothing"),
    ("zip.rs", "a ZIP mark with no local header after it"),
];
const FREED_IN_A_DECODED_RUN: [(&str, &str); 10] = [
    (
        "binhex/stream_as_the_reference_reads.rs",
        "the header names the forks and their lengths",
    ),
    (
        "binhex/stream_as_the_reference_reads.rs",
        "a check of two bytes follows the data fork",
    ),
    (
        "binhex/stream_as_the_reference_reads.rs",
        "a fork this short is no object to scan",
    ),
    (
        "binhex/stream_as_the_reference_reads.rs",
        "a check of two bytes follows the resource fork",
    ),
    (
        "binhex/stream_as_the_reference_reads.rs",
        "the whole file is read again as extra content",
    ),
    (
        "binhex/streams_as_the_format_defines.rs",
        "the header names the forks and their lengths",
    ),
    (
        "binhex/streams_as_the_format_defines.rs",
        "a check of two bytes follows a fork",
    ),
    (
        "binhex/streams_as_the_format_defines.rs",
        "a fork this short is no object to scan, and one too large is named",
    ),
    (
        "help_file/members.rs",
        "it is one byte repeated, or the reference's reading of it was handed on alike",
    ),
    (
        "help_file/members.rs",
        "it does not decode: past the section's end nothing need be there, and before it the damage is named",
    ),
];
const NOT_YET_ON_THE_ACCOUNTS: [(&str, &str); 14] = [
    ("bzip2.rs", "bzip2"),
    ("flash.rs", "Flash"),
    ("gzip.rs", "gzip"),
    ("html.rs", "web page"),
    ("mach_o_universal.rs", "Mach-O universal"),
    ("mail.rs", "mail"),
    ("packed_executables.rs", "packed executable"),
    ("pdf.rs", "PDF"),
    ("plain_text.rs", "plain text"),
    ("plain_text.rs", "script"),
    ("rtf.rs", "RTF"),
    (
        "windows_executable_sections.rs",
        "Windows executable sections",
    ),
    (
        "windows_executable_signatures.rs",
        "Windows executable signatures",
    ),
    ("xz.rs", "xz"),
];
const WHERE_THE_ACCOUNTS_ARE_KEPT: &str = "accounts.rs";
const NEVER_OF_THIS_FORMAT: &str = ".was_never_of_this_format(";
const HOLDS_NOTHING_OF_ITS_FORMAT: &str = "HeaderCheck::HoldsNothingOfItsFormat {";
const FREE_IN_A_RUN: &str = ".is_free(";
const NOT_YET: &str = "AccountsForItself::NotYet {";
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
        .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
        .map(|path| {
            let name = path.strip_prefix(&modules).unwrap().to_str().unwrap();
            (name.to_owned(), fs::read_to_string(path).unwrap())
        })
        .filter(|(name, _)| name != WHERE_THE_ACCOUNTS_ARE_KEPT)
        .collect();
    sources.sort_unstable();
    sources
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
    let sources = sources_of_the_format_modules();
    assert_eq!(
        reasons_given_after(&sources, NEVER_OF_THIS_FORMAT),
        SAID_NEVER_TO_BE_OF_ITS_FORMAT
    );
}

#[test]
fn each_reason_to_say_nothing_of_a_find_refused_is_listed() {
    let sources = sources_of_the_format_modules();
    assert_eq!(
        reasons_given_after(&sources, HOLDS_NOTHING_OF_ITS_FORMAT),
        FOUND_BY_ITS_MARK_AND_HOLDING_NOTHING
    );
}

#[test]
fn each_place_that_frees_part_of_a_decoded_run_is_listed_with_its_reason() {
    let sources = sources_of_the_format_modules();
    assert_eq!(
        reasons_given_after(&sources, FREE_IN_A_RUN),
        FREED_IN_A_DECODED_RUN
    );
}

#[test]
fn each_module_not_yet_on_the_accounts_is_listed_by_name() {
    let sources = sources_of_the_format_modules();
    assert_eq!(
        reasons_given_after(&sources, NOT_YET),
        NOT_YET_ON_THE_ACCOUNTS
    );
}

#[test]
fn no_format_module_settles_what_it_owes_in_the_scans_place() {
    for (name, source) in sources_of_the_format_modules() {
        assert!(!source.contains(SETTLED_BY_THE_SCAN), "{name}");
    }
}
