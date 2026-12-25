#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::format_collect
)]

use debar_clamav_signatures::{
    DatabaseError, DatabaseFile, LineOutcome, MalformedArchiveEntryLine, NumberField, compile,
};
use debar_image::ImageBuilder;
use md5::{Digest as _, Md5};

fn outcomes_beside(files: &[(&str, &str)]) -> Result<Vec<LineOutcome>, DatabaseError> {
    let files: Vec<DatabaseFile<'_>> = files
        .iter()
        .map(|(name, contents)| DatabaseFile {
            name,
            contents: contents.as_bytes(),
        })
        .collect();
    let account = compile(&files, &mut ImageBuilder::new())?;
    Ok(account
        .files
        .into_iter()
        .find(|file| file.file.starts_with("own."))
        .unwrap()
        .lines)
}

fn outcome(line: &str) -> LineOutcome {
    outcomes_beside(&[("own.zmd", line)]).unwrap()[0]
}

fn malformed(line: &str) -> MalformedArchiveEntryLine {
    match outcomes_beside(&[("own.zmd", line)]) {
        Err(DatabaseError::MalformedArchiveEntryLine {
            reason, line: 1, ..
        }) => reason,
        other => panic!("expected a malformed archive entry line, got {other:?}"),
    }
}

fn digest(text: &str) -> String {
    Md5::digest(text)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn a_number_is_kept_by_its_low_32_bits() {
    for line in [
        "Own.A:4294967297:*:*:*:*:*:*:*",
        "Own.A:*:*:4294967396:*:*:*:*:*",
        "Own.A:*:*:2147483647:*:*:*:*:*",
        "Own.A:*:*:*:*:*:*:4294967295:*",
        "Own.A::*::::::",
    ] {
        assert_eq!(outcome(line), LineOutcome::Compiled, "{line}");
    }
    for line in [
        "Own.A:4294967294:*:*:*:*:*:*:*",
        "Own.A:3:*:*:*:*:*:*:*",
        "Own.A:*:*:2147483648:*:*:*:*:*",
        "Own.A:*:*:*:4294967295:*:*:*:*",
    ] {
        assert_eq!(outcome(line), LineOutcome::NeverReports, "{line}");
    }
}

#[test]
fn a_check_ends_at_the_first_character_that_is_no_digit_and_keeps_its_low_32_bits() {
    for check in [
        "",
        "zz",
        "0a",
        "ABCDEF01",
        "1020304x",
        "aa01020304",
        "fffffffe",
    ] {
        let line = format!("Own.A:*:*:*:*:{check}:*:*:*");
        assert_eq!(outcome(&line), LineOutcome::Compiled, "{line}");
    }
    for check in ["1", "123", "ffffffff", "12FFFFFFFF", "ffffffffzz"] {
        let line = format!("Own.A:*:*:*:*:{check}:*:*:*");
        assert_eq!(malformed(&line), MalformedArchiveEntryLine::Check, "{line}");
    }
}

#[test]
fn a_number_is_checked_before_the_name_and_the_name_before_the_expression() {
    assert_eq!(
        malformed(":*:a(b:*:x:123:*:*:*"),
        MalformedArchiveEntryLine::NotANumber(NumberField::CompressedSize)
    );
    assert_eq!(
        malformed(" (Clam):*:a(b:*:*:123:*:*:*"),
        MalformedArchiveEntryLine::EmptyName
    );
    assert!(matches!(
        malformed("Own.A:*:a(b:*:*:123:*:*:*"),
        MalformedArchiveEntryLine::EntryName(_)
    ));
}

#[test]
fn a_line_is_ignored_by_its_name_and_by_the_digest_of_its_name_alone() {
    for (file, line) in [
        ("own.zmd", "Own.A (Clam):*:*:*:*:123:*:*:*"),
        ("own.cdb", "Own.A (Clam):CL_TYPE_ZIP:*:*:*:*:*:*:*:*"),
    ] {
        for (ignored, expected) in [
            ("Own.A\n".to_owned(), true),
            (format!("Own.A:{}\n", digest("Own.A")), true),
            (format!("Own.A:{}\n", digest(line)), false),
        ] {
            let found = outcomes_beside(&[("a.ign2", &ignored), (file, line)]);
            assert_eq!(
                matches!(found.as_deref(), Ok([LineOutcome::Ignored])),
                expected,
                "{line} {ignored}"
            );
        }
    }
}

#[test]
fn a_line_of_more_than_8190_characters_is_refused() {
    let line = |length: usize| {
        let rest = ":*:*:*:*:*:*:*:*";
        format!("{}{rest}", "n".repeat(length - rest.len()))
    };
    assert_eq!(outcome(&line(8190)), LineOutcome::Compiled);
    assert_eq!(malformed(&line(8191)), MalformedArchiveEntryLine::TooLong);
}
