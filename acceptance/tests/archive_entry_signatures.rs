#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "builders/rar_archive.rs"]
#[allow(dead_code)]
mod rar_archive;

use std::collections::BTreeSet;
use std::path::Path;

use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    comparison_report_objects, compile, detections, members_of_pinned_databases, official_image,
    pinned_databases, scratch_directory, write_file,
};
use flate2::Crc;
use rar_archive::{Entry, Format, rar_archive};

const CENTRAL_HEADER: [u8; 4] = *b"PK\x01\x02";
const CHECK_IN_LOCAL_HEADER: usize = 14;
const CHECK_IN_CENTRAL_HEADER: usize = 16;

fn names_found_by(
    directory: &Path,
    case: &str,
    database: &str,
    lines: &str,
    scanned: &[u8],
) -> Vec<String> {
    let databases = directory.join(case);
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join(database), lines.as_bytes()).unwrap();
    let compiled = compile(&databases, directory, case).unwrap();
    let file = directory.join(format!("{case}.scanned"));
    write_file(&file, scanned).unwrap();
    let found: BTreeSet<String> =
        comparison_report_objects(&compiled.image, &["--every-match"], &file, directory)
            .unwrap()
            .iter()
            .flat_map(detections)
            .collect();
    found.into_iter().collect()
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum()
}

#[test]
fn an_original_and_a_compressed_size_are_each_compared_with_their_own_size_of_the_entry() {
    let directory = scratch_directory("archive-entry-two-sizes").unwrap();
    let contents = [b'a'; 100];
    let zip = zip_archive(&[Member::deflated("a.txt", &contents)]);
    let zip_packed = Member::deflated("a.txt", &contents).stored_data().len();
    let entry = [Entry::file("a.txt", &contents).packed_as(vec![0; 7])];
    for (case, database, archive, packed) in [
        ("zip", "own.zmd", zip, zip_packed),
        ("rar4", "own.rmd", rar_archive(Format::Rar4, &entry), 7),
        ("rar5", "own.rmd", rar_archive(Format::Rar5, &entry), 7),
    ] {
        assert_ne!(packed, contents.len(), "{case}");
        let lines =
            format!("Own.InOrder:*:*:100:{packed}:*:*:*:*\nOwn.Turned:*:*:{packed}:100:*:*:*:*\n");
        assert_eq!(
            names_found_by(&directory, case, database, &lines, &archive),
            ["Own.InOrder.UNOFFICIAL"],
            "{case}"
        );
    }
}

#[test]
fn the_check_a_zip_entry_states_is_read_from_its_local_header_and_from_the_directory() {
    let directory = scratch_directory("archive-entry-zip-checks").unwrap();
    let contents = b"one entry";
    let archive = zip_archive(&[Member::stored("a.txt", contents)]);
    let central = archive
        .windows(CENTRAL_HEADER.len())
        .position(|window| window == CENTRAL_HEADER)
        .unwrap();
    let lines = format!("Own.Check:*:*:*:*:{:08x}:*:*:*\n", crc32(contents));
    for (case, cleared_at) in [
        ("local-header-alone", central + CHECK_IN_CENTRAL_HEADER),
        ("directory-alone", CHECK_IN_LOCAL_HEADER),
    ] {
        let mut archive = archive.clone();
        archive[cleared_at..cleared_at + 4].fill(0);
        assert_eq!(
            names_found_by(&directory, case, "own.zmd", &lines, &archive),
            ["Own.Check.UNOFFICIAL"],
            "{case}"
        );
    }
}

#[test]
fn a_position_of_4294967295_and_a_check_of_zero_hold_for_any_entry() {
    let directory = scratch_directory("archive-entry-values-standing-for-any").unwrap();
    let archive = zip_archive(&[
        Member::stored("full", b"contents"),
        Member::stored("empty", b""),
    ]);
    let lines = "\
Own.AnyPosition:*:^full:*:*:*:*:4294967295:*
Own.ZeroCheck:*:^full:*:*:00:*:*:*
Own.EntryOfCheckZero:*:^empty:*:*:*:*:*:*
";
    assert_eq!(
        names_found_by(&directory, "zip", "own.zmd", lines, &archive),
        [
            "Own.AnyPosition.UNOFFICIAL",
            "Own.EntryOfCheckZero.UNOFFICIAL",
            "Own.ZeroCheck.UNOFFICIAL",
        ]
    );
}

fn literal_entry_name(expression: &str) -> Option<String> {
    let name = expression
        .trim_start_matches('^')
        .trim_end_matches('$')
        .replace("\\.", ".");
    name.chars()
        .all(|character| character.is_ascii_alphanumeric() || "_ .-".contains(character))
        .then_some(name)
}

#[test]
fn a_container_signature_of_an_official_database_keeps_its_name() {
    let members = members_of_pinned_databases(&pinned_databases().unwrap()).unwrap();
    let (signature, entry) = members
        .iter()
        .filter(|member| {
            Path::new(&member.member)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("cdb"))
        })
        .flat_map(|member| std::str::from_utf8(&member.contents).unwrap().lines())
        .find_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            match fields.as_slice() {
                [
                    signature,
                    "CL_TYPE_ZIP",
                    "*",
                    expression,
                    "*",
                    "*",
                    "*",
                    "*",
                    "*",
                    "",
                ] if *expression != "*" => Some((*signature, literal_entry_name(expression)?)),
                _ => None,
            }
        })
        .unwrap();
    let directory = scratch_directory("official-container-signature-name").unwrap();
    let file = directory.join("official.zip");
    write_file(&file, &zip_archive(&[Member::stored(&entry, b"contents")])).unwrap();
    let image = official_image().unwrap().image;

    let found: Vec<String> =
        comparison_report_objects(&image, &["--every-match"], &file, &directory)
            .unwrap()
            .iter()
            .flat_map(detections)
            .collect();

    assert!(found.iter().any(|name| name == signature), "{found:?}");
}
