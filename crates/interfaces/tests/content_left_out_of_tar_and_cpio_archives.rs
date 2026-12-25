#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../acceptance/tests/builders/cpio_archive.rs"]
#[allow(dead_code)]
mod cpio_archive;
#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;
#[path = "../../../acceptance/src/tar_archive.rs"]
#[allow(dead_code)]
mod tar_archive;

use cpio_archive::{Variant, cpio_archive};
use debar_formats::{CPIO_ARCHIVES, FormatModule, TAR_ARCHIVES};
use debar_scan::{NotScannedRecords, ScanReport, Verdict};
use scans_by_one_module::{scanned_by, scanned_keeping};
use tar_archive::{Entry, tar_archive};

const BYTES_IN_USE: &str = "Content(\"bytes-in-use\")";
const DAMAGED: &str = "DamagedStructure";
const BLOCK: usize = 512;
const SIZE_AT: usize = 124;
const CHECKSUM_AT: usize = 148;

fn text(name: u32, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of file {name}\n").into_bytes())
        .take(length)
        .collect()
}

fn named(report: &ScanReport) -> Vec<String> {
    let mut names: Vec<_> = report
        .not_scanned
        .iter()
        .map(|left| format!("{:?}", left.what))
        .chain(
            report
                .limits
                .iter()
                .map(|event| format!("{:?}", event.limit)),
        )
        .collect();
    names.dedup();
    names
}

fn named_in_tar(archive: &[u8]) -> Vec<String> {
    named(&scanned_by(&TAR_ARCHIVES, archive, None))
}

fn named_in_cpio(archive: &[u8]) -> Vec<String> {
    named(&scanned_by(&CPIO_ARCHIVES, archive, None))
}

fn is_clean_where_nothing_is_recorded(module: &dyn FormatModule, archive: &[u8]) {
    let report = scanned_keeping(NotScannedRecords::Dropped, module, archive, None);
    assert_eq!(report.verdict, Verdict::NothingFound);
    assert_eq!(named(&report), Vec::<String>::new());
}

fn between_two_files(entry: Entry) -> Vec<u8> {
    tar_archive(&[
        Entry::file("a", &text(0, 900)),
        entry,
        Entry::file("b", &text(1, 700)),
    ])
}

fn extended_record(name: &str, value: &[u8]) -> Vec<u8> {
    let rest = [b" ", name.as_bytes(), b"=", value, b"\n"].concat();
    let length = (rest.len()..rest.len() + 10)
        .find(|length| length.to_string().len() + rest.len() == *length)
        .unwrap();
    [length.to_string().as_bytes(), &rest].concat()
}

fn with_size_field(header_at: usize, field: &[u8; 12], archive: &[u8]) -> Vec<u8> {
    let mut archive = archive.to_vec();
    let header = &mut archive[header_at..header_at + BLOCK];
    header[SIZE_AT..SIZE_AT + field.len()].copy_from_slice(field);
    header[CHECKSUM_AT..CHECKSUM_AT + 8].copy_from_slice(b"        ");
    let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    header[CHECKSUM_AT..CHECKSUM_AT + 8].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    archive
}

#[test]
fn metadata_of_a_tar_is_its_own_only_where_it_reads_as_what_its_type_holds() {
    let long_name = [text(0, 0), b"a folder/".repeat(40), b"name.txt\0".to_vec()].concat();
    let longest_name = [b"n".repeat(255), b"/".to_vec()].concat().repeat(16)[..4095].to_vec();
    let records = [
        extended_record("path", b"a folder/of/a long name"),
        extended_record("SCHILY.xattr.user.value", b"any\0bytes\nat all"),
    ]
    .concat();
    let record_of =
        |value: usize| extended_record("LIBARCHIVE.xattr.user.v", &b"QUJD".repeat(value / 4));
    let cut = |bytes: &[u8]| bytes[..bytes.len() - 1].to_vec();
    for (types, contents, is_named) in [
        ("KL", long_name.clone(), false),
        ("KL", cut(&long_name), false),
        ("KL", longest_name.clone(), false),
        ("KL", [longest_name.as_slice(), b"\0"].concat(), false),
        ("KL", [b"/", longest_name.as_slice()].concat(), true),
        ("KL", [b"n".repeat(255).as_slice(), b"m"].concat(), true),
        ("KL", text(3, 300), true),
        ("KL", [long_name.as_slice(), b"more\0"].concat(), true),
        ("xX", records.clone(), false),
        ("g", records.clone(), true),
        ("xX", record_of(88 * 1024), false),
        ("gxX", record_of(100 * 1024), true),
        ("gxX", text(3, 300), true),
        ("gxX", cut(&records), true),
        ("gxX", [cut(&records).as_slice(), b"."].concat(), true),
        ("gxX", [records.as_slice(), b"3"].concat(), true),
        ("gxX", [records.as_slice(), b"2 \n"].concat(), true),
        ("gxX", [records.as_slice(), &text(3, 40)].concat(), true),
        ("NAEI", text(3, 300), true),
        ("NAEI", b"name".to_vec(), true),
    ] {
        for of_type in types.bytes() {
            let name = if b"KL".contains(&of_type) {
                "././@LongLink"
            } else {
                "metadata"
            };
            let archive = between_two_files(Entry::of_type(name, of_type, &contents));
            let expected: &[&str] = if is_named { &[DAMAGED] } else { &[] };
            assert_eq!(
                named_in_tar(&archive),
                expected,
                "{} {}",
                char::from(of_type),
                contents.len()
            );
            is_clean_where_nothing_is_recorded(&TAR_ARCHIVES, &archive);
        }
    }
}

#[test]
fn an_entry_of_a_tar_that_holds_no_data_is_no_loss_whatever_size_it_declares() {
    for of_type in b"123456V" {
        let entry = Entry::of_type("link", *of_type, b"").declaring(5_000);
        let archive = between_two_files(entry);
        let expected: &[&str] = if b"15".contains(of_type) {
            &[]
        } else {
            &[DAMAGED]
        };
        assert_eq!(named_in_tar(&archive), expected, "{of_type}");
    }
    for of_type in b"123456V" {
        let entry = Entry::of_type("link", *of_type, &text(4, 300));
        let archive = between_two_files(entry);
        assert_eq!(named_in_tar(&archive), [DAMAGED], "{of_type}");
    }
}

#[test]
fn a_tar_size_the_format_does_not_write_or_the_walk_reads_otherwise_is_named() {
    let archive = tar_archive(&[
        Entry::file("a", &text(0, 900)),
        Entry::file("b", &text(1, 700)),
    ]);
    for (field, is_named) in [
        (b"00000001604\0", false),
        (b"00000001604 ", false),
        (b"       1604 ", false),
        (b"       1604\0", false),
        (b"000000001604", false),
        (b"00000001604x", true),
        (b"00000001x04\0", true),
        (b"\x80\0\0\0\0\0\0\0\0\0\x03\x84", true),
        (b"\0\0\0\0\0\0\0\0\0\0\0\0", true),
        (b"        1604", false),
        (b"-0000001604\0", true),
        (b"40000001604\0", true),
    ] {
        let changed = with_size_field(0, field, &archive);
        let named = named_in_tar(&changed);
        assert_eq!(!named.is_empty(), is_named, "{field:?} {named:?}");
        is_clean_or_damaged_where_nothing_is_recorded(&changed);
    }
}

fn is_clean_or_damaged_where_nothing_is_recorded(archive: &[u8]) {
    let report = scanned_keeping(NotScannedRecords::Dropped, &TAR_ARCHIVES, archive, None);
    assert!(
        named(&report).iter().all(|limit| limit == DAMAGED),
        "{:?}",
        named(&report)
    );
}

#[test]
fn a_file_too_short_for_a_header_is_named_only_where_it_shows_the_mark_of_one() {
    let settings = b"[aliases]\ntest = pytest\n".repeat(30);
    for length in [10, 22, 257, 262, BLOCK - 1] {
        assert_eq!(
            named_in_tar(&settings[..length]),
            Vec::<String>::new(),
            "{length}"
        );
        is_clean_where_nothing_is_recorded(&TAR_ARCHIVES, &settings[..length]);
    }
    assert_eq!(named_in_tar(&settings[..BLOCK])[0], DAMAGED);

    let archive = tar_archive(&[Entry::file("a", &text(1, 900))]);
    for length in [262, 263, BLOCK - 1] {
        assert_eq!(named_in_tar(&archive[..length]), [DAMAGED], "{length}");
    }
}

#[test]
fn a_tar_cut_short_is_named_wherever_it_is_cut() {
    let archive = tar_archive(&[
        Entry::file("a", &text(0, 900)),
        Entry::file("b", &text(1, 700)),
    ]);
    let second_header = BLOCK + 2 * BLOCK;
    let last_data = second_header + BLOCK + 700;
    for kept in BLOCK..last_data {
        let every_byte_of_the_first_file_is_there = BLOCK + 900..=second_header;
        let named = named_in_tar(&archive[..kept]);
        assert_eq!(
            named.is_empty(),
            every_byte_of_the_first_file_is_there.contains(&kept),
            "{kept}"
        );
    }
    assert_eq!(named_in_tar(&archive[..last_data]), Vec::<String>::new());
    is_clean_where_nothing_is_recorded(&TAR_ARCHIVES, &archive[..second_header - 700]);
    is_clean_where_nothing_is_recorded(&TAR_ARCHIVES, &archive[..second_header + 7]);
}

#[test]
fn what_follows_the_end_of_an_archive_is_no_loss_and_changes_nothing_that_is_not_recorded() {
    let more = tar_archive(&[Entry::file("c", &text(2, 900))]);
    let archive = between_two_files(Entry::file("d", &text(3, 40)));
    for after in [more, text(4, 700), vec![0; 4 * BLOCK], b"x".to_vec()] {
        let followed = [archive.as_slice(), &after].concat();
        assert_eq!(named_in_tar(&followed), Vec::<String>::new());
        is_clean_where_nothing_is_recorded(&TAR_ARCHIVES, &followed);
    }
    for variant in Variant::ALL {
        let archive = cpio_archive(variant, &[cpio_archive::Entry::file("a", &text(0, 900))]);
        let more = cpio_archive(variant, &[cpio_archive::Entry::file("b", &text(1, 900))]);
        for after in [more, text(4, 700), vec![0; 4 * BLOCK], b"x".to_vec()] {
            let followed = [archive.as_slice(), &[0; BLOCK], &after].concat();
            assert_eq!(
                named_in_cpio(&followed),
                Vec::<String>::new(),
                "{variant:?}"
            );
            is_clean_where_nothing_is_recorded(&CPIO_ARCHIVES, &followed);
        }
    }
}

#[test]
fn a_cpio_name_longer_than_any_path_is_named() {
    for variant in Variant::ALL {
        for (name, is_named) in [(4_095, false), (4_096, true), (9_000, true)] {
            let archive = cpio_archive(
                variant,
                &[
                    cpio_archive::Entry::file(&"n".repeat(name), &text(0, 900)),
                    cpio_archive::Entry::file("b", &text(1, 900)),
                ],
            );
            let expected: &[&str] = if is_named { &[BYTES_IN_USE] } else { &[] };
            assert_eq!(named_in_cpio(&archive), expected, "{variant:?} {name}");
            is_clean_where_nothing_is_recorded(&CPIO_ARCHIVES, &archive);
        }
    }
}

#[test]
fn an_empty_metadata_entry_after_which_the_walk_passes_over_a_header_is_named() {
    for of_type in b"KLgxXNAEI" {
        let archive = between_two_files(Entry::of_type("metadata", *of_type, b""));
        assert_eq!(named_in_tar(&archive), [DAMAGED], "{of_type}");
    }
}
