#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/cpio_archive.rs"]
mod cpio_archive;

use std::path::Path;

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, release_binaries,
    scratch_directory, write_file,
};
use cpio_archive::{Entry, Variant, cpio_archive};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:303730373031:CPIO-NEWC:CL_TYPE_ANY:CL_TYPE_CPIO_NEWC
0:0:303730373032:CPIO-CRC:CL_TYPE_ANY:CL_TYPE_CPIO_CRC
0:0:303730373037:CPIO-ODC:CL_TYPE_ANY:CL_TYPE_CPIO_ODC
0:0:71c7:CPIO-OLD-BIG-ENDIAN:CL_TYPE_ANY:CL_TYPE_CPIO_OLD
0:0:c771:CPIO-OLD-LITTLE-ENDIAN:CL_TYPE_ANY:CL_TYPE_CPIO_OLD
";
const BODIES: &str = "\
Test.Member:0:*:4d454d424552424f4459
Test.Inner:0:*:494e4e4552424f445954455854
";
const MARKED_AT_ITS_START: &str = "\
Test.StartsOne:0:0:4f4e455354415254
Test.StartsTwo:0:0:54574f5354415254
";
const MAX_SCAN_SIZE: &str = "Heuristics.Limits.Exceeded.MaxScanSize";
const SYMBOLIC_LINK: u32 = 0o120_777;

fn databases(
    test: &str,
    container_signatures: &str,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let mut files = vec![
        ("types.ftm", FILE_TYPES),
        ("local.ndb", BODIES),
        ("starts.ndb", MARKED_AT_ITS_START),
    ];
    if !container_signatures.is_empty() {
        files.push(("local.cdb", container_signatures));
    }
    for (name, contents) in files {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn objects(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(image, &all, &input, directory).unwrap()
}

fn native_scan(
    directory: &Path,
    image: &Path,
    contents: &[u8],
) -> (Vec<String>, Vec<String>, Value) {
    let input = directory.join("scanned");
    write_file(&input, contents).unwrap();
    let output = std::process::Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .arg("--matching.every-match=true")
        .arg(&input)
        .output()
        .unwrap();
    let native: Value = serde_json::from_slice(&output.stdout).unwrap();
    let texts = |list: &str, keys: &[&str]| -> Vec<String> {
        native[list]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                keys.iter()
                    .find_map(|key| entry[*key].as_str())
                    .unwrap()
                    .to_owned()
            })
            .collect()
    };
    let mut found = texts("detections", &["signature", "name"]);
    found.sort();
    found.dedup();
    let named = texts("findings", &["limit", "what"]);
    (found, named, native["verdict"].clone())
}

fn text_holding(body: &[u8], tag: &str, repeated: usize) -> Vec<u8> {
    let mut text = Vec::new();
    for line in 0..repeated {
        text.extend_from_slice(format!("line {line} of {tag}, words and words\n").as_bytes());
    }
    text.extend_from_slice(body);
    text.push(b'\n');
    text
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn members(found: &[Value]) -> Vec<&Value> {
    found
        .iter()
        .filter(|object| object["parent"] == found[0]["id"])
        .collect()
}

fn hashes(objects: &[&Value]) -> Vec<String> {
    objects
        .iter()
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect()
}

fn distinct(object: &Value) -> Vec<String> {
    let mut names = detections(object);
    names.dedup();
    names
}

fn multiple_of_four(mut text: Vec<u8>) -> Vec<u8> {
    while !text.len().is_multiple_of(4) {
        text.push(b' ');
    }
    text
}

#[test]
fn a_cpios_entries_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "A CPIO's Entries Are Scanned As Objects Of Their Own";
    let first = text_holding(b"MEMBERBODY", "the first entry, odd in length", 7);
    let linked = text_holding(b"nothing", "the data of a symbolic link", 6);
    let last = text_holding(b"INNERBODYTEXT", "the last entry", 9);
    for variant in Variant::ALL {
        let (directory, compiled) = databases("cpio-entries", "");
        let archive = cpio_archive(
            variant,
            &[
                Entry::file("first.txt", &first),
                Entry::directory("folder"),
                Entry::file("tiny.txt", b"12345"),
                Entry::file("link", &linked).with_mode(SYMBOLIC_LINK),
                Entry::file("last.txt", &last),
            ],
        );

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(found[0]["type"], variant.type_name(), "{REQUIREMENT}");
        let files = members(&found);
        let expected = if variant.scans_only_regular_files() {
            vec![sha256(&first), sha256(&last)]
        } else {
            vec![sha256(&first), sha256(&linked), sha256(&last)]
        };
        assert_eq!(hashes(&files), expected, "{REQUIREMENT} {variant:?}");
        for file in &files {
            assert_eq!(file["depth"], 1, "{REQUIREMENT} {variant:?}");
        }
        assert_eq!(
            distinct(files[0]),
            ["Test.Member.UNOFFICIAL"],
            "{REQUIREMENT} {variant:?}"
        );
        assert_eq!(
            distinct(files[files.len() - 1]),
            ["Test.Inner.UNOFFICIAL"],
            "{REQUIREMENT} {variant:?}"
        );
    }
}

#[test]
fn an_old_binary_cpio_reads_each_header_in_the_byte_order_of_its_own_magic() {
    const REQUIREMENT: &str = "A CPIO's Entries Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("cpio-mixed-byte-orders", "");
    let little = text_holding(b"MEMBERBODY", "an entry in little-endian order", 8);
    let big = text_holding(b"INNERBODYTEXT", "an entry in big-endian order", 8);
    let archive = [
        Entry::file("little.txt", &little).record(Variant::OldBinaryLittleEndian),
        Entry::file("big.txt", &big).record(Variant::OldBinaryBigEndian),
        Entry::trailer().record(Variant::OldBinaryLittleEndian),
    ]
    .concat();

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(found[0]["type"], "CL_TYPE_CPIO_OLD", "{REQUIREMENT}");
    assert_eq!(
        hashes(&members(&found)),
        [sha256(&little), sha256(&big)],
        "{REQUIREMENT}"
    );
}

#[test]
fn each_cpio_entry_is_tested_against_container_signatures_by_its_name_size_and_position() {
    const REQUIREMENT: &str =
        "Each CPIO Entry Is Tested Against Container Signatures By Its Name, Size And Position";
    let evil = b"seventeen bytes!\n";
    let size = evil.len();
    let nameless = text_holding(b"nothing", "an entry with no name", 3);
    let linked = text_holding(b"nothing", "a link that is never scanned in old binary", 3);
    for variant in Variant::ALL {
        let container = variant.type_name();
        let archive = cpio_archive(
            variant,
            &[
                Entry::file("readme.txt", b"a readme to come first\n"),
                Entry::directory("dir/"),
                Entry::file("dir/evil.exe", evil),
                Entry::file("dirty%name", b"an entry with a name to clean\n"),
                Entry::file("", &nameless).without_a_name(),
                Entry::file("link", &linked).with_mode(SYMBOLIC_LINK),
                Entry::file(&"n".repeat(600), b"an entry with a very long name\n"),
                Entry::file("tiny", b"12345"),
            ],
        );
        let signatures = format!(
            "\
Test.Entry:{container}:{length}:^dir/evil\\.exe$:{size}:{size}:0:3:*:
Test.Cleaned:{container}:*:^dirty_name$:30:30:0:4:*:
Test.Nameless:{container}:*:^dirty_name$:{nameless_size}:{nameless_size}:0:5:*:
Test.Link:{container}:*:^link$:{linked_size}:{linked_size}:*:6:*:
Test.Long:{container}:*:^(n{{255}}){{2}}n{{2}}$:*:*:0:7:*:
Test.Tiny:{container}:*:^tiny$:5:5:0:8:*:
Test.AsZip:CL_TYPE_ZIP:*:evil:*:*:*:*:*:
",
            length = archive.len(),
            nameless_size = nameless.len(),
            linked_size = linked.len(),
        );
        let (directory, compiled) = databases("cpio-container-signatures", &signatures);

        let found = objects(&directory, &compiled.image, &archive, &[]);

        let mut names = distinct(&found[0]);
        names.sort();
        assert_eq!(
            names,
            [
                "Test.Cleaned.UNOFFICIAL",
                "Test.Entry.UNOFFICIAL",
                "Test.Link.UNOFFICIAL",
                "Test.Long.UNOFFICIAL",
                "Test.Nameless.UNOFFICIAL",
                "Test.Tiny.UNOFFICIAL"
            ],
            "{REQUIREMENT} {variant:?}"
        );
    }
}

#[test]
fn a_cpio_is_read_past_its_trailer_until_a_header_of_zeros() {
    const REQUIREMENT: &str = "A CPIO Is Read Past Its Trailer Until A Header Of Zeros";
    let before = text_holding(b"MEMBERBODY", "the entry before the trailer", 6);
    let after = text_holding(b"INNERBODYTEXT", "the entry after the trailer", 6);
    let never = text_holding(b"nothing", "an entry after a header of zeros", 6);
    for variant in Variant::ALL {
        let signatures = format!(
            "Test.AfterTrailer:{}:*:^after\\.txt$:*:*:0:3:*:\n",
            variant.type_name()
        );
        let (directory, compiled) = databases("cpio-past-trailer", &signatures);
        let mut archive = cpio_archive(variant, &[Entry::file("before.txt", &before)]);
        archive.extend(Entry::file("after.txt", &after).record(variant));
        archive.extend(Entry::trailer().record(variant));
        archive.resize(archive.len() + variant.header_bytes(), 0);
        archive.extend(Entry::file("never.txt", &never).record(variant));

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&before), sha256(&after)],
            "{REQUIREMENT} {variant:?}"
        );
        assert!(
            distinct(&found[0]).contains(&"Test.AfterTrailer.UNOFFICIAL".to_owned()),
            "{REQUIREMENT} {variant:?}"
        );
    }
}

#[test]
fn a_cpio_ends_at_a_header_it_cannot_read() {
    const REQUIREMENT: &str = "A CPIO Ends At A Header It Cannot Read";
    let first = text_holding(b"nothing", "the entry before the damage", 6);
    let never = text_holding(b"nothing", "an entry after the damage", 6);
    for variant in Variant::ALL {
        let signatures = format!(
            "Test.Next:{container}:*:^next\\.txt$:*:*:0:*:*:\nTest.Capped:{container}:*:^n+$:*:*:0:*:*:\n",
            container = variant.type_name()
        );
        let (directory, compiled) = databases("cpio-unreadable-header", &signatures);
        let before = Entry::file("first.txt", &first).record(variant);
        let after = Entry::file("never.txt", &never).record(variant);
        let mut damaged: Vec<Vec<u8>> = vec![
            [vec![b'x'; 200], after.clone()].concat(),
            after[..variant.header_bytes() + 3].to_vec(),
            after[..variant.header_bytes() + 8].to_vec(),
        ];
        if let Some((at, width)) = match variant {
            Variant::Odc => Some((59, 6)),
            Variant::Newc | Variant::Crc => Some((94, 8)),
            Variant::OldBinaryLittleEndian | Variant::OldBinaryBigEndian => None,
        } {
            let mut unreadable = after.clone();
            unreadable[at..at + width].fill(b'z');
            damaged.push(unreadable);
        }
        let another = match variant {
            Variant::Newc => Variant::Crc,
            Variant::Crc | Variant::Odc => Variant::Newc,
            Variant::OldBinaryLittleEndian | Variant::OldBinaryBigEndian => Variant::Odc,
        };
        damaged.push(Entry::file("never.txt", &never).record(another));
        for tail in damaged {
            let archive = [before.clone(), tail].concat();

            let found = objects(&directory, &compiled.image, &archive, &[]);

            assert_eq!(
                hashes(&members(&found)),
                [sha256(&first)],
                "{REQUIREMENT} {variant:?}"
            );
            assert_eq!(found[0]["verdict"], "nothing_found", "{REQUIREMENT}");
            assert_eq!(
                found[0]["limits"],
                serde_json::json!(["damaged-structure"]),
                "{REQUIREMENT} {variant:?}"
            );
        }

        let mut starting_with_zero = after.clone();
        starting_with_zero[0] = 0;
        let archive = [
            before.clone(),
            Entry::trailer().record(variant),
            starting_with_zero,
            Entry::file("next.txt", &never).record(variant),
        ]
        .concat();

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&first)],
            "{REQUIREMENT} {variant:?}"
        );
        assert_eq!(
            found[0]["limits"],
            serde_json::json!(["damaged-structure"]),
            "{REQUIREMENT} {variant:?}"
        );
        assert!(
            !distinct(&found[0]).contains(&"Test.Next.UNOFFICIAL".to_owned()),
            "{REQUIREMENT} {variant:?}"
        );

        let capped = Entry::file(&"n".repeat(519), &never)
            .declaring_a_name_of(600)
            .record(variant);
        let archive = [
            before.clone(),
            capped[..variant.header_bytes() + 520].to_vec(),
        ]
        .concat();

        let found = objects(&directory, &compiled.image, &archive, &[]);

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&first)],
            "{REQUIREMENT} {variant:?}"
        );
        assert_eq!(
            found[0]["limits"],
            serde_json::json!(["damaged-structure"]),
            "{REQUIREMENT} {variant:?}"
        );
        assert!(
            distinct(&found[0]).contains(&"Test.Capped.UNOFFICIAL".to_owned()),
            "{REQUIREMENT} {variant:?}"
        );
    }
}

#[test]
fn a_cpio_entry_cut_short_by_the_end_of_the_archive_is_scanned_as_far_as_it_goes() {
    const REQUIREMENT: &str =
        "A CPIO Entry Cut Short By The End Of The Archive Is Scanned As Far As It Goes";
    let held = multiple_of_four(text_holding(
        b"MEMBERBODY",
        "an entry the archive cuts short",
        10,
    ));
    let declared = held.len() + 5_000;
    for variant in Variant::ALL {
        let signatures = format!(
            "Test.Declared:{}:*:^cut\\.txt$:{declared}:{declared}:0:*:*:\n",
            variant.type_name()
        );
        let (directory, compiled) = databases("cpio-cut-short", &signatures);
        let archive = Entry::file("cut.txt", &held)
            .declaring(declared)
            .record(variant);

        let found = objects(&directory, &compiled.image, &archive, &[]);

        let file = members(&found);
        assert_eq!(hashes(&file), [sha256(&held)], "{REQUIREMENT} {variant:?}");
        assert_eq!(
            distinct(file[0]),
            ["Test.Member.UNOFFICIAL"],
            "{REQUIREMENT} {variant:?}"
        );
        assert!(
            distinct(&found[0]).contains(&"Test.Declared.UNOFFICIAL".to_owned()),
            "{REQUIREMENT} {variant:?}"
        );
        assert_eq!(
            found[0]["limits"],
            serde_json::json!(["damaged-structure"]),
            "{REQUIREMENT} {variant:?}"
        );

        let at_the_end = Entry::file("cut.txt", b"")
            .declaring(declared)
            .record(variant);
        let found = objects(&directory, &compiled.image, &at_the_end, &[]);

        assert!(members(&found).is_empty(), "{REQUIREMENT} {variant:?}");
        assert!(
            distinct(&found[0]).contains(&"Test.Declared.UNOFFICIAL".to_owned()),
            "{REQUIREMENT} {variant:?}"
        );
        assert_eq!(
            found[0]["limits"],
            serde_json::json!(["damaged-structure"]),
            "{REQUIREMENT} {variant:?}"
        );
    }
}

#[test]
fn a_cpio_ends_at_the_first_entry_a_scan_limit_refuses() {
    const REQUIREMENT: &str = "A CPIO Ends At The First Entry A Scan Limit Refuses";
    let first = text_holding(b"MEMBERBODY", "the entry that fits", 40);
    let second = text_holding(b"INNERBODYTEXT", "the entry that does not", 40);
    let third = text_holding(b"nothing", "the entry after it", 3);
    for variant in Variant::ALL {
        let container = variant.type_name();
        let signatures = format!(
            "Test.Second:{container}:*:^second\\.txt$:*:*:0:*:*:\nTest.Third:{container}:*:^third\\.txt$:*:*:0:*:*:\n"
        );
        let (directory, compiled) = databases("cpio-scan-limit", &signatures);
        let archive = cpio_archive(
            variant,
            &[
                Entry::file("first.txt", &first),
                Entry::file("second.txt", &second),
                Entry::file("third.txt", &third),
            ],
        );
        let allowed = (archive.len() + first.len() + 100).to_string();

        let found = objects(
            &directory,
            &compiled.image,
            &archive,
            &["--max-scan-size", &allowed, "--alert-exceeds-max"],
        );

        assert_eq!(
            hashes(&members(&found)),
            [sha256(&first)],
            "{REQUIREMENT} {variant:?}"
        );
        assert!(
            found
                .iter()
                .any(|object| detections(object).contains(&MAX_SCAN_SIZE.to_owned())),
            "{REQUIREMENT} {variant:?}"
        );
        let tested = distinct(&found[0]);
        assert!(
            tested.contains(&"Test.Second.UNOFFICIAL".to_owned()),
            "{REQUIREMENT} {variant:?}"
        );
        assert!(
            !tested.contains(&"Test.Third.UNOFFICIAL".to_owned()),
            "{REQUIREMENT} {variant:?}"
        );
    }
}

#[test]
fn what_follows_a_cpios_end_is_scanned_as_extra_content() {
    const REQUIREMENT: &str = "What Follows A CPIO's End Is Scanned As Extra Content";
    let marked = |mark: &str| {
        let mut contents = mark.as_bytes().to_vec();
        contents.extend(text_holding(b"words", "an entry", 20));
        multiple_of_four(contents)
    };
    let one = "Test.StartsOne.UNOFFICIAL";
    let two = "Test.StartsTwo.UNOFFICIAL";
    let (directory, compiled) = databases("cpio-after-its-end", "");
    for variant in Variant::ALL {
        let mut ended = cpio_archive(variant, &[Entry::file("a", &marked("words"))]);
        ended.resize(ended.len().next_multiple_of(512) + 512, 0);
        let too_large = Entry::file("x", b"").declaring(50_000_000).record(variant);
        let appended = cpio_archive(
            variant,
            &[
                Entry::file("one", &marked("ONESTART")),
                Entry::file("two", &marked("TWOSTART")),
            ],
        );
        let mut cut_in_its_data = Entry::file("two", &marked("TWOSTART")).record(variant);
        cut_in_its_data.truncate(cut_in_its_data.len() - 100);
        for (what, contents, found) in [
            (
                "an archive",
                [ended.as_slice(), &appended].concat(),
                &[one, two][..],
            ),
            (
                "an archive further on",
                [ended.as_slice(), b"not a header", &appended].concat(),
                &[one, two],
            ),
            (
                "an archive whose header lies over the end of a piece read",
                [ended.as_slice(), &b"x".repeat(64 * 1024 - 20), &appended].concat(),
                &[one, two],
            ),
            (
                "an archive after a header that declares more than is there",
                [ended.as_slice(), b"rubbish", &too_large, &appended].concat(),
                &[one, two],
            ),
            (
                "no archive",
                [ended.as_slice(), &marked("ONESTART")].concat(),
                &[one],
            ),
            (
                "an archive whose last entry the end cuts",
                [
                    ended.as_slice(),
                    &Entry::file("one", &marked("ONESTART")).record(variant),
                    &cut_in_its_data,
                ]
                .concat(),
                &[one, two],
            ),
            (
                "an archive further on whose last entry the end cuts",
                [
                    ended.as_slice(),
                    b"rubbish!",
                    &Entry::file("one", &marked("ONESTART")).record(variant),
                    &cut_in_its_data,
                ]
                .concat(),
                &[one, two],
            ),
            (
                "an archive whose last header the end cuts",
                [
                    ended.as_slice(),
                    &Entry::file("one", &marked("ONESTART")).record(variant),
                    &cut_in_its_data[..20],
                ]
                .concat(),
                &[one],
            ),
            ("zeros", [ended.as_slice(), &[0; 4_096]].concat(), &[]),
        ] {
            let native = native_scan(&directory, &compiled.image, &contents);
            assert_eq!(native.0, found, "{REQUIREMENT}: {variant:?} {what}");
            assert_eq!(
                native.1,
                Vec::<String>::new(),
                "{REQUIREMENT}: {variant:?} {what}"
            );
            let reported = objects(&directory, &compiled.image, &contents, &[]);
            assert_eq!(
                members(&reported).len(),
                1,
                "{REQUIREMENT}: {variant:?} {what}"
            );
        }
    }
}

#[test]
fn a_cpio_holding_data_no_entry_was_read_from_is_incomplete_naming_it() {
    const REQUIREMENT: &str = "A CPIO Holding Data No Entry Was Read From Is Incomplete, Naming It";
    const FIFO: u32 = 0o010_644;
    let contents = text_holding(b"words", "an entry", 20);
    let (directory, compiled) = databases("cpio-data-left-out", "");
    for variant in Variant::ALL {
        let longest_path = "a folder/".repeat(455);
        assert_eq!(longest_path.len(), 4_095);
        for (what, archive, named) in [
            (
                "an intact archive",
                cpio_archive(
                    variant,
                    &[
                        Entry::file(&longest_path, &contents),
                        Entry::file("fifo", &contents).with_mode(FIFO),
                    ],
                ),
                None,
            ),
            (
                "a name longer than any path",
                cpio_archive(
                    variant,
                    &[Entry::file(&format!("{longest_path}n"), &contents)],
                ),
                Some("bytes-in-use"),
            ),
            (
                "a name that ends before its size does",
                cpio_archive(variant, &[Entry::file("a\0and more", &contents)]),
                Some("bytes-in-use"),
            ),
            (
                "a name with zeros after it",
                cpio_archive(variant, &[Entry::file("a\0\0\0\0", &contents)]),
                None,
            ),
            (
                "no trailer",
                Entry::file("a", &contents).record(variant),
                None,
            ),
        ] {
            let (found, every, verdict) = native_scan(&directory, &compiled.image, &archive);
            assert_eq!(found, Vec::<String>::new(), "{REQUIREMENT}: {what}");
            assert_eq!(
                every.first().map(String::as_str),
                named,
                "{REQUIREMENT}: {variant:?} {what}"
            );
            let expected = if named.is_some() {
                "incomplete"
            } else {
                "clean"
            };
            assert_eq!(verdict, expected, "{REQUIREMENT}: {variant:?} {what}");
            let reported = objects(&directory, &compiled.image, &archive, &[]);
            assert!(
                reported[0]["limits"].as_array().is_none_or(Vec::is_empty),
                "{REQUIREMENT}: {variant:?} {what}"
            );
        }
    }
    let of_a_fifo = Entry::file("fifo", b"ONESTART and more words").with_mode(FIFO);
    for variant in [Variant::OldBinaryLittleEndian, Variant::OldBinaryBigEndian] {
        let archive = cpio_archive(variant, std::slice::from_ref(&of_a_fifo));
        let native = native_scan(&directory, &compiled.image, &archive);
        assert_eq!(native.0, ["Test.StartsOne.UNOFFICIAL"], "{REQUIREMENT}");
        let reported = objects(&directory, &compiled.image, &archive, &[]);
        assert!(members(&reported).is_empty(), "{REQUIREMENT}");
    }
}
