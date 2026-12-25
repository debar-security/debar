#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;

use acceptance::native_scan::{NativeScan, native_scan};
use acceptance::tar_archive::{Entry, tar_archive};
use acceptance::zip_archive::{Member, end_record, zip_archive};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex,
    scratch_directory, write_file,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:257:7573746172:TAR-POSIX:CL_TYPE_ANY:CL_TYPE_POSIX_TAR
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX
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
const BLOCK: usize = 512;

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

#[test]
fn a_tars_files_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "A TAR's Files Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("tar-files", "");
    let first = text_holding(b"MEMBERBODY", "the first file", 30);
    let unknown = text_holding(b"nothing", "an entry of an unknown type", 30);
    let last = text_holding(b"INNERBODYTEXT", "the last file", 30);
    let archive = tar_archive(&[
        Entry::file("first.txt", &first),
        Entry::of_type("folder/", b'5', b""),
        Entry::of_type("link", b'2', b""),
        Entry::of_type(
            "././@LongLink",
            b'L',
            b"a/very/long/name/for/the/next/file.txt\0",
        ),
        Entry::of_type("odd", b'Z', &unknown),
        Entry::file("a/very/long/name", &last),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(found[0]["type"], "CL_TYPE_POSIX_TAR", "{REQUIREMENT}");
    let files = members(&found);
    assert_eq!(
        hashes(&files),
        [sha256(&first), sha256(&unknown), sha256(&last)],
        "{REQUIREMENT}"
    );
    for file in &files {
        assert_eq!(file["depth"], 1, "{REQUIREMENT}");
    }
    assert_eq!(
        distinct(files[0]),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        distinct(files[2]),
        ["Test.Inner.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn each_tar_entry_is_tested_against_container_signatures_by_its_name_size_and_position() {
    const REQUIREMENT: &str =
        "Each TAR Entry Is Tested Against Container Signatures By Its Name, Size And Position";
    let evil = b"seventeen bytes!\n";
    let size = evil.len();
    let signatures = format!(
        "\
Test.Entry:CL_TYPE_POSIX_TAR:*:^dir/evil\\.exe$:{size}:{size}:0:2:*:
Test.FirstPosition:CL_TYPE_POSIX_TAR:*:evil:*:*:*:1:*:
Test.AnyContainer:*:*:^readme\\.txt$:23:23:*:1:*:
Test.AsZip:CL_TYPE_ZIP:*:evil:*:*:*:*:*:
"
    );
    let (directory, compiled) = databases("tar-container-signatures", &signatures);
    let archive = tar_archive(&[
        Entry::file("readme.txt", b"a readme to come first\n"),
        Entry::of_type("dir/", b'5', b""),
        Entry::file("dir/evil.exe", evil),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    let mut names = distinct(&found[0]);
    names.sort();
    assert_eq!(
        names,
        ["Test.AnyContainer.UNOFFICIAL", "Test.Entry.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_tar_header_whose_checksum_is_wrong_is_passed_over() {
    const REQUIREMENT: &str = "A TAR Header Whose Checksum Is Wrong Is Passed Over";
    let (directory, compiled) = databases("tar-wrong-checksum", "");
    let passed_over = text_holding(b"MEMBERBODY", "a file behind a wrong checksum", 5);
    let after = text_holding(b"INNERBODYTEXT", "the file after it", 5);
    assert!(passed_over.len() <= BLOCK);
    let archive = tar_archive(&[
        Entry::file("first.txt", b"the first file, read as usual\n"),
        Entry::file("wrong.txt", &passed_over).with_a_wrong_checksum(),
        Entry::file("after.txt", &after),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(
        hashes(&members(&found)),
        [sha256(b"the first file, read as usual\n"), sha256(&after)],
        "{REQUIREMENT}"
    );
    assert_eq!(
        found[0]["limits"],
        serde_json::json!(["damaged-structure"]),
        "{REQUIREMENT}: damaged-structure is named among the limits reached"
    );
    let whole = tar_archive(&[
        Entry::file("first.txt", b"the first file, read as usual\n"),
        Entry::file("after.txt", &after),
    ]);
    let found = objects(&directory, &compiled.image, &whole, &[]);
    assert_eq!(
        found[0]["limits"],
        serde_json::json!([]),
        "{REQUIREMENT}: a TAR whose checksums hold names no limit"
    );
}

#[test]
fn a_standard_tar_stops_at_a_header_without_its_magic() {
    const REQUIREMENT: &str = "A Standard TAR Stops At A Header Without Its Magic";
    let (directory, compiled) = databases("tar-without-magic", "");
    let first = text_holding(b"MEMBERBODY", "the file before", 5);
    let archive = tar_archive(&[
        Entry::file("first.txt", &first),
        Entry::file("second.txt", b"never reached as a file\n").without_magic(),
        Entry::file(
            "third.txt",
            &text_holding(b"INNERBODYTEXT", "never reached", 5),
        ),
    ]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(hashes(&members(&found)), [sha256(&first)], "{REQUIREMENT}");
}

#[test]
fn a_tar_file_cut_short_by_the_end_of_the_archive_is_scanned_with_zeros_after_it() {
    const REQUIREMENT: &str =
        "A TAR File Cut Short By The End Of The Archive Is Scanned With Zeros After It";
    let (directory, compiled) = databases("tar-cut-short", "");
    let held = text_holding(b"MEMBERBODY", "a file the archive cuts short", 10);
    let entry = Entry::file("cut.txt", &held).declaring(held.len() + 5_000);
    let archive = [entry.header(), held.clone()].concat();

    let found = objects(&directory, &compiled.image, &archive, &[]);

    let mut expected = held;
    expected.resize(expected.len() + BLOCK, 0);
    let file = members(&found);
    assert_eq!(hashes(&file), [sha256(&expected)], "{REQUIREMENT}");
    assert_eq!(
        distinct(file[0]),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_tar_file_over_a_size_limit_is_cut_to_the_whole_512_byte_blocks_within_it() {
    const REQUIREMENT: &str =
        "A TAR File Over A Size Limit Is Cut To The Whole 512-Byte Blocks Within It";
    let (directory, compiled) = databases("tar-over-limit", "");
    let mut large = text_holding(b"MEMBERBODY", "the start of a large file", 30);
    large.extend_from_slice(&text_holding(b"INNERBODYTEXT", "the rest of it", 800));
    let archive = tar_archive(&[Entry::file("large.txt", &large)]);
    let room = 45_000 - archive.len();
    let kept = room / BLOCK * BLOCK;

    let found = objects(
        &directory,
        &compiled.image,
        &archive,
        &["--max-scan-size", "45000", "--alert-exceeds-max"],
    );

    let file = members(&found);
    assert_eq!(hashes(&file), [sha256(&large[..kept])], "{REQUIREMENT}");
    assert_eq!(
        distinct(file[0]),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert!(
        detections(&found[0]).contains(&MAX_SCAN_SIZE.to_owned()),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_file_starting_with_a_tar_header_without_the_standard_magic_is_typed_as_an_old_tar() {
    const REQUIREMENT: &str =
        "A File Starting With A TAR Header Without The Standard Magic Is Typed As An Old TAR";
    let (directory, compiled) = databases("tar-old", "");
    let inside = text_holding(b"MEMBERBODY", "a file of an old archive", 5);
    let archive = tar_archive(&[Entry::file("old.txt", &inside).without_magic()]);

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(found[0]["type"], "CL_TYPE_OLD_TAR", "{REQUIREMENT}");
    assert_eq!(hashes(&members(&found)), [sha256(&inside)], "{REQUIREMENT}");
}

fn marked(mark: &str) -> Vec<u8> {
    [mark.as_bytes(), &text_holding(b"words", "a file", 20)].concat()
}

fn damaged_header_of(record: &[u8]) -> Vec<u8> {
    let mut damaged = record.to_vec();
    damaged[110] ^= 1;
    damaged
}

fn zip_written_to_a_pipe(name: &str, contents: &[u8]) -> Vec<u8> {
    const SIZES_FOLLOW_THE_DATA: u8 = 8;
    let member = Member::deflated(name, contents);
    let mut local = member.local_record();
    local[6] |= SIZES_FOLLOW_THE_DATA;
    let sizes = local[14..26].to_vec();
    local[14..26].fill(0);
    local.extend([b"PK\x07\x08".as_slice(), &sizes].concat());
    let mut central = member.central_record(0);
    central[8] |= SIZES_FOLLOW_THE_DATA;
    let ends = end_record(1, &central, u32::try_from(local.len()).unwrap());
    [local, central, ends].concat()
}

#[test]
fn what_follows_a_tars_end_is_scanned_as_extra_content() {
    const REQUIREMENT: &str = "What Follows A TAR's End Is Scanned As Extra Content";
    let (directory, compiled) = databases("tar-after-its-end", "");
    let first = Entry::file("a", &text_holding(b"words", "a file", 20)).record();
    let archive = [first.as_slice(), &[0; 2 * BLOCK]].concat();
    let appended = tar_archive(&[
        Entry::file("one", &marked("ONESTART")),
        Entry::file("two", &marked("TWOSTART")),
    ]);
    let rubbish = [b"not a header".as_slice(), &[0; BLOCK - 12]].concat();
    let nameless = [
        Entry::file("", &marked("ONESTART")).record(),
        Entry::file("two", &marked("TWOSTART")).record(),
    ]
    .concat();
    for (what, contents, found) in [
        (
            "an archive",
            [archive.as_slice(), &appended].concat(),
            &["Test.StartsOne.UNOFFICIAL", "Test.StartsTwo.UNOFFICIAL"][..],
        ),
        (
            "an archive whose first file is named as a program begins",
            [
                archive.as_slice(),
                &tar_archive(&[Entry::file("MZ", &marked("ONESTART"))]),
            ]
            .concat(),
            &["Test.StartsOne.UNOFFICIAL"],
        ),
        (
            "an archive further on",
            [archive.as_slice(), &rubbish, &appended].concat(),
            &["Test.StartsOne.UNOFFICIAL", "Test.StartsTwo.UNOFFICIAL"],
        ),
        (
            "no archive",
            [archive.as_slice(), &marked("ONESTART")].concat(),
            &["Test.StartsOne.UNOFFICIAL"],
        ),
        (
            "an entry of no name and one after it",
            [first.as_slice(), &nameless, &[0; 2 * BLOCK]].concat(),
            &["Test.StartsOne.UNOFFICIAL", "Test.StartsTwo.UNOFFICIAL"],
        ),
        (
            "an entry of no name after the zeros",
            [archive.as_slice(), &nameless, &[0; 2 * BLOCK]].concat(),
            &["Test.StartsOne.UNOFFICIAL", "Test.StartsTwo.UNOFFICIAL"],
        ),
        (
            "an archive whose last file the end cuts",
            [archive.as_slice(), &appended[..appended.len() - 3 * BLOCK]].concat(),
            &["Test.StartsOne.UNOFFICIAL", "Test.StartsTwo.UNOFFICIAL"],
        ),
        (
            "an archive further on whose last file the end cuts",
            [
                archive.as_slice(),
                &rubbish,
                &appended[..appended.len() - 3 * BLOCK],
            ]
            .concat(),
            &["Test.StartsOne.UNOFFICIAL", "Test.StartsTwo.UNOFFICIAL"],
        ),
        (
            "an archive whose last header the end cuts",
            [
                archive.as_slice(),
                &Entry::file("one", &marked("ONESTART")).record(),
                &first[..100],
            ]
            .concat(),
            &["Test.StartsOne.UNOFFICIAL"],
        ),
        (
            "a file the end cuts",
            [
                archive.as_slice(),
                &Entry::file("one", &marked("ONESTART")).record()[..2 * BLOCK],
            ]
            .concat(),
            &["Test.StartsOne.UNOFFICIAL"],
        ),
        ("zeros", [archive.as_slice(), &[0; 8 * BLOCK]].concat(), &[]),
    ] {
        let native = native_scan(&directory, &compiled.image, &contents, &[]).unwrap();
        assert_eq!(native.signatures_found(), found, "{REQUIREMENT}: {what}");
        let mut named = native.named;
        named.dedup();
        let is_nameless = what.starts_with("an entry of no name");
        let expected = Vec::from_iter(is_nameless.then_some("damaged-structure"));
        assert_eq!(named, expected, "{REQUIREMENT}: {what}");
        let reported = objects(&directory, &compiled.image, &contents, &[]);
        assert_eq!(members(&reported).len(), 1, "{REQUIREMENT}: {what}");
        assert!(
            reported[0]["limits"].as_array().is_none_or(Vec::is_empty),
            "{REQUIREMENT}: {what}"
        );
    }
}

#[test]
fn what_follows_a_tar_without_its_end_or_a_damaged_header_is_scanned() {
    const REQUIREMENT: &str = "What Follows A TAR's End Is Scanned As Extra Content";
    let (directory, compiled) = databases("zips-after-a-tars-end", "");
    let first = Entry::file("a", &text_holding(b"words", "a file", 20)).record();
    let archive = [first.as_slice(), &[0; 2 * BLOCK]].concat();
    let long = [marked("ONESTART"), vec![b'x'; 3 * BLOCK + 100]].concat();
    for (what, behind) in [
        ("bytes", long.clone()),
        ("a ZIP", zip_archive(&[Member::stored("one", &long)])),
        (
            "a ZIP behind an archive in the same state",
            [
                vec![0; 2 * BLOCK],
                first.clone(),
                zip_archive(&[Member::stored("one", &long)]),
            ]
            .concat(),
        ),
    ] {
        let native = native_scan(
            &directory,
            &compiled.image,
            &[first.as_slice(), &behind].concat(),
            &[],
        )
        .unwrap();
        assert_eq!(
            native.signatures_found(),
            ["Test.StartsOne.UNOFFICIAL"],
            "{REQUIREMENT}: {what} where the closing zeros are missing"
        );
    }
    let two_zips = [
        zip_written_to_a_pipe("one", &marked("ONESTART")),
        zip_written_to_a_pipe("two", &marked("TWOSTART")),
    ]
    .concat();
    for (what, contents) in [
        ("a tar", [archive.as_slice(), &two_zips].concat()),
        (
            "a tar behind a tar",
            [archive.as_slice(), &archive, &two_zips].concat(),
        ),
    ] {
        let native = native_scan(&directory, &compiled.image, &contents, &[]).unwrap();
        assert_eq!(
            native.signatures_found(),
            ["Test.StartsOne.UNOFFICIAL", "Test.StartsTwo.UNOFFICIAL"],
            "{REQUIREMENT}: two ZIPs whose sizes follow their data behind {what}"
        );
    }
    let zip_with_zeros = zip_archive(&[
        Member::stored("one", &marked("ONESTART")),
        Member::stored("zeros", &[0; 3 * BLOCK]),
    ]);
    let damaged = damaged_header_of(&Entry::file("a.zip", &zip_with_zeros).record());
    let closing = [0; 2 * BLOCK];
    for (what, contents) in [
        ("alone", [damaged.as_slice(), &closing].concat()),
        (
            "after another",
            [first.as_slice(), &damaged, &closing].concat(),
        ),
        (
            "after another damaged one",
            [damaged_header_of(&first).as_slice(), &damaged, &closing].concat(),
        ),
        (
            "before another",
            [damaged.as_slice(), &first, &closing].concat(),
        ),
    ] {
        let native = native_scan(&directory, &compiled.image, &contents, &[]).unwrap();
        assert_eq!(
            native.signatures_found(),
            ["Test.StartsOne.UNOFFICIAL"],
            "{REQUIREMENT}: a ZIP behind a damaged header, {what}"
        );
    }
}

#[test]
fn a_tar_holding_data_no_file_was_read_from_is_incomplete_naming_it() {
    const REQUIREMENT: &str = "A TAR Holding Data No File Was Read From Is Incomplete, Naming It";
    let (directory, compiled) = databases("tar-data-left-out", "");
    let file = Entry::file("a", &text_holding(b"words", "a file", 20));
    let lines = text_holding(b"words", "no name and no record", 9);
    let path = b"a folder/with/a long name.txt\0";
    let record = b"30 path=a folder/a long name.\n";
    assert_eq!(record.len(), 30);
    let whole = tar_archive(&[
        Entry::of_type("././@LongLink", b'L', path),
        Entry::of_type("PaxHeader", b'x', record),
        file.clone(),
        Entry::of_type("link", b'1', b"").declaring(4_000),
        file.clone(),
    ]);
    let in_base_256 = with_bytes(&file, 124, b"\x80\0\0\0\0\0\0\0\0\0\x02\0");
    let mut cases = vec![
        ("an intact archive", whole.clone(), None),
        (
            "a file cut short",
            whole[..whole.len() - 3 * BLOCK].to_vec(),
            Some("damaged-structure"),
        ),
        (
            "a header cut short",
            [file.record(), file.header()[..100].to_vec()].concat(),
            Some("damaged-structure"),
        ),
        ("a size in base 256", in_base_256, Some("damaged-structure")),
        (
            "a short text typed as a TAR",
            b"[aliases]\n".repeat(9),
            None,
        ),
    ];
    for of_type in b"KLgxXNAEI" {
        cases.push((
            "lines of text",
            tar_archive(&[
                file.clone(),
                Entry::of_type("metadata", *of_type, &lines),
                file.clone(),
            ]),
            Some("damaged-structure"),
        ));
    }
    for (what, archive, named) in cases {
        let native = native_scan(&directory, &compiled.image, &archive, &[]).unwrap();
        assert_eq!(
            native.signatures_found(),
            Vec::<String>::new(),
            "{REQUIREMENT}: {what}"
        );
        assert_eq!(
            native.named.first().map(String::as_str),
            named,
            "{REQUIREMENT}: {what}"
        );
        let expected = if named.is_some() {
            "incomplete"
        } else {
            "clean"
        };
        assert_eq!(native.verdict, expected, "{REQUIREMENT}: {what}");
    }
}

fn extended_record(name: &str, value: &str) -> Vec<u8> {
    let rest = format!(" {name}={value}\n");
    let length = (rest.len()..rest.len() + 10)
        .find(|length| length.to_string().len() + rest.len() == *length)
        .unwrap();
    format!("{length}{rest}").into_bytes()
}

fn extended(type_flag: u8, name: &str, value: &str) -> Entry {
    Entry::of_type("PaxHeader", type_flag, &extended_record(name, value))
}

fn with_bytes(entry: &Entry, at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut record = entry.record();
    let data = record.split_off(BLOCK);
    record[at..at + bytes.len()].copy_from_slice(bytes);
    record[148..156].fill(b' ');
    let sum: u32 = record.iter().map(|byte| u32::from(*byte)).sum();
    record[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    [record, data].concat()
}

#[test]
fn a_tar_with_a_header_in_no_known_form_is_named_and_its_other_files_are_scanned() {
    const REQUIREMENT: &str =
        "A TAR With A Header In No Known Form Is Named And Its Other Files Are Scanned";
    let (directory, compiled) = databases("tar-sizes-disagree", "");
    let last = Entry::file("last", &text_holding(b"words", "the last file", 9));
    let swallowed = Entry::file("swallowed", &marked("ONESTART"));
    let first_block = text_holding(b"words", "the first block", 20)[..BLOCK].to_vec();
    let swallowing = Entry::file("first", &[first_block, swallowed.record()].concat());
    let found = ["Test.StartsOne.UNOFFICIAL"].as_slice();
    let left_open = Entry::file("empty by its header", b"").declaring(0);
    let mut given_only_by_the_record = left_open.header();
    given_only_by_the_record.extend(Entry::file("", &marked("ONESTART")).record()[BLOCK..].iter());
    let whole = marked("ONESTART").len().to_string();
    let sized = |type_flag: u8, size: &str| extended(type_flag, "size", size).record();
    let ended = [last.record(), vec![0; 2 * BLOCK]].concat();
    for (what, archive, expected) in [
        (
            "a file's own size, smaller than its header's",
            [sized(b'x', "512"), swallowing.record(), ended.clone()].concat(),
            found,
        ),
        (
            "a size for every file, smaller than a header's",
            [sized(b'g', "512"), swallowing.record(), ended.clone()].concat(),
            found,
        ),
        (
            "a file's own size, larger than its header's",
            [sized(b'x', &whole), given_only_by_the_record, ended.clone()].concat(),
            found,
        ),
        (
            "a size a link declares, over data that reads as headers",
            [
                Entry::of_type("link", b'1', b"")
                    .declaring(2 * BLOCK)
                    .header(),
                swallowing.record(),
                ended.clone(),
            ]
            .concat(),
            found,
        ),
        (
            "a header without a mark in what a link's size covers",
            [
                Entry::of_type("link", b'1', b"")
                    .declaring(2 * BLOCK)
                    .header(),
                with_bytes(&swallowing, 400, b"\x01"),
                ended.clone(),
            ]
            .concat(),
            found,
        ),
        (
            "the size the header gives as well",
            [
                sized(b'x', &swallowing.data.len().to_string()),
                swallowing.record(),
                ended.clone(),
            ]
            .concat(),
            &[],
        ),
    ] {
        let native = native_scan(&directory, &compiled.image, &archive, &[]).unwrap();
        assert_eq!(native.signatures_found(), expected, "{REQUIREMENT}: {what}");
        let names_damage = native.named.contains(&"damaged-structure".to_owned());
        assert_eq!(
            names_damage,
            what.ends_with("than its header's")
                || what.ends_with("than a header's")
                || what.starts_with("a header"),
            "{REQUIREMENT}: {what}"
        );
        let reported = objects(&directory, &compiled.image, &archive, &[]);
        assert!(
            reported.iter().all(|object| distinct(object).is_empty()),
            "{REQUIREMENT}: {what}"
        );
    }
    let no_header = text_holding(b"words", "a file", 20)[..511].repeat(3);
    for size in ["99999999", "x", "-1", "99999999999999999999999"] {
        let unreadable = [
            sized(b'x', size),
            Entry::file("first", &no_header).record(),
            ended.clone(),
        ]
        .concat();
        let NativeScan {
            detections: found,
            named,
            verdict,
        } = native_scan(&directory, &compiled.image, &unreadable, &[]).unwrap();
        assert_eq!(found, Vec::<String>::new(), "{REQUIREMENT}: {size}");
        assert_eq!(named, ["damaged-structure"], "{REQUIREMENT}: {size}");
        assert_eq!(verdict, "incomplete", "{REQUIREMENT}: {size}");
    }
}

#[test]
fn a_sparse_file_in_a_tar_is_named_as_not_built() {
    const REQUIREMENT: &str = "A Sparse File In A TAR Is Named As Not Built";
    let (directory, compiled) = databases("tar-sparse-files", "");
    let file = Entry::file("a", &text_holding(b"words", "a file", 20));
    let sparse_with =
        |name: &str, value: &str| tar_archive(&[extended(b'x', name, value), file.clone()]);
    for (what, archive) in [
        ("version 0.0", sparse_with("GNU.sparse.size", "9000")),
        ("version 0.1", sparse_with("GNU.sparse.map", "0,512")),
        ("version 1.0", sparse_with("GNU.sparse.major", "1")),
        (
            "a file of its own size",
            sparse_with("SCHILY.realsize", "9000"),
        ),
        ("a map of holes", sparse_with("SUN.holesdata", " 0 512")),
        (
            "an entry of its own type",
            [
                with_bytes(&Entry::of_type("a", b'S', &file.data), 257, b"ustar  \0"),
                file.record(),
                vec![0; 2 * BLOCK],
            ]
            .concat(),
        ),
    ] {
        let NativeScan {
            detections: found,
            named,
            verdict,
        } = native_scan(&directory, &compiled.image, &archive, &[]).unwrap();
        assert_eq!(found, Vec::<String>::new(), "{REQUIREMENT}: {what}");
        assert_eq!(named, ["not-built"], "{REQUIREMENT}: {what}");
        assert_eq!(verdict, "incomplete", "{REQUIREMENT}: {what}");
        let reported = objects(&directory, &compiled.image, &archive, &[]);
        assert!(
            reported[0]["limits"].as_array().is_none_or(Vec::is_empty),
            "{REQUIREMENT}: {what}"
        );
    }
}
