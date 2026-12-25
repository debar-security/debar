#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/lha_archive.rs"]
#[allow(clippy::panic, dead_code)]
mod lha_archive;

use std::path::Path;

use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use lha_archive::{COMMON, Entry, FILE_NAME, FOLDER, LARGE_SIZES, lha_archive};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
1:2:2d6c68(30|31|32|33|34|35|36|37|64|78)2d:LHA:CL_TYPE_ANY:CL_TYPE_LHA_LZH
1:2:2d6c7a(73|34|35)2d:LHA:CL_TYPE_ANY:CL_TYPE_LHA_LZH
0:2:2d706d302d:LHA:CL_TYPE_ANY:CL_TYPE_LHA_LZH
";
const BODIES: &str = "\
Test.First:0:*:4649525354424f4459
Test.Second:0:*:5345434f4e44424f4459
Test.Beside:0:0:424553494445424f4459
";
const FIRST: &str = "Test.First.UNOFFICIAL";
const SECOND: &str = "Test.Second.UNOFFICIAL";
const BESIDE: &str = "Test.Beside.UNOFFICIAL";
const METHODS_OF_THE_REFERENCE: [&str; 10] = [
    "-lh0-", "-lz4-", "-pm0-", "-lh1-", "-lh4-", "-lh5-", "-lh6-", "-lh7-", "-lzs-", "-lz5-",
];
const METHODS_OF_DEBAR_ALONE: [&str; 5] = ["-lh2-", "-lh3-", "-lhx-", "-pm1-", "-pm2-"];
const LEVELS: [u8; 4] = [0, 1, 2, 3];
const LONG: usize = 90_000;
const COMMENT: u8 = 0x3f;
const UNKNOWN_KIND: u8 = 0x9b;
const DAMAGED: &str = "damaged-structure";

struct Fixture {
    directory: ScratchDirectory,
    compiled: CompiledImage,
}

struct Seen {
    objects: Vec<Value>,
    native: Value,
}

impl Fixture {
    fn new(test: &str, container_signatures: &str) -> Self {
        let directory = scratch_directory(test).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        let mut files = vec![("types.ftm", FILE_TYPES), ("local.ndb", BODIES)];
        if !container_signatures.is_empty() {
            files.push(("local.cdb", container_signatures));
        }
        for (name, contents) in files {
            write_file(&databases.join(name), contents.as_bytes()).unwrap();
        }
        let compiled = compile(&databases, &directory, "lha").unwrap();
        Self {
            directory,
            compiled,
        }
    }

    fn seen(&self, contents: &[u8]) -> Seen {
        self.seen_with(contents, &[], &[])
    }

    fn seen_natively(&self, contents: &[u8]) -> (Vec<String>, Vec<String>) {
        let input = self.directory.join("input");
        write_file(&input, contents).unwrap();
        let result = native_scan(
            &self.compiled.image,
            &["--matching.every-match=true"],
            &input,
        )
        .unwrap();
        let every = |list: &str, field: &str| {
            let found = result[list].as_array().into_iter().flatten();
            found
                .filter_map(|one| one[field].as_str().map(str::to_owned))
                .collect()
        };
        (every("detections", "name"), every("findings", "limit"))
    }

    fn seen_with(&self, contents: &[u8], reported: &[&str], native: &[&str]) -> Seen {
        let directory: &Path = &self.directory;
        let input = directory.join("input");
        write_file(&input, contents).unwrap();
        let options = [&["--every-match"], reported].concat();
        Seen {
            objects: comparison_report_objects(&self.compiled.image, &options, &input, directory)
                .unwrap(),
            native: native_scan(
                &self.compiled.image,
                &[&["--matching.every-match=true"], native].concat(),
                &input,
            )
            .unwrap(),
        }
    }
}

impl Seen {
    fn members(&self) -> Vec<String> {
        self.objects
            .iter()
            .filter(|object| object["parent"] == self.objects[0]["id"])
            .map(|object| object["sha256"].as_str().unwrap().to_owned())
            .collect()
    }

    fn found_on(&self, contents: &[u8]) -> Vec<String> {
        let hash = sha256(contents);
        let on_it = self.objects.iter().find(|object| object["sha256"] == *hash);
        let mut names = on_it.map_or_else(Vec::new, detections);
        names.dedup();
        names
    }

    fn limits(&self) -> Vec<&str> {
        self.objects[0]["limits"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|limit| limit.as_str().unwrap())
            .collect()
    }

    fn verdict(&self) -> &Value {
        &self.native["verdict"]
    }

    fn content_named(&self) -> Vec<(&Value, &Value)> {
        self.native["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|finding| finding.get("what").is_some())
            .map(|finding| (&finding["what"], &finding["cause"]))
            .collect()
    }
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn hashes(all: &[&[u8]]) -> Vec<String> {
    all.iter().map(|contents| sha256(contents)).collect()
}

fn text_holding(body: &[u8], tag: &str, length: usize) -> Vec<u8> {
    let mut text = Vec::new();
    let mut line = 0u32;
    while text.len() < length {
        text.extend_from_slice(
            format!(
                "line {line} of {tag}, {}\n",
                line.wrapping_mul(2_654_435_761)
            )
            .as_bytes(),
        );
        line += 1;
    }
    text.extend_from_slice(body);
    text.push(b'\n');
    text
}

fn first() -> Vec<u8> {
    text_holding(b"FIRSTBODY", "the first file", 900)
}

fn second() -> Vec<u8> {
    text_holding(b"SECONDBODY", "the second file", 500)
}

fn unremarkable(length: usize) -> Vec<u8> {
    text_holding(b"nothing", "a file with nothing in it", length)
}

fn every_byte(length: usize) -> Vec<u8> {
    let mut state = 1u32;
    let mut bytes: Vec<u8> = (0..length)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            state.to_be_bytes()[1]
        })
        .collect();
    bytes.extend_from_slice(b"FIRSTBODY");
    bytes
}

#[test]
fn an_lhas_files_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "An LHA's Files Are Scanned As Objects Of Their Own";
    let fixture = Fixture::new("lha-files", "");
    let long = text_holding(b"FIRSTBODY", "a file longer than the window", LONG);
    let noise = every_byte(40_000);
    let second = second();
    for method in METHODS_OF_THE_REFERENCE {
        for contents in [&long, &noise] {
            let archive = lha_archive(&[
                Entry::compressed("first.txt", method, contents),
                Entry::directory("folder/"),
                Entry::stored("tiny", b"12345"),
                Entry::stored("empty", b""),
                Entry::stored("second.txt", &second),
            ]);

            let seen = fixture.seen(&archive);

            assert_eq!(seen.objects[0]["type"], "CL_TYPE_LHA_LZH", "{REQUIREMENT}");
            assert_eq!(
                seen.members(),
                hashes(&[contents, &second]),
                "{REQUIREMENT}: {method}"
            );
            assert_eq!(seen.found_on(contents), [FIRST], "{REQUIREMENT}: {method}");
            assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}: {method}");
            assert!(seen.limits().is_empty(), "{REQUIREMENT}: {method}");
        }
        let without = lha_archive(&[Entry::compressed("a", method, &unremarkable(LONG))]);
        assert_eq!(fixture.seen(&without).verdict(), "clean", "{REQUIREMENT}");
        let empty = lha_archive(&[Entry::packed_as("empty", method, b"", Vec::new())]);
        let seen = fixture.seen(&empty);
        assert_eq!(seen.verdict(), "clean", "{REQUIREMENT}: {method}, empty");
    }
    for level in LEVELS {
        let archive = lha_archive(&[
            Entry::compressed("first.txt", "-lh5-", &long)
                .at_level(level)
                .with_a_checked_header(),
            Entry::directory("folder").at_level(level),
            Entry::stored(&"n".repeat(200), &second).at_level(level),
        ]);

        let seen = fixture.seen(&archive);

        assert_eq!(
            seen.members(),
            hashes(&[&long, &second]),
            "{REQUIREMENT}: level {level}"
        );
        assert!(seen.limits().is_empty(), "{REQUIREMENT}: level {level}");
    }
}

#[test]
fn each_lha_file_is_tested_against_container_signatures_by_its_name_sizes_and_position() {
    const REQUIREMENT: &str =
        "Each LHA File Is Tested Against Container Signatures By Its Name, Sizes And Position";
    let first = first();
    let packed = Entry::compressed("first.txt", "-lh5-", &first);
    let size = first.len();
    let signatures = format!(
        "\
Test.Level0:CL_TYPE_LHA_LZH:*:^dir/sub/f%00%fe[.]txt$:{packed}:{size}:0:0:*:
Test.Level1:CL_TYPE_LHA_LZH:*:^a/b/last$:{size}:{size}:0:1:*:
Test.Level2:CL_TYPE_LHA_LZH:*:^c/x_y$:5:5:0:2:*:
Test.Level3:CL_TYPE_LHA_LZH:*:^large$:{size}:{size}:0:3:*:
Test.Unknown:CL_TYPE_LHA_LZH:*:^unknown$:{size}:{size}:0:4:*:
Test.Refused:CL_TYPE_LHA_LZH:*:^refused$:0:200000000:0:5:*:
Test.Beside:CL_TYPE_LHA_LZH:*:*:*:*:*:6:*:
",
        packed = packed.packed_size(),
    );
    let fixture = Fixture::new("lha-container-signatures", &signatures);
    let sizes = [u64::try_from(size).unwrap(), u64::try_from(size).unwrap()]
        .map(u64::to_le_bytes)
        .concat();
    let mut named_at_level_0 = Entry::compressed("dir\\..\\sub/f?*.txt", "-lh5-", &first).bytes();
    let odd_bytes_at = named_at_level_0
        .windows(2)
        .position(|two| two == b"?*")
        .unwrap();
    named_at_level_0[odd_bytes_at] = 0;
    named_at_level_0[odd_bytes_at + 1] = 0xfe;
    let summed_to = 2 + usize::from(named_at_level_0[0]);
    named_at_level_0[1] = named_at_level_0[2..summed_to]
        .iter()
        .fold(0, |sum: u8, byte| sum.wrapping_add(*byte));
    let archive = [
        named_at_level_0,
        lha_archive(&[
            Entry::directory("not counted"),
            Entry::stored("not used", &first)
                .at_level(1)
                .extended_by(FOLDER, b"a\xffb\xff")
                .extended_by(FILE_NAME, b"last"),
            Entry::stored("x/y", b"12345")
                .at_level(2)
                .extended_by(FOLDER, b"c\xff"),
            Entry::stored("large", &first)
                .at_level(3)
                .extended_by(LARGE_SIZES, &sizes)
                .declaring(1)
                .declaring_packed(1),
            Entry::packed_as("unknown", "-lh9-", &first, first.clone()),
            Entry::stored("refused", b"").declaring(200_000_000),
        ]),
    ]
    .concat();

    let seen = fixture.seen(&archive);

    let mut names = detections(&seen.objects[0]);
    names.retain(|name| name != FIRST);
    names.sort_unstable();
    names.dedup();
    let expected = ["Level0", "Level1", "Level2", "Level3", "Refused", "Unknown"]
        .map(|name| format!("Test.{name}.UNOFFICIAL"));
    assert_eq!(names, expected, "{REQUIREMENT}");
}

#[test]
fn an_lha_file_the_reference_scanner_loses_is_scanned() {
    const REQUIREMENT: &str = "An LHA File The Reference Scanner Loses Is Scanned";
    let fixture = Fixture::new("lha-lost", "");
    let first = first();
    let before = Entry::stored("before", &unremarkable(100));
    for contents in [
        &first,
        &text_holding(b"FIRSTBODY", "a long file", LONG),
        &every_byte(40_000),
    ] {
        for method in METHODS_OF_DEBAR_ALONE {
            let archive = lha_archive(&[
                before.clone(),
                Entry::compressed("first.txt", method, contents),
            ]);
            let seen = fixture.seen(&archive);
            assert_eq!(seen.found_on(contents), [FIRST], "{REQUIREMENT}: {method}");
            assert!(seen.limits().is_empty(), "{REQUIREMENT}: {method}");
        }
        let archive = lha_archive(&[Entry::by_lhark("first.txt", contents)]);
        let seen = fixture.seen(&archive);
        assert_eq!(seen.found_on(contents), [FIRST], "{REQUIREMENT}: LHARK");
        assert!(seen.limits().is_empty(), "{REQUIREMENT}: LHARK");
    }

    let one_byte_short = (0..200)
        .map(|spaces| [first.clone(), vec![b' '; spaces]].concat())
        .find(|contents| {
            let bytes = Entry::compressed("a", "-lh5-", contents).bytes();
            bytes.last() == Some(&0)
        })
        .unwrap();
    let archive = lha_archive(&[
        Entry::compressed("first.txt", "-lh5-", &one_byte_short).without_its_last_packed_byte()
    ]);
    let seen = fixture.seen(&archive);
    assert_eq!(seen.found_on(&one_byte_short), [FIRST], "{REQUIREMENT}");
    assert!(seen.limits().is_empty(), "{REQUIREMENT}");

    let last = Entry::compressed("last", "-lh5-", &first).at_level(2);
    let mut damaged = Entry::stored("damaged", &unremarkable(300)).bytes();
    damaged[1] ^= 0x10;
    let behind_damage = [
        before.bytes(),
        damaged,
        lha_archive(std::slice::from_ref(&last)),
    ]
    .concat();
    let seen = fixture.seen(&behind_damage);
    assert_eq!(seen.found_on(&first), [FIRST], "{REQUIREMENT}: damage");
    let behind_the_end = [lha_archive(&[before]), lha_archive(&[last])].concat();
    let seen = fixture.seen(&behind_the_end);
    assert_eq!(seen.found_on(&first), [FIRST], "{REQUIREMENT}: the end");
    assert!(seen.limits().is_empty(), "{REQUIREMENT}: the end");
}

#[test]
fn an_lha_file_debar_cannot_decode_is_named() {
    const REQUIREMENT: &str = "An LHA File Debar Cannot Decode Is Named";
    let fixture = Fixture::new("lha-not-decoded", "");
    let contents = unremarkable(400);
    let second = second();
    for method in ["-lh8-", "-lz2-", "-LH5-", "-\x00~x-"] {
        let archive = lha_archive(&[
            Entry::stored("before", &contents),
            Entry::packed_as("a", method, &contents, contents.clone()),
        ]);
        let seen = fixture.seen(&archive);
        assert_eq!(seen.verdict(), "incomplete", "{REQUIREMENT}: {method}");
        assert_eq!(seen.limits(), ["undecoded-compression"], "{REQUIREMENT}");

        let archive = lha_archive(&[
            Entry::stored("before", &contents),
            Entry::packed_as("a", method, &contents, contents.clone()),
            Entry::stored("second.txt", &second),
        ]);
        let seen = fixture.seen(&archive);
        assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}: {method}");
    }
}

#[test]
fn a_damaged_lha_is_never_clean() {
    const REQUIREMENT: &str = "A Damaged LHA Is Never Clean";
    let fixture = Fixture::new("lha-damaged", "");
    let first = first();
    let second = second();
    let contents = unremarkable(3_000);
    let middle = Entry::compressed("middle", "-lh5-", &contents);
    let before = Entry::compressed("first.txt", "-lh5-", &first).bytes();
    let after = lha_archive(&[Entry::stored("second.txt", &second)]);
    let holding = |bytes: Vec<u8>| [before.clone(), bytes, after.clone()].concat();
    let mut sum_fails = middle.bytes();
    sum_fails[1] ^= 1;
    let mut level_unknown = middle.bytes();
    level_unknown[20] = 9;
    let mut check_fails = middle.clone().at_level(2).with_a_checked_header().bytes();
    check_fails[15] ^= 1;
    let mut packed_damaged = middle.bytes();
    for byte in &mut packed_damaged[middle.header_length()..][..60] {
        *byte = 0xff;
    }
    let long = unremarkable(LONG);
    let half = Entry::compressed("half", "-lh5-", &long[..LONG / 2]);
    let half_and_no_more = [&half.bytes()[half.header_length()..], &[0xff; 60]].concat();
    let half_damaged = Entry::packed_as("half", "-lh5-", &long, half_and_no_more).bytes();
    let third = text_holding(b"FIRSTBODY", "a directory's data", 300);
    let directory = Entry::packed_as("folder/", "-lhd-", b"", third.clone()).bytes();
    for (damaged, how) in [
        (sum_fails, "a header's sum fails"),
        (check_fails, "a header's CRC-16 fails"),
        (level_unknown, "a header of level 9"),
        (packed_damaged, "data that does not decode"),
        (half_damaged, "data that does not decode from its middle on"),
        (directory, "a directory with data"),
    ] {
        let seen = fixture.seen(&holding(damaged));
        assert_eq!(seen.found_on(&first), [FIRST], "{REQUIREMENT}: {how}");
        assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}: {how}");
        assert_eq!(seen.limits(), [DAMAGED], "{REQUIREMENT}: {how}");
        let mut expected = hashes(&[&first, &second]);
        if how == "a directory with data" {
            expected.push(sha256(&third));
        }
        assert_eq!(seen.members(), expected, "{REQUIREMENT}: {how}");
    }

    for level in LEVELS {
        let middle = middle.clone().at_level(level);
        let whole = [before.clone(), middle.bytes()].concat();
        let in_a_header = before.len() + 1..before.len() + middle.header_length();
        for cut_at in in_a_header.chain([whole.len() - 200]) {
            let seen = fixture.seen_natively(&whole[..cut_at]);
            assert_eq!(
                seen,
                (vec![FIRST.to_owned()], vec![DAMAGED.to_owned()]),
                "{REQUIREMENT}: level {level} cut at {cut_at}"
            );
        }
    }

    for level in LEVELS {
        let middle = middle.clone().at_level(level);
        let joined = [before.clone(), vec![0], middle.bytes()].concat();
        let behind_the_end_mark = before.len() + 1;
        for left in 1..middle.header_length() {
            let (found, limits) = fixture.seen_natively(&joined[..behind_the_end_mark + left]);
            let named: &[&str] = if left <= 6 { &[] } else { &[DAMAGED] };
            assert_eq!(found, [FIRST], "{REQUIREMENT}: level {level}, {left} left");
            assert_eq!(limits, named, "{REQUIREMENT}: level {level}, {left} left");
        }
    }

    for (short, how) in [
        (0, "a header check of no bytes"),
        (1, "a header check of one byte"),
    ] {
        let entry = Entry::stored("name", &second)
            .at_level(1)
            .extended_by(COMMON, &vec![0; short]);
        let mut archive = lha_archive(std::slice::from_ref(&entry));
        lha_archive::reseal(&mut archive);
        let seen = fixture.seen(&archive);
        assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}: {how}");
        assert_eq!(seen.limits(), [DAMAGED], "{REQUIREMENT}: {how}");
    }

    for method in METHODS_OF_THE_REFERENCE {
        let wrong = lha_archive(&[Entry::compressed("a", method, &first).with_a_wrong_check()]);
        let seen = fixture.seen(&wrong);
        assert_eq!(seen.found_on(&first), [FIRST], "{REQUIREMENT}: {method}");
        assert_eq!(seen.limits(), [DAMAGED], "{REQUIREMENT}: {method}");
    }
}

#[test]
fn what_an_lha_holds_beside_its_files_own_bytes_is_scanned() {
    const REQUIREMENT: &str = "What An LHA Holds Beside Its Files' Own Bytes Is Scanned";
    let fixture = Fixture::new("lha-beside", "");
    let contents = unremarkable(400);
    let beside = b"BESIDEBODY and a few words more";
    let entry = Entry::stored("name", &contents);
    let mut commented = vec![
        entry.clone().with_bytes_beside_the_name(beside),
        Entry::stored("name\0BESIDEBODY and a few words more", &contents).made_on(b'A'),
        Entry::directory("folder")
            .at_level(1)
            .extended_by(COMMENT, beside),
    ];
    for level in [1, 2, 3] {
        for kind in [COMMENT, UNKNOWN_KIND] {
            commented.push(entry.clone().at_level(level).extended_by(kind, beside));
        }
    }
    let longer_than_its_fields = [&beside[..], &[b'.'; 10]].concat();
    for kind in [0x40, 0x41, 0x50, 0x51, 0x52, 0x53, 0x54] {
        commented.push(
            entry
                .clone()
                .at_level(2)
                .extended_by(kind, &longer_than_its_fields),
        );
    }
    commented.push(
        entry
            .clone()
            .at_level(1)
            .extended_by(LARGE_SIZES, &beside[..16]),
    );
    commented.push(entry.clone().with_bytes_beside_the_name(&beside[..11]));
    for (place, commented) in commented.into_iter().enumerate() {
        let seen = fixture.seen(&lha_archive(&[commented]));
        let on_any: Vec<String> = seen.objects.iter().flat_map(detections).collect();
        assert_eq!(on_any, [BESIDE], "{REQUIREMENT}: {place}");
        assert!(seen.limits().is_empty(), "{REQUIREMENT}: {place}");
    }

    let behind_a_header_check = [&[0, 0], &beside[..]].concat();
    let mut archive = lha_archive(&[entry
        .clone()
        .at_level(1)
        .extended_by(COMMON, &behind_a_header_check)]);
    lha_archive::reseal(&mut archive);
    let seen = fixture.seen(&archive);
    assert_eq!(seen.found_on(beside), [BESIDE], "{REQUIREMENT}");
    assert!(seen.limits().is_empty(), "{REQUIREMENT}");

    let padded = [
        lha_archive(std::slice::from_ref(&entry)),
        vec![0x1a; 127],
        b"bytes of nothing Debar knows".to_vec(),
    ]
    .concat();
    assert_eq!(fixture.seen(&padded).verdict(), "clean", "{REQUIREMENT}");

    let compressed = Entry::compressed("a", "-lh5-", &contents);
    let packed = compressed.bytes()[compressed.header_length()..].to_vec();
    for (method, data, spare, named) in [
        ("-lh0-", &contents, &b"x"[..], false),
        ("-lh0-", &contents, b"xxxx", false),
        ("-lh0-", &contents, b"xy", true),
        ("-lh0-", &contents, b"twenty bytes and more", true),
        ("-lh5-", &packed, b"xy", false),
        ("-lh5-", &packed, b"xxxx", false),
        ("-lh5-", &packed, b"xyz", true),
        ("-lh5-", &packed, b"twenty bytes and more", true),
    ] {
        let how = format!("{method} and {} bytes, the first {}", spare.len(), spare[0]);
        let longer = [&data[..], spare].concat();
        let archive = lha_archive(&[Entry::packed_as("a", method, &contents, longer)]);
        let seen = fixture.seen(&archive);
        assert_eq!(seen.members(), [sha256(&contents)], "{REQUIREMENT}: {how}");
        if !named {
            assert_eq!(seen.verdict(), "clean", "{REQUIREMENT}: {how}");
            continue;
        }
        assert_eq!(seen.verdict(), "incomplete", "{REQUIREMENT}: {how}");
        assert_eq!(
            seen.content_named(),
            [(&json!("bytes-in-use"), &json!("not-accounted-for"))],
            "{REQUIREMENT}: {how}"
        );
    }
}

#[test]
fn an_lha_file_a_limit_refuses_is_named() {
    const REQUIREMENT: &str = "An LHA File A Limit Refuses Is Named";
    let fixture = Fixture::new("lha-limits", "");
    let large = unremarkable(LONG);
    let second = second();
    let archive = lha_archive(&[
        Entry::compressed("large", "-lh7-", &large),
        Entry::stored("second.txt", &second),
    ]);

    let seen = fixture.seen_with(&archive, &["--max-file-size", "40000"], &[]);

    assert_eq!(seen.members(), [sha256(&second)], "{REQUIREMENT}");
    assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}");
    assert_eq!(seen.limits(), ["file-size"], "{REQUIREMENT}");

    let beyond = lha_archive(&[
        Entry::compressed("large", "-lhx-", &large),
        Entry::stored("second.txt", &second),
    ]);
    let seen = fixture.seen_with(&beyond, &["--max-file-size", "40000"], &[]);
    assert_eq!(seen.members(), [sha256(&second)], "{REQUIREMENT}");
    assert_eq!(seen.limits(), ["file-size"], "{REQUIREMENT}");

    for (method, is_the_references) in [("-lh7-", true), ("-lhx-", false)] {
        let archive = lha_archive(&[Entry::compressed("first.txt", method, &first())]);
        let seen = fixture.seen_with(&archive, &[], &["--limits.extra-content-objects=0"]);
        let verdict = if is_the_references {
            "detected"
        } else {
            "incomplete"
        };
        assert_eq!(seen.verdict(), verdict, "{REQUIREMENT}: {method}");
    }

    let room = (archive.len() + 1_000).to_string();
    let ended = fixture.seen_with(&archive, &["--max-scan-size", &room], &[]);
    assert!(!ended.members().contains(&sha256(&large)), "{REQUIREMENT}");
    assert!(ended.limits().contains(&"scan-size"), "{REQUIREMENT}");

    let alone = lha_archive(&[Entry::compressed("large", "-lh7-", &large)]);
    let seen = fixture.seen_with(&alone, &[], &["--memory.decoder=32KiB"]);
    assert_eq!(seen.verdict(), "incomplete", "{REQUIREMENT}");
    assert!(
        seen.native.to_string().contains("memory.decoder"),
        "{REQUIREMENT}: {}",
        seen.native
    );
}
