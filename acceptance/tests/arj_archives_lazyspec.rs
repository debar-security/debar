#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/arj_archive.rs"]
mod arj_archive;

use std::path::Path;

use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use arj_archive::{END_MARK, Entry, arj_archive, main_header};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:60ea:ARJ:CL_TYPE_ANY:CL_TYPE_ARJ
0:0:4d5a:DOS/W32 executable:CL_TYPE_ANY:CL_TYPE_MSEXE
1:*:60ea{7}0002:ARJ-SFX:CL_TYPE_ANY:CL_TYPE_ARJSFX
";
const BODIES: &str = "\
Test.First:0:*:4649525354424f4459
Test.Second:0:*:5345434f4e44424f4459
Test.Beside:0:0:424553494445424f4459
";
const FIRST: &str = "Test.First.UNOFFICIAL";
const SECOND: &str = "Test.Second.UNOFFICIAL";
const BESIDE: &str = "Test.Beside.UNOFFICIAL";
const METHODS: [u8; 5] = [0, 1, 2, 3, 4];
const LONG: usize = 70_000;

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
        let compiled = compile(&databases, &directory, "arj").unwrap();
        Self {
            directory,
            compiled,
        }
    }

    fn seen(&self, contents: &[u8]) -> Seen {
        self.seen_with(contents, &[], &[])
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
        let mut names = on_it.map_or_default(detections);
        names.dedup();
        names
    }

    fn found(&self) -> Vec<String> {
        let mut names: Vec<String> = self.objects.iter().flat_map(detections).collect();
        names.sort_unstable();
        names.dedup();
        names
    }

    fn limits(&self) -> Vec<String> {
        self.objects[0]["limits"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|limit| limit.as_str().unwrap().to_owned())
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
    text_holding(b"FIRSTBODY", "the first file", 300)
}

fn second() -> Vec<u8> {
    text_holding(b"SECONDBODY", "the second file", 500)
}

fn unremarkable(length: usize) -> Vec<u8> {
    text_holding(b"nothing", "a file with nothing in it", length)
}

fn program() -> Vec<u8> {
    let mut program = b"MZ".to_vec();
    program.resize(600, 0);
    program
}

#[test]
fn an_arjs_files_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "An ARJ's Files Are Scanned As Objects Of Their Own";
    let fixture = Fixture::new("arj-files", "");
    let first = text_holding(b"FIRSTBODY", "a file longer than the window", LONG);
    let second = second();
    for method in METHODS {
        let archive = arj_archive(&[
            Entry::compressed("first.txt", method, &first),
            Entry::stored("tiny", b"12345"),
            Entry::stored("empty", b""),
            Entry::stored("second.txt", &second),
        ]);

        let seen = fixture.seen(&archive);

        assert_eq!(seen.objects[0]["type"], "CL_TYPE_ARJ", "{REQUIREMENT}");
        assert_eq!(
            seen.members(),
            hashes(&[&first, &second]),
            "{REQUIREMENT}: method {method}"
        );
        assert_eq!(seen.found_on(&first), [FIRST], "{REQUIREMENT}: {method}");
        assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}: {method}");
        assert!(seen.limits().is_empty(), "{REQUIREMENT}: {method}");

        let without = arj_archive(&[Entry::compressed("a", method, &unremarkable(LONG))]);
        assert_eq!(fixture.seen(&without).verdict(), "clean", "{REQUIREMENT}");
    }
}

#[test]
fn each_arj_file_is_tested_against_container_signatures_by_its_name_sizes_encryption_and_position()
{
    const REQUIREMENT: &str = "Each ARJ File Is Tested Against Container Signatures By Its Name, Sizes, Encryption And Position";
    let first = first();
    let packed = Entry::compressed("dir\\first.txt", 1, &first);
    let signatures = format!(
        "\
Test.Packed:CL_TYPE_ARJ:*:^dir.first\\.txt$:{packed}:{size}:0:1:*:
Test.Garbled:CL_TYPE_ARJ:*:^garbled$:{size}:{size}:1:2:*:
Test.Unknown:CL_TYPE_ARJ:*:^unknown$:{size}:{size}:0:3:*:
Test.Tiny:CL_TYPE_ARJ:*:^tiny$:5:5:0:4:*:
Test.Refused:CL_TYPE_ARJ:*:^refused$:*:200000000:0:5:*:
Test.Beside:CL_TYPE_ARJ:*:*:*:*:*:6:*:
",
        packed = packed.packed_size(),
        size = first.len(),
    );
    let fixture = Fixture::new("arj-container-signatures", &signatures);
    let archive = arj_archive(&[
        packed,
        Entry::stored("garbled", &first).garbled(),
        Entry::packed_as("unknown", 9, &first, first.clone()),
    ]);
    let after_an_unknown_method = fixture.seen(&archive);
    let archive = arj_archive(&[
        Entry::compressed("dir\\first.txt", 1, &first),
        Entry::stored("garbled", &first).garbled(),
        Entry::stored("third", &first),
        Entry::stored("tiny", b"12345"),
        Entry::stored("refused", b"").declaring(200_000_000),
    ]);
    let seen = fixture.seen(&archive);

    let named = |names: &[&str]| -> Vec<String> {
        names
            .iter()
            .map(|name| format!("Test.{name}.UNOFFICIAL"))
            .collect()
    };
    assert_eq!(
        detected_on_the_archive(&after_an_unknown_method),
        named(&["Garbled", "Packed", "Unknown"]),
        "{REQUIREMENT}"
    );
    assert_eq!(
        detected_on_the_archive(&seen),
        named(&["Garbled", "Packed", "Refused", "Tiny"]),
        "{REQUIREMENT}"
    );
}

fn detected_on_the_archive(seen: &Seen) -> Vec<String> {
    let mut names = detections(&seen.objects[0]);
    names.retain(|name| name != FIRST);
    names.sort_unstable();
    names.dedup();
    names
}

#[test]
fn an_arj_behind_a_program_is_opened_as_an_object_of_its_own() {
    const REQUIREMENT: &str = "An ARJ Behind A Program Is Opened As An Object Of Its Own";
    let fixture = Fixture::new("arj-self-extracting", "");
    let first = first();
    let archive = arj_archive(&[Entry::compressed("first.txt", 1, &first)]);
    let behind = |archive: &[u8]| [&program(), archive].concat();

    let seen = fixture.seen(&[&behind(&archive), b" more bytes".as_slice()].concat());

    assert_eq!(seen.members(), [sha256(&archive)], "{REQUIREMENT}");
    assert_eq!(seen.found_on(&first), [FIRST], "{REQUIREMENT}");
    let whole = arj_archive(&[Entry::compressed("a", 1, &unremarkable(900))]);
    assert_eq!(
        fixture.seen(&behind(&whole)).verdict(),
        "clean",
        "{REQUIREMENT}"
    );
    let of_no_files = behind(&arj_archive(&[]));
    assert_eq!(
        fixture.seen(&of_no_files).verdict(),
        "clean",
        "{REQUIREMENT}"
    );

    let mut unreadable = archive;
    let first_file_header = main_header(b"").len();
    unreadable[first_file_header + 1] = 0;
    let seen = fixture.seen(&behind(&unreadable));
    assert_eq!(seen.verdict(), "incomplete", "{REQUIREMENT}");
    assert_eq!(
        seen.content_named(),
        [(&json!("arj-archive"), &json!("damage"))],
        "{REQUIREMENT}"
    );
}

#[test]
fn an_arj_file_debar_cannot_decode_is_named() {
    const REQUIREMENT: &str = "An ARJ File Debar Cannot Decode Is Named";
    let fixture = Fixture::new("arj-not-decoded", "");
    let contents = unremarkable(400);
    let second = second();
    for (entry, limit) in [
        (Entry::compressed("a", 1, &contents).garbled(), "encrypted"),
        (
            Entry::packed_as("a", 5, &contents, contents.clone()),
            "undecoded-compression",
        ),
        (
            Entry::packed_as("a", 255, &contents, contents.clone()),
            "undecoded-compression",
        ),
        (
            Entry::stored("a", &contents).going_on_in_another_volume(),
            "missing-volume",
        ),
    ] {
        let alone = fixture.seen(&arj_archive(std::slice::from_ref(&entry)));
        assert_eq!(alone.verdict(), "incomplete", "{REQUIREMENT}: {limit}");
        assert_eq!(alone.limits(), [limit], "{REQUIREMENT}");
        assert!(alone.found().is_empty(), "{REQUIREMENT}: {limit}");

        let archive = arj_archive(&[entry, Entry::stored("second.txt", &second)]);
        let seen = fixture.seen(&archive);
        assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}: {limit}");
    }
}

#[test]
fn a_damaged_arj_is_never_clean() {
    const REQUIREMENT: &str = "A Damaged ARJ Is Never Clean";
    let fixture = Fixture::new("arj-damaged", "");
    let first = first();
    let contents = unremarkable(2_000);
    let good = Entry::compressed("first.txt", 1, &first);
    let before = [main_header(b""), good.bytes()].concat();
    let last = Entry::compressed("last", 2, &contents);
    let whole = arj_archive(&[good, last.clone()]);
    let mut check_fails = whole.clone();
    check_fails[before.len() + 12] ^= 1;
    let mut header_unread = whole.clone();
    header_unread[before.len()] = 0;
    let mut packed_damaged = whole.clone();
    for byte in &mut packed_damaged[before.len() + last.header_length()..][..40] {
        *byte = 0xff;
    }
    let one_more = u32::try_from(contents.len() + 1).unwrap();
    let wrong_size = arj_archive(&[
        Entry::compressed("first.txt", 1, &first),
        Entry::stored("last", &contents).declaring(one_more),
    ]);
    for (damaged, how) in [
        (&whole[..whole.len() - END_MARK.len()], "no end mark"),
        (&whole[..before.len()], "cut behind a file"),
        (&whole[..before.len() + 20], "cut in a header"),
        (&whole[..whole.len() - 90], "cut in a file"),
        (&check_fails, "a header's check fails"),
        (&header_unread, "a header without its mark"),
        (&packed_damaged, "data that does not decode"),
        (&wrong_size, "a size that does not hold"),
    ] {
        let seen = fixture.seen(damaged);
        assert_eq!(seen.found_on(&first), [FIRST], "{REQUIREMENT}: {how}");
        assert_eq!(seen.limits(), ["damaged-structure"], "{REQUIREMENT}: {how}");
    }

    let stored = arj_archive(&[Entry::stored("cut", &second())]);
    let cut_at = stored.len() - END_MARK.len() - 100;
    let seen = fixture.seen(&stored[..cut_at]);
    let kept = second().len() - 100;
    assert_eq!(seen.members(), [sha256(&second()[..kept])], "{REQUIREMENT}");
    assert_eq!(seen.verdict(), "incomplete", "{REQUIREMENT}");

    let mut changed = stored;
    changed[cut_at] ^= 1;
    let seen = fixture.seen(&changed);
    let mut scanned = second();
    scanned[kept] ^= 1;
    assert_eq!(seen.members(), [sha256(&scanned)], "{REQUIREMENT}");
    assert_eq!(seen.limits(), [""; 0], "{REQUIREMENT}");
}

#[test]
fn what_an_arj_holds_beside_its_files_own_bytes_is_scanned() {
    const REQUIREMENT: &str = "What An ARJ Holds Beside Its Files' Own Bytes Is Scanned";
    let fixture = Fixture::new("arj-beside", "");
    let contents = unremarkable(400);
    let beside = b"BESIDEBODY and a few words more";
    let of_the_archive = [
        main_header(beside),
        Entry::stored("a", &contents).bytes(),
        END_MARK.to_vec(),
    ]
    .concat();
    let of_a_file = arj_archive(&[Entry::stored("a", &contents).commented(beside)]);
    for archive in [of_the_archive, of_a_file] {
        let seen = fixture.seen(&archive);
        assert_eq!(seen.found_on(beside), [BESIDE], "{REQUIREMENT}");
        assert_eq!(seen.native["verdict"], "detected", "{REQUIREMENT}");
    }
    let body = b"in it the FIRSTBODY";
    let extended = arj_archive(&[Entry::stored("a", &contents).extended_by(body)]);
    let seen = fixture.seen(&extended);
    assert_eq!(seen.members().len(), 2, "{REQUIREMENT}");
    assert_eq!(seen.found(), [FIRST], "{REQUIREMENT}");
    assert!(seen.limits().is_empty(), "{REQUIREMENT}");

    let second = Entry::compressed("second.txt", 3, &second());
    let padded = [
        arj_archive::huffman_coded(&arj_archive::tokens_of(&contents, 1_000)),
        vec![0; 40],
    ]
    .concat();
    let behind_spare_bytes = arj_archive(&[
        Entry::packed_as("padded", 1, &contents, padded),
        second.clone(),
    ]);
    let mut behind_damage = arj_archive(&[Entry::compressed("a", 1, &contents), second.clone()]);
    let data_at = main_header(b"").len() + Entry::compressed("a", 1, &contents).header_length();
    behind_damage[data_at + 2..data_at + 60].fill(0xff);
    let behind_the_end = [
        arj_archive(&[Entry::stored("a", &contents)]),
        arj_archive(&[second]),
    ]
    .concat();
    for (archive, how) in [
        (behind_spare_bytes, "spare bytes"),
        (behind_damage, "damage"),
        (behind_the_end, "the end mark"),
    ] {
        assert_eq!(
            fixture.seen(&archive).found(),
            [SECOND],
            "{REQUIREMENT}: {how}"
        );
    }
    let other_bytes = [
        arj_archive(&[Entry::stored("a", &contents)]),
        b"bytes of nothing Debar knows".to_vec(),
    ]
    .concat();
    assert_eq!(
        fixture.seen(&other_bytes).verdict(),
        "clean",
        "{REQUIREMENT}"
    );
}

#[test]
fn an_arj_file_a_limit_refuses_is_named() {
    const REQUIREMENT: &str = "An ARJ File A Limit Refuses Is Named";
    let fixture = Fixture::new("arj-limits", "");
    let large = unremarkable(LONG);
    let second = second();
    let archive = arj_archive(&[
        Entry::compressed("large", 1, &large),
        Entry::stored("second.txt", &second),
    ]);

    let seen = fixture.seen_with(&archive, &["--max-file-size", "40000"], &[]);

    assert_eq!(seen.found(), [SECOND], "{REQUIREMENT}");
    assert_eq!(seen.limits(), ["file-size"], "{REQUIREMENT}");
    assert!(!seen.members().contains(&sha256(&large)), "{REQUIREMENT}");

    let room = (archive.len() + 1_000).to_string();
    let ended = fixture.seen_with(&archive, &["--max-scan-size", &room], &[]);
    assert!(ended.found_on(&second).is_empty(), "{REQUIREMENT}");
    assert!(
        ended.limits().contains(&"scan-size".to_owned()),
        "{REQUIREMENT}"
    );
}
