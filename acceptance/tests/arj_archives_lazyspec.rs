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
use arj_archive::{END_MARK, Entry, arj_archive, crc32, main_header};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:60ea:ARJ:CL_TYPE_ANY:CL_TYPE_ARJ
0:0:4d5a:DOS/W32 executable:CL_TYPE_ANY:CL_TYPE_MSEXE
0:0:474946:GIF:CL_TYPE_ANY:CL_TYPE_GRAPHICS
0:0:494433:MP3:CL_TYPE_ANY:CL_TYPE_IGNORED
1:*:60ea{7}0002:ARJ-SFX:CL_TYPE_ANY:CL_TYPE_ARJSFX
1:*:4d53434600000000:CAB-SFX:CL_TYPE_ANY:CL_TYPE_CABSFX
1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX
1:*:377abcaf271c:7Z-SFX:CL_TYPE_ANY:CL_TYPE_7ZSFX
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

    fn without_arj(test: &str) -> Self {
        let mut fixture = Self::new(test, "");
        let databases = fixture.directory.join("databases");
        write_file(&databases.join("local.cfg"), b"ARCHIVE:0x2fff:1:255\n").unwrap();
        fixture.compiled = compile(&databases, &fixture.directory, "arj-off").unwrap();
        fixture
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

fn with_its_check_made_again(header: &[u8]) -> Vec<u8> {
    const MARK_AND_SIZE: usize = 4;
    let size = usize::from(u16::from_le_bytes([header[2], header[3]]));
    let basic = &header[MARK_AND_SIZE..MARK_AND_SIZE + size];
    let mut whole = header.to_vec();
    whole[MARK_AND_SIZE + size..][..4].copy_from_slice(&crc32(basic).to_le_bytes());
    whole
}

fn main_header_extended_by(extended: &[u8]) -> Vec<u8> {
    let mut header = main_header(b"");
    header.truncate(header.len() - 2);
    header.extend_from_slice(&u16::try_from(extended.len()).unwrap().to_le_bytes());
    header.extend_from_slice(extended);
    header.extend_from_slice(&crc32(extended).to_le_bytes());
    header.extend_from_slice(&[0, 0]);
    header
}

fn recognised_without_a_header() -> Vec<u8> {
    b"\x60\xeaaimless\x00\x02 and words".to_vec()
}

fn marks_close_together(length: usize) -> Vec<u8> {
    b"\x60\xea\x00\x0a".repeat(length / 4)
}

fn zip_storing(contents: &[u8]) -> Vec<u8> {
    let size = u32::try_from(contents.len()).unwrap().to_le_bytes();
    [
        b"PK\x03\x04\x0a\0\0\0\0\0\0\0\0\0",
        &crc32(contents).to_le_bytes()[..],
        &size,
        &size,
        &[1, 0, 0, 0],
        b"a",
        contents,
    ]
    .concat()
}

fn cabinet_storing(contents: &[u8]) -> Vec<u8> {
    const HEADER_AND_FOLDER: u32 = 44;
    const FILE_ENTRY: u32 = 18;
    const DATA_HEADER: u32 = 8;
    let size = u16::try_from(contents.len()).unwrap();
    let data_at = HEADER_AND_FOLDER + FILE_ENTRY;
    let whole = data_at + DATA_HEADER + u32::from(size);
    [
        b"MSCF\0\0\0\0",
        &whole.to_le_bytes()[..],
        &[0; 4],
        &HEADER_AND_FOLDER.to_le_bytes(),
        &[0, 0, 0, 0, 3, 1, 1, 0, 1, 0, 0, 0, 7, 0, 0, 0],
        &data_at.to_le_bytes(),
        &[1, 0, 0, 0],
        &u32::from(size).to_le_bytes(),
        &[0; 6],
        &[0, 0x50, 0, 0x50, 0x20, 0],
        b"a\0",
        &[0; 4],
        &size.to_le_bytes(),
        &size.to_le_bytes(),
        contents,
    ]
    .concat()
}

fn seven_zip_of_no_files() -> Vec<u8> {
    let next_header = [0; 20];
    [
        b"7z\xbc\xaf\x27\x1c\0\x04",
        &crc32(&next_header).to_le_bytes()[..],
        &next_header,
    ]
    .concat()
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

    for (behind_the_file, its_bytes, how) in [
        (
            [&[0x60, 0xea, 10, 0][..], &[29; 60]].concat(),
            4 + 30,
            "a short size and a short first part",
        ),
        (
            [&[0x60, 0xea, 40, 0][..], &[40; 60]].concat(),
            4 + 41,
            "a first part as long as the header",
        ),
    ] {
        let ended_by_it = [&archive[..archive.len() - END_MARK.len()], &behind_the_file].concat();
        let as_far_as_read = &ended_by_it[..archive.len() - END_MARK.len() + its_bytes];
        assert_eq!(
            fixture.seen(&behind(&ended_by_it)).members(),
            [sha256(as_far_as_read)],
            "{REQUIREMENT}: {how}"
        );
    }
    let without_a_comment = 30 + b"first.txt".len() + 2;
    let longest_header =
        arj_archive(&[Entry::compressed("first.txt", 1, &first)
            .commented(&vec![b'a'; 2_600 - without_a_comment])]);
    let seen = fixture.seen(&behind(&longest_header));
    assert_eq!(seen.members(), [sha256(&longest_header)], "{REQUIREMENT}");
    assert_eq!(seen.found_on(&first), [FIRST], "{REQUIREMENT}");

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

fn behind_a_program(parts: &[&[u8]]) -> Vec<u8> {
    [&[&program()[..]], parts].concat().concat()
}

fn file_without_a_finding() -> Entry {
    Entry::compressed("a", 1, &unremarkable(900))
}

fn archive_of_two_files() -> Vec<u8> {
    arj_archive(&[file_without_a_finding(), file_without_a_finding()])
}

fn archive_no_signature_recognises() -> Vec<u8> {
    let mut unmarked = archive_of_two_files();
    unmarked[4 + 5] = 3;
    with_its_check_made_again(&unmarked)
}

fn archive_the_format_does_not_allow_before_a_damaged_header(first_part: u8) -> Vec<u8> {
    let mut damaged = archive_of_two_files();
    damaged[4] = first_part;
    let mut damaged = with_its_check_made_again(&damaged);
    let after_the_archive_header = main_header(b"").len();
    for header in damaged[after_the_archive_header..]
        .windows(4)
        .enumerate()
        .filter_map(|(at, bytes)| {
            (bytes[..2] == [0x60, 0xea] && bytes[2..] != [0, 0]).then_some(at)
        })
        .collect::<Vec<_>>()
    {
        damaged[after_the_archive_header + header + 10] ^= 1;
    }
    damaged
}

fn assert_each_is_named(fixture: &Fixture, requirement: &str, all: &[(Vec<u8>, &str)]) {
    for (left, how) in all {
        let seen = fixture.seen(left);
        assert_eq!(
            seen.content_named(),
            [(&json!("arj-archive"), &json!("damage"))],
            "{requirement}: {how}"
        );
        assert_eq!(seen.verdict(), "incomplete", "{requirement}: {how}");
    }
}

#[test]
fn what_an_arj_behind_a_program_holds_beyond_the_reference_s_end_is_named() {
    const REQUIREMENT: &str =
        "What An ARJ Behind A Program Holds Beyond The Reference's End Is Named";
    let fixture = Fixture::new("arj-self-extracting-left", "");
    let entry = file_without_a_finding();
    let whole = archive_of_two_files();
    let main_length = main_header(b"").len();
    let second_file_at = main_length + entry.bytes().len();
    let mut size_lost = whole.clone();
    size_lost[second_file_at + 2..second_file_at + 4].fill(0);
    let with_bytes_behind_its_texts = entry.clone().commented(b"some words\0and more");
    let mut size_of_a_longer_header_lost =
        arj_archive(&[entry.clone(), with_bytes_behind_its_texts]);
    size_of_a_longer_header_lost[second_file_at + 2..second_file_at + 4].fill(0);
    let mut size_changed_and_name_lost = whole.clone();
    size_changed_and_name_lost[2] = 31;
    let of_no_files = arj_archive(&[]);
    let shifted = [&whole[..20], b"x", &whole[20..]].concat();
    let cut_out = [&whole[..main_length - 4], &whole[main_length - 3..]].concat();
    let mut runs_off = main_header(b"");
    runs_off[main_length - 2] = 200;
    let named = [
        (
            behind_a_program(&[&runs_off, &entry.bytes()]),
            "extended headers past the end",
        ),
        (
            behind_a_program(&[&whole, &shifted]),
            "a byte too many in a second",
        ),
        (
            behind_a_program(&[&whole, b"x", &entry.bytes()]),
            "a file behind a byte",
        ),
        (behind_a_program(&[&cut_out]), "a byte of the check missing"),
        (
            behind_a_program(&[&size_lost]),
            "a file header without its size",
        ),
        (
            behind_a_program(&[&size_of_a_longer_header_lost]),
            "a header of more than its texts without its size",
        ),
        (
            behind_a_program(&[&whole, &entry.bytes(), &END_MARK]),
            "a file",
        ),
        (
            behind_a_program(&[&whole, &archive_no_signature_recognises()]),
            "an archive nothing recognises",
        ),
        (
            behind_a_program(&[&of_no_files, &entry.bytes(), &END_MARK]),
            "a file behind an archive of none",
        ),
        (
            behind_a_program(&[&size_changed_and_name_lost]),
            "an archive whose own header is damaged",
        ),
    ];
    assert_each_is_named(&fixture, REQUIREMENT, &named);
}

#[test]
fn what_stands_far_behind_an_arj_behind_a_program_is_named() {
    const REQUIREMENT: &str =
        "What An ARJ Behind A Program Holds Beyond The Reference's End Is Named";
    let fixture = Fixture::new("arj-self-extracting-far", "");
    let entry = file_without_a_finding();
    let whole = archive_of_two_files();
    let unmarked = archive_no_signature_recognises();
    let filler = unremarkable(70_000);
    let long = main_header_extended_by(&unremarkable(4_000));
    let mut long_size_changed = long.clone();
    long_size_changed[2] = 31;
    let mut long_unmarked = long;
    long_unmarked[0] = 0;
    let holding_two_finds = main_header_extended_by(
        &[
            &recognised_without_a_header()[..],
            &filler[..5_000],
            &entry.bytes(),
        ]
        .concat(),
    );
    let named = [
        (
            behind_a_program(&[&whole, &filler, &unmarked]),
            "an archive nothing recognises far behind",
        ),
        (
            behind_a_program(&[&whole, &unmarked, &filler, &whole]),
            "an archive nothing recognises before one a signature does",
        ),
        (
            behind_a_program(&[&whole, &filler, &entry.bytes(), &END_MARK]),
            "a file far behind",
        ),
        (
            behind_a_program(&[&whole, b"MSCF\0\0\0\0 and words", &filler, &entry.bytes()]),
            "a file behind the mark of another kind",
        ),
        (
            behind_a_program(&[&long_size_changed, &entry.bytes(), &END_MARK]),
            "a long main header of another size",
        ),
        (
            behind_a_program(&[&whole, &long_unmarked, &entry.bytes(), &END_MARK]),
            "a long main header without its mark",
        ),
        (
            behind_a_program(&[
                &recognised_without_a_header(),
                &filler,
                &recognised_without_a_header(),
                &filler,
                &entry.bytes(),
            ]),
            "a file behind the second of two that are no archives",
        ),
        (
            behind_a_program(&[
                &recognised_without_a_header(),
                &filler,
                &entry.bytes(),
                &whole,
            ]),
            "a file before an archive",
        ),
        (
            behind_a_program(&[&holding_two_finds, &END_MARK, b" and words"]),
            "a file in a header another find lies in",
        ),
    ];
    assert_each_is_named(&fixture, REQUIREMENT, &named);
}

#[test]
fn what_stands_behind_another_archive_that_was_opened_is_named() {
    const REQUIREMENT: &str =
        "What An ARJ Behind A Program Holds Beyond The Reference's End Is Named";
    let fixture = Fixture::new("arj-behind-others-opened", "");
    let whole = archive_of_two_files();
    let file = file_without_a_finding().bytes();
    let mut unmarked = archive_of_two_files();
    unmarked[0] = 0;
    let others = [
        ("a zip", zip_storing(&whole)),
        ("a cabinet", cabinet_storing(&whole)),
    ];
    let mut named = Vec::new();
    for (left, what) in [
        (archive_no_signature_recognises(), "nothing recognises"),
        (unmarked, "without its mark"),
        (file, "of a file alone"),
    ] {
        for (kind, other) in &others {
            named.push((
                behind_a_program(&[&whole, other, &left]),
                format!("{what}, behind {kind} that stores an archive"),
            ));
            named.push((
                behind_a_program(&[other, b"x", &left]),
                format!("{what}, behind {kind} alone"),
            ));
            named.push((
                behind_a_program(&[&whole, &left, other]),
                format!("{what}, before {kind}"),
            ));
        }
    }
    named.push((
        behind_a_program(
            &[&archive_the_format_does_not_allow_before_a_damaged_header(
                29,
            )],
        ),
        "an archive header that holds and states too short a first part".to_owned(),
    ));
    let mut cabinet_without_its_length = cabinet_storing(b"words");
    cabinet_without_its_length[8..12].fill(0);
    for (other, what) in [
        (seven_zip_of_no_files(), "an archive"),
        (cabinet_without_its_length, "a cabinet"),
    ] {
        named.push((
            behind_a_program(&[&whole, &other, &archive_no_signature_recognises()]),
            format!("behind {what} that states no end"),
        ));
    }
    let of_no_files = arj_archive(&[]);
    let without_its_mark_and_size = &file_without_a_finding().bytes()[4..];
    let file_of_no_bytes = Entry::stored("a", b"").bytes();
    for (parts, how) in [
        (
            [&whole[..], b"x", &file_of_no_bytes, &END_MARK].concat(),
            "a file of no bytes and an end mark",
        ),
        (
            [&main_header_extended_by(&of_no_files)[..], &END_MARK].concat(),
            "an archive within the extended header of one of no files",
        ),
        (
            [
                &main_header_extended_by(&zip_storing(&whole))[..],
                &END_MARK,
            ]
            .concat(),
            "an extended header that holds an archive that is opened",
        ),
        (
            [&of_no_files[..], without_its_mark_and_size].concat(),
            "a header without its size behind an archive of no files",
        ),
    ] {
        named.push((behind_a_program(&[&parts]), how.to_owned()));
    }
    for (kind, other) in &others {
        let around = file_without_a_finding().commented(other).bytes();
        named.push((
            behind_a_program(&[&whole, &around]),
            format!("a file whose header reaches over {kind}"),
        ));
    }
    let named: Vec<(Vec<u8>, &str)> = named
        .iter()
        .map(|(left, how)| (left.clone(), how.as_str()))
        .collect();
    assert_each_is_named(&fixture, REQUIREMENT, &named);
}

#[test]
fn what_an_arj_file_leaves_behind_its_end_is_named_once() {
    const REQUIREMENT: &str =
        "What An ARJ Behind A Program Holds Beyond The Reference's End Is Named";
    let fixture = Fixture::new("arj-file-with-another-behind", "");
    let behind = archive_the_format_does_not_allow_before_a_damaged_header(29);
    let seen = fixture.seen(&[archive_of_two_files(), behind].concat());
    assert_eq!(seen.content_named(), [], "{REQUIREMENT}");
    assert_eq!(seen.limits(), ["damaged-structure"], "{REQUIREMENT}");
    assert_eq!(seen.verdict(), "incomplete", "{REQUIREMENT}");
}

#[test]
fn archives_a_type_signature_recognises_behind_an_arj_leave_no_finding() {
    const REQUIREMENT: &str =
        "What An ARJ Behind A Program Holds Beyond The Reference's End Is Named";
    let fixture = Fixture::new("arj-self-extracting-many", "");
    let whole = archive_of_two_files();
    let of_no_files = arj_archive(&[]);
    let filler = unremarkable(70_000);
    for (read, how) in [
        (behind_a_program(&[&whole, &whole]), "a second archive"),
        (
            behind_a_program(&[&whole, b"x", &whole]),
            "a byte before a second",
        ),
        (
            behind_a_program(&[&of_no_files, &of_no_files]),
            "two of no files",
        ),
        (
            behind_a_program(&[&whole, b"\x60\xea and words"]),
            "a mark alone",
        ),
        (
            behind_a_program(&[&whole, &filler, &whole]),
            "a second archive far behind",
        ),
        (
            behind_a_program(&[&recognised_without_a_header(), &filler, &whole]),
            "an archive behind one that is none",
        ),
        (
            behind_a_program(&[&whole, &marks_close_together(9_000)]),
            "marks close together",
        ),
        (
            behind_a_program(&[&whole, b"some words", &whole, &filler, &whole]),
            "three archives with other bytes between them",
        ),
        (
            behind_a_program(&[
                &whole,
                &zip_storing(&whole),
                b"words",
                &cabinet_storing(&whole),
                &whole,
            ]),
            "archives stored in others that are opened",
        ),
        (
            behind_a_program(&[
                &main_header_extended_by(b"words"),
                &END_MARK,
                &of_no_files,
                &whole,
                &of_no_files,
            ]),
            "several of no files",
        ),
    ] {
        assert_eq!(
            fixture.seen(&read).verdict(),
            "clean",
            "{REQUIREMENT}: {how}"
        );
    }
}

#[test]
fn an_arj_behind_a_program_the_databases_or_a_limit_leave_out_is_named() {
    const REQUIREMENT: &str =
        "What An ARJ Behind A Program Holds Beyond The Reference's End Is Named";
    let whole = archive_of_two_files();
    let switched_off = Fixture::without_arj("arj-switched-off");
    let seen = switched_off.seen(&behind_a_program(&[&whole]));
    assert_eq!(
        seen.content_named(),
        [(&json!("arj-archive"), &json!("database-switch"))],
        "{REQUIREMENT}"
    );
    let seen = switched_off.seen(&behind_a_program(&[
        &cabinet_storing(&whole),
        &file_without_a_finding().bytes(),
    ]));
    assert_eq!(
        seen.content_named(),
        [(&json!("arj-archive"), &json!("database-switch"))],
        "{REQUIREMENT}"
    );
    let past_the_count = [
        recognised_without_a_header().repeat(30),
        unremarkable(3_000),
        whole,
    ]
    .concat();
    assert_eq!(
        switched_off
            .seen(&behind_a_program(&[&past_the_count]))
            .content_named(),
        [(
            &json!("object-found-past-the-recorded-count"),
            &json!("limit")
        )],
        "{REQUIREMENT}"
    );
    let fixture = Fixture::new("arj-self-extracting-limited", "");
    let hostile = behind_a_program(&[
        &recognised_without_a_header(),
        &marks_close_together(1_000_000),
        &file_without_a_finding().bytes(),
    ]);
    let seen = fixture.seen_with(&hostile, &[], &["--limits.extra-content-work=1ms"]);
    assert_eq!(seen.verdict(), "incomplete", "{REQUIREMENT}");
    assert!(
        seen.native["findings"]
            .to_string()
            .contains("extra-content-work"),
        "{REQUIREMENT}"
    );
}

#[test]
fn marks_of_no_arj_past_the_recorded_count_name_nothing_and_hide_no_arj() {
    const REQUIREMENT: &str =
        "Marks Of No ARJ Past The Recorded Count Name Nothing And Hide No ARJ";
    let fixture = Fixture::new("arj-marks-past-the-count", "");
    let what = json!("object-found-past-the-recorded-count");
    let cause = json!("limit");
    let marks = |count| recognised_without_a_header().repeat(count);
    let whole = archive_of_two_files();
    let mut damaged = whole.clone();
    damaged[4 + 5] ^= 1;
    let starts: [(&str, Vec<u8>); 4] = [
        ("a program", program()),
        ("a picture", b"GIF89a and more".to_vec()),
        ("a recording", b"ID3\x03 and more".to_vec()),
        ("other data", b"\x91\x92\x93 and more".to_vec()),
    ];
    for (name, start) in starts {
        for count in [11, 30, 3_000] {
            let seen = fixture.seen(&[&start[..], &marks(count)].concat());
            assert_eq!(seen.verdict(), "clean", "{REQUIREMENT}: {count}, {name}");
            assert!(seen.content_named().is_empty(), "{REQUIREMENT}: {name}");
            for (archive, behind) in [
                (&whole, 0),
                (&whole, 3_000),
                (&damaged, 3_000),
                (&cabinet_storing(&unremarkable(900)), 0),
            ] {
                let file = [&start[..], &marks(count), archive, &marks(behind)].concat();
                let seen = fixture.seen(&file);
                assert_eq!(
                    seen.content_named(),
                    [(&what, &cause)],
                    "{REQUIREMENT}: {count} before, {behind} behind, {name}"
                );
                assert_eq!(seen.verdict(), "incomplete", "{REQUIREMENT}: {name}");
            }
        }
    }
    for mark in [
        &b"MSCF\0\0\0\0 and nothing"[..],
        b"7z\xbc\xaf'\x1c\0\x04\xff\xff\xff\xff junk",
    ] {
        let marks_alone = [&b"GIF89a"[..], &mark.repeat(10)].concat();
        let seen = fixture.seen(&marks_alone);
        assert_eq!(seen.verdict(), "clean", "{REQUIREMENT}");
        let seen = fixture.seen(&[&marks_alone, &whole[..]].concat());
        assert_eq!(seen.content_named(), [(&what, &cause)], "{REQUIREMENT}");
        assert_eq!(seen.verdict(), "incomplete", "{REQUIREMENT}");
    }
    let hostile = [&b"GIF89a"[..], &marks(30), &marks_close_together(1_000_000)].concat();
    let seen = fixture.seen_with(&hostile, &[], &["--limits.extra-content-work=1ms"]);
    assert_eq!(seen.verdict(), "incomplete", "{REQUIREMENT}");
    let named = seen.native["findings"].to_string();
    assert!(
        named.contains("extra-content-work"),
        "{REQUIREMENT}: {named}"
    );
}

#[test]
fn an_arj_with_one_byte_of_a_header_changed_is_never_clean() {
    const REQUIREMENT: &str =
        "What An ARJ Behind A Program Holds Beyond The Reference's End Is Named";
    let fixture = Fixture::new("arj-one-byte", "");
    let long = main_header_extended_by(&unremarkable(4_000));
    let first = Entry::compressed("first.txt", 1, &first());
    let archive = arj_archive(&[file_without_a_finding(), first.clone()]);
    let first_at = archive.len() - END_MARK.len() - first.bytes().len();
    let basic = 0..main_header(b"").len();
    let headers: Vec<usize> = basic
        .clone()
        .chain(first_at..first_at + first.header_length())
        .collect();
    never_clean_with_a_byte_changed(&fixture, REQUIREMENT, &[], &archive, &headers);

    let behind_a_long_header = [&long[..], &first.bytes(), &END_MARK].concat();
    let long_header: Vec<usize> = basic
        .chain([1_000, long.len() - 4, long.len() - 1])
        .collect();
    for before in [Vec::new(), archive_of_two_files()] {
        never_clean_with_a_byte_changed(
            &fixture,
            REQUIREMENT,
            &before,
            &behind_a_long_header,
            &long_header,
        );
    }
}

fn never_clean_with_a_byte_changed(
    fixture: &Fixture,
    requirement: &str,
    before: &[u8],
    archive: &[u8],
    bytes: &[usize],
) {
    for host in [Vec::new(), program()] {
        for &at in bytes {
            for value in [0, 1, archive[at] ^ 1, archive[at] ^ 0x80] {
                let recognised_only_by = before.is_empty()
                    && (matches!(at, 0 | 1) || (!host.is_empty() && matches!(at, 9 | 10)));
                if value == archive[at] || recognised_only_by {
                    continue;
                }
                let mut changed = archive.to_vec();
                changed[at] = value;
                let seen = fixture.seen(&[&host[..], before, &changed].concat());
                assert_ne!(
                    seen.verdict(),
                    "clean",
                    "{requirement}: byte {at} as {value} behind {} bytes",
                    host.len() + before.len()
                );
            }
        }
    }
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
    let packed_of_another_check = arj_archive(&[
        Entry::compressed("first.txt", 1, &first),
        last.clone().listing_another_check(),
    ]);
    let mut extended_check_fails = arj_archive(&[
        Entry::compressed("first.txt", 1, &first),
        last.clone().extended_by(b"some text"),
    ]);
    let extended_at = extended_check_fails
        .windows(9)
        .position(|bytes| bytes == b"some text");
    extended_check_fails[extended_at.unwrap()] ^= 1;
    let one_more = u32::try_from(contents.len() + 1).unwrap();
    let packed_of_another_size = arj_archive(&[
        Entry::compressed("first.txt", 1, &first),
        last.clone().declaring(one_more - 2),
    ]);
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
        (&packed_of_another_size, "a packed file of another size"),
        (&packed_of_another_check, "a packed file of another check"),
        (&extended_check_fails, "an extended header's check fails"),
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

    a_file_that_starts_with_an_end_mark_is_named_where_a_header_stands_behind_it(&fixture);
}

fn a_file_that_starts_with_an_end_mark_is_named_where_a_header_stands_behind_it(fixture: &Fixture) {
    const REQUIREMENT: &str = "A Damaged ARJ Is Never Clean";
    let words = b" words of a file, `\xea and more of its words".repeat(20);
    let mut check_fails = Entry::stored("a", &unremarkable(300)).bytes();
    check_fails[12] ^= 1;
    let of_no_archive = |behind: &[u8]| [&END_MARK[..], &words, behind, &words].concat();
    for (contents, verdict) in [
        (END_MARK.to_vec(), "clean"),
        (of_no_archive(b""), "clean"),
        (of_no_archive(&check_fails), "incomplete"),
        (of_no_archive(&main_header(b"")), "incomplete"),
    ] {
        let seen = fixture.seen(&contents);
        assert_eq!(
            seen.verdict(),
            verdict,
            "{REQUIREMENT}: {} bytes",
            contents.len()
        );
    }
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

    let attributes = arj_archive(&[Entry::stored("a", &contents).extended_by(b"E packed")]);
    assert_eq!(
        fixture.seen(&attributes).limits(),
        ["undecoded-compression"],
        "{REQUIREMENT}"
    );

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
    let entry = Entry::stored("a", &contents);
    let archive = arj_archive(std::slice::from_ref(&entry));
    for between in [1, 3_000, 65_506, 65_535, 65_536, 200_000] {
        let damaged_behind = [
            &archive[..],
            &unremarkable(between)[..between],
            &entry.bytes(),
        ]
        .concat();
        assert_eq!(
            fixture.seen(&damaged_behind).limits(),
            ["damaged-structure"],
            "{REQUIREMENT}: {between} bytes between"
        );
    }
    let mut of_no_files_and_a_failing_check = arj_archive(&[]);
    of_no_files_and_a_failing_check[main_header(b"").len() - 3] ^= 1;
    let behind_another = [archive, of_no_files_and_a_failing_check.clone()].concat();
    for file in [of_no_files_and_a_failing_check, behind_another] {
        assert_eq!(
            fixture.seen(&file).verdict(),
            "incomplete",
            "{REQUIREMENT}: an archive whose own check fails"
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

    let last_long = Entry::compressed("long", 4, &unremarkable(400_000));
    let many_behind_the_end = |of_the_first: &[u8]| {
        [
            arj_archive(&[Entry::stored("a", of_the_first)]),
            arj_archive(&vec![last_long.clone(); 8]),
        ]
        .concat()
    };
    let briefly = ["--limits.extra-content-work=1ms"];
    let nothing_in_it = many_behind_the_end(&unremarkable(300));
    let seen = fixture.seen_with(&nothing_in_it, &[], &briefly);
    assert_eq!(seen.verdict(), "incomplete", "{REQUIREMENT}");
    assert!(
        seen.native["findings"]
            .to_string()
            .contains("extra-content-work"),
        "{REQUIREMENT}"
    );
    let first_detected = many_behind_the_end(&first());
    let seen = fixture.seen_with(&first_detected, &[], &briefly);
    assert_eq!(seen.verdict(), "detected", "{REQUIREMENT}");
}

#[test]
fn damaged_arj_archives_hold_what_the_reference_scanner_reads_in_them() {
    const REQUIREMENT: &str = "A Damaged ARJ Is Never Clean";
    const READ_ALIKE_BY_THE_REFERENCE_SCANNER: &str =
        "ea8ac3620f0a14675f4e2e8dd9549f0b925d1bca746011c6c028f25e50a165cd";
    let fixture = Fixture::new("arj-damaged-many", "");
    let mut numbers = 0x2545_f491_u32;
    let mut below = |bound: usize| {
        numbers ^= numbers << 13;
        numbers ^= numbers >> 17;
        numbers ^= numbers << 5;
        usize::try_from(numbers).unwrap() % bound
    };
    let mut read = Sha256::new();
    for number in 0..400 {
        let entries: Vec<Entry> = (0..3)
            .map(|_| {
                let contents = unremarkable(200 + below(3_000));
                Entry::compressed("name", [1, 4, 2, 0][below(4)], &contents)
            })
            .collect();
        let mut archive = arj_archive(&entries);
        let first_data = main_header(b"").len() + entries[0].header_length();
        for _ in 0..=below(3) {
            let at = if number % 2 == 0 {
                first_data + below(48)
            } else {
                below(archive.len())
            };
            archive[at] = u8::try_from(below(256)).unwrap();
        }
        let seen = fixture.seen(&archive);
        for object in &seen.objects {
            read.update(object["sha256"].as_str().unwrap());
        }
        read.update([u8::from(seen.verdict() == "clean")]);
    }
    assert_eq!(
        lowercase_hex(&read.finalize()),
        READ_ALIKE_BY_THE_REFERENCE_SCANNER,
        "{REQUIREMENT}"
    );
}
