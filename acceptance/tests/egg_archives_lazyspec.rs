#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/archive_damage.rs"]
mod archive_damage;
#[path = "builders/egg_archive.rs"]
mod egg_archive;
#[path = "builders/randomised_bzip2.rs"]
#[allow(dead_code)]
mod randomised_bzip2;

use std::io::Write as _;
use std::path::Path;

use acceptance::bzip2_files::{bzip2_file, bzip2_file_of_coded_runs};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use archive_damage::{AfterACountOfNone, Numbers, ReadInAll, contents_of};
use egg_archive::{
    Block, DEFLATE, END_MARK, EncryptionSize, Entry, FIELDS_OF_A_FILE, FIELDS_OF_AN_ARCHIVE,
    NameSize, STORED, comment, dummy_record, egg_archive, egg_archive_commented_in_its_head,
    encrypted_comment, head, head_holding_every_field, head_of_a_solid_archive, solid_egg_archive,
    solid_egg_archive_of, volume_of_an_egg, with_the_first_field_ending_at,
};
use randomised_bzip2::randomised_bzip2_file;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:45474741:EGG:CL_TYPE_ANY:CL_TYPE_EGG
1:*:454747410001:EGG-SFX:CL_TYPE_ANY:CL_TYPE_EGGSFX
";
const BODIES: &str = "\
Test.First:0:*:4649525354424f4459
Test.Second:0:*:5345434f4e44424f4459
Test.Beside:0:0:424553494445424f4459
";
const FIRST: &str = "Test.First.UNOFFICIAL";
const SECOND: &str = "Test.Second.UNOFFICIAL";
const BESIDE: &str = "Test.Beside.UNOFFICIAL";
const BZIP2: u8 = 2;
const AZO: u8 = 3;
const LZMA: u8 = 4;
const HEADER_BYTES_RECOGNISED_AS_AN_EGG: usize = 4;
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
        let compiled = compile(&databases, &directory, "egg").unwrap();
        Self {
            directory,
            compiled,
        }
    }

    fn seen(&self, contents: &[u8]) -> Seen {
        self.seen_with(contents, &[])
    }

    fn seen_with(&self, contents: &[u8], reported: &[&str]) -> Seen {
        let directory: &Path = &self.directory;
        let input = directory.join("input");
        write_file(&input, contents).unwrap();
        let options = [&["--every-match"], reported].concat();
        Seen {
            objects: comparison_report_objects(&self.compiled.image, &options, &input, directory)
                .unwrap(),
            native: native_scan(
                &self.compiled.image,
                &["--matching.every-match=true"],
                &input,
            )
            .unwrap(),
        }
    }
}

impl Fixture {
    fn verdict_of(&self, contents: &[u8]) -> Value {
        let input = self.directory.join("input");
        write_file(&input, contents).unwrap();
        let native = native_scan(&self.compiled.image, &[], &input).unwrap();
        native["verdict"].clone()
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

fn lzma(contents: &[u8]) -> Vec<u8> {
    lzma_ending(contents, EndMarker::Absent)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndMarker {
    Absent,
    Present,
}

fn lzma_ending(contents: &[u8], end_marker: EndMarker) -> Vec<u8> {
    let mut options = lzma_rust2::LzmaOptions::with_preset(6);
    options.dict_size = 1 << 16;
    let properties = options.get_props();
    let mut writer = lzma_rust2::LzmaWriter::new_no_header(
        Vec::new(),
        &options,
        end_marker == EndMarker::Present,
    )
    .unwrap();
    writer.write_all(contents).unwrap();
    let mut packed = vec![4, 0x41, 5, 0, properties];
    packed.extend_from_slice(&options.dict_size.to_le_bytes());
    packed.extend_from_slice(&writer.finish().unwrap());
    packed
}

fn block(method: u8, contents: &[u8]) -> Block {
    match method {
        STORED => Block::stored(contents),
        DEFLATE => Block::deflated(contents),
        BZIP2 => Block::packed_as(BZIP2, contents, bzip2_file(contents)),
        _ => Block::packed_as(LZMA, contents, lzma(contents)),
    }
}

fn each_change(archive: &[u8], at: usize) -> [Vec<u8>; 3] {
    let (before, after) = archive.split_at(at);
    let changed = [before, &[after[0] ^ 0x10], &after[1..]].concat();
    let taken_out = [before, &after[1..]].concat();
    let doubled = [before, &after[..1], after].concat();
    [changed, taken_out, doubled]
}

#[test]
fn an_eggs_files_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "An EGG's Files Are Scanned As Objects Of Their Own";
    let fixture = Fixture::new("egg-files", "");
    let long = text_holding(b"FIRSTBODY", "a file longer than the window", LONG);
    let second = second();
    let (start, rest) = long.split_at(30_000);
    for methods in [
        [STORED, STORED],
        [DEFLATE, DEFLATE],
        [BZIP2, BZIP2],
        [LZMA, LZMA],
        [STORED, LZMA],
        [LZMA, DEFLATE],
    ] {
        let archive = egg_archive(&[
            Entry::of("first.txt", vec![block(methods[0], &long)]),
            Entry::stored("tiny", b"12345"),
            Entry::of("empty", Vec::new()),
            Entry::of(
                "in two",
                vec![block(methods[0], start), block(methods[1], rest)],
            ),
            Entry::stored("second.txt", &second),
        ]);

        let seen = fixture.seen(&archive);

        assert_eq!(seen.objects[0]["type"], "CL_TYPE_EGG", "{REQUIREMENT}");
        let in_order: [&[u8]; 3] = if methods.contains(&LZMA) && methods[0] != LZMA {
            [&long, &second, &long]
        } else if methods.contains(&LZMA) {
            [&second, &long, &long]
        } else {
            [&long, &long, &second]
        };
        assert_eq!(
            seen.members(),
            hashes(&in_order),
            "{REQUIREMENT}: methods {methods:?}"
        );
        assert_eq!(seen.found_on(&long), [FIRST], "{REQUIREMENT}: {methods:?}");
        assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}");
        assert!(seen.limits().is_empty(), "{REQUIREMENT}: {methods:?}");

        let without = egg_archive(&[Entry::of("a", vec![block(methods[1], &unremarkable(LONG))])]);
        assert_eq!(fixture.seen(&without).verdict(), "clean", "{REQUIREMENT}");
    }

    let first = text_holding(b"FIRSTBODY", "a randomised block", 1_000);
    let packed = randomised_bzip2_file(&first);
    let archive = egg_archive(&[Entry::of(
        "first.txt",
        vec![Block::packed_as(BZIP2, &first, packed)],
    )]);
    let seen = fixture.seen(&archive);
    assert_eq!(seen.found_on(&first), [FIRST], "{REQUIREMENT}: randomised");
    assert!(seen.limits().is_empty(), "{REQUIREMENT}: randomised");

    let no_bytes = |method, packed: Vec<u8>| Block::packed_as(method, b"", packed);
    let of_each_length: Vec<Entry> = (20..60)
        .map(|length| {
            let contents = unremarkable(length);
            let packed = lzma_ending(&contents, EndMarker::Present);
            Entry::of("a", vec![Block::packed_as(LZMA, &contents, packed)])
        })
        .collect();
    let seen = fixture.seen(&egg_archive(&of_each_length));
    assert_eq!(seen.members().len(), 40, "{REQUIREMENT}: end markers");
    assert_eq!(seen.verdict(), "clean", "{REQUIREMENT}: end markers");
    let of_no_bytes = Entry::of("a", vec![no_bytes(DEFLATE, vec![3, 0])]);
    for (many, how) in [
        (
            of_each_length.iter().cloned().cycle().take(2_000).collect(),
            "many end markers",
        ),
        (vec![of_no_bytes; 2_000], "many empty blocks"),
    ] {
        let verdict = fixture.verdict_of(&egg_archive(&many));
        assert_eq!(verdict, "clean", "{REQUIREMENT}: {how}");
    }

    for (block, how) in [
        (
            Block::deflated(&[0; 8_200]),
            "bytes waiting as the input ends",
        ),
        (no_bytes(DEFLATE, vec![3, 0]), "an empty deflated block"),
        (no_bytes(BZIP2, bzip2_file(b"")), "an empty bzip2 block"),
        (no_bytes(LZMA, lzma(b"")), "an empty LZMA block"),
    ] {
        let seen = fixture.seen(&egg_archive(&[Entry::of("a", vec![block])]));
        assert!(seen.limits().is_empty(), "{REQUIREMENT}: {how}");
        assert_eq!(seen.verdict(), "clean", "{REQUIREMENT}: {how}");
    }
}

#[test]
fn an_egg_file_is_read_whatever_its_name_and_its_own_fields_hold() {
    const REQUIREMENT: &str = "An EGG's Files Are Scanned As Objects Of Their Own";
    let fixture = Fixture::new("egg-fields", "");
    let first = first();
    let second = second();
    let file = Entry::deflated("first.txt", &first);
    let last = Entry::deflated("second.txt", &second);
    for (file, how) in [
        (
            file.clone()
                .named_under_a_parent("a", NameSize::OfTheNameAlone),
            "a parent its size leaves out",
        ),
        (
            file.clone()
                .named_under_a_parent("a", NameSize::OfTheNameAndWhatStandsBeforeIt),
            "a parent its size counts",
        ),
        (
            file.clone()
                .named_in_a_code_page("a", NameSize::OfTheNameAndWhatStandsBeforeIt),
            "a code page its size counts",
        ),
        (
            file.holding_the_field_of_a_solid_archive(),
            "a solid archive's field",
        ),
    ] {
        let seen = fixture.seen(&egg_archive(&[file, last.clone()]));
        assert_eq!(seen.found_on(&first), [FIRST], "{REQUIREMENT}: {how}");
        assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}: {how}");
        assert!(
            seen.limits().is_empty(),
            "{REQUIREMENT}: {how}: {:?}",
            seen.limits()
        );
    }
}

#[test]
fn an_eggs_files_the_reference_scanner_does_not_decode_take_nothing_from_the_others() {
    const REQUIREMENT: &str = "An EGG's Files Are Scanned As Objects Of Their Own";
    let fixture = Fixture::new("egg-extra", "");
    let large = unremarkable(LONG);
    let first = first();
    let second = second();
    let of_lzma = |contents: &[u8]| Entry::of("a", vec![block(LZMA, contents)]);
    let archive = egg_archive(&[
        of_lzma(&large),
        of_lzma(&first),
        Entry::of("a", vec![block(DEFLATE, &large), block(LZMA, &first)]),
        Entry::deflated("second.txt", &second),
    ]);
    let room = (archive.len() + 1_000).to_string();
    for limit in [["--max-files", "2"], ["--max-scan-size", &room]] {
        let seen = fixture.seen_with(&archive, &limit);
        assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}: {limit:?}");
    }

    let wrong = Block::packed_as(LZMA, &unremarkable(first.len()), lzma(&first));
    let seen = fixture.seen(&egg_archive(&[Entry::of("a", vec![wrong])]));
    assert!(seen.members().is_empty(), "{REQUIREMENT}");
    assert_eq!(seen.limits(), ["damaged-structure"], "{REQUIREMENT}");
}

#[test]
fn each_egg_file_is_tested_against_container_signatures_by_its_name_sizes_encryption_and_position()
{
    const REQUIREMENT: &str = "Each EGG File Is Tested Against Container Signatures By Its Name, Sizes, Encryption And Position";
    let first = first();
    let blocks = [Block::deflated(&first), Block::stored(b"and more")];
    let packed: usize = blocks.iter().map(Block::packed_size).sum();
    let signatures = format!(
        "\
Test.Packed:CL_TYPE_EGG:*:^dir.first\\.txt$:{packed}:{sum}:0:1:*:
Test.Encrypted:CL_TYPE_EGG:*:^encrypted$:{size}:{size}:1:2:*:
Test.Unknown:CL_TYPE_EGG:*:^unknown$:{size}:{size}:0:3:*:
Test.Tiny:CL_TYPE_EGG:*:^tiny$:5:5:0:4:*:
Test.Refused:CL_TYPE_EGG:*:^refused$:1:200000000:0:5:*:
Test.Short:CL_TYPE_EGG:*:^short$:0:0:0:6:*:
Test.Beside:CL_TYPE_EGG:*:*:*:*:*:7:*:
",
        sum = first.len() + b"and more".len(),
        size = first.len(),
    );
    let fixture = Fixture::new("egg-container-signatures", &signatures);
    let archive = egg_archive(&[
        Entry::of("dir\\first.txt", blocks.to_vec()),
        Entry::stored("encrypted", &first).encrypted(EncryptionSize::OfTheWholeField),
        Entry::of(
            "unknown",
            vec![Block::packed_as(AZO, &first, first.clone())],
        ),
        Entry::stored("tiny", b"12345"),
        Entry::of(
            "refused",
            vec![Block::packed_as(DEFLATE, b"", vec![0]).declaring(200_000_000)],
        ),
        Entry::of("short\0.txt", Vec::new()),
    ]);

    let seen = fixture.seen(&archive);

    let mut names = detections(&seen.objects[0]);
    names.retain(|name| name != FIRST);
    names.sort_unstable();
    names.dedup();
    let wanted: Vec<String> = ["Encrypted", "Packed", "Refused", "Short", "Tiny", "Unknown"]
        .iter()
        .map(|name| format!("Test.{name}.UNOFFICIAL"))
        .collect();
    assert_eq!(names, wanted, "{REQUIREMENT}");
}

#[test]
fn the_files_of_a_solid_egg_are_scanned() {
    const REQUIREMENT: &str = "The Files Of A Solid EGG Are Scanned";
    let first = first();
    let second = second();
    let last = unremarkable(700);
    let signatures = format!(
        "Test.Listed:CL_TYPE_EGG:*:^second$:0:{}:0:2:*:\n",
        second.len()
    );
    let fixture = Fixture::new("egg-solid", &signatures);
    let files: [(&str, &[u8]); 3] = [("first", &first), ("second", &second), ("last", &last)];
    let run = [first.as_slice(), &second, &last].concat();
    let (start, rest) = run.split_at(first.len() + second.len() + 9);
    let blocks = [block(LZMA, start), block(DEFLATE, rest)];

    let seen = fixture.seen(&solid_egg_archive(&files, &blocks));

    assert_eq!(
        seen.members(),
        hashes(&[&first, &second, &last]),
        "{REQUIREMENT}"
    );
    assert_eq!(seen.found_on(&first), [FIRST], "{REQUIREMENT}");
    assert!(
        seen.found().contains(&"Test.Listed.UNOFFICIAL".to_owned()),
        "{REQUIREMENT}"
    );
    assert!(seen.limits().is_empty(), "{REQUIREMENT}");

    let wrong = Block::packed_as(DEFLATE, b"other bytes", egg_archive::deflated(rest));
    let seen = fixture.seen(&solid_egg_archive(&files, &[block(LZMA, start), wrong]));
    assert_eq!(seen.found_on(&first), [FIRST], "{REQUIREMENT}");
    assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}");
    assert_eq!(seen.limits(), ["damaged-structure"], "{REQUIREMENT}");

    let without_its_block =
        Entry::of("a", Vec::new()).declaring(u64::try_from(first.len()).unwrap());
    let with_its_block = Entry::deflated("second", &second);
    let solid = |files: &[Vec<u8>]| {
        [
            head_of_a_solid_archive(&[]),
            files.concat(),
            END_MARK.to_vec(),
        ]
        .concat()
    };
    let of_no_bytes = Entry::of("a", Vec::new());
    let alone = solid(&[without_its_block.bytes()]);
    let before_one_of_no_bytes = solid(&[without_its_block.bytes(), of_no_bytes.bytes()]);
    let behind_another = solid(&[with_its_block.bytes(), without_its_block.bytes()]);
    let before_another_archive = [
        alone.clone(),
        egg_archive(std::slice::from_ref(&with_its_block)),
    ]
    .concat();
    for (archive, found, how) in [
        (&alone, [].as_slice(), "alone"),
        (&before_one_of_no_bytes, &[], "before a file of no bytes"),
        (&behind_another, &[SECOND], "behind a file with its bytes"),
        (&before_another_archive, &[SECOND], "before another archive"),
    ] {
        let seen = fixture.seen(archive);
        assert_eq!(seen.limits(), ["damaged-structure"], "{REQUIREMENT}: {how}");
        for name in found {
            assert!(
                seen.found().contains(&(*name).to_owned()),
                "{REQUIREMENT}: {how}"
            );
        }
    }
    let seen = fixture.seen(&solid(&[
        of_no_bytes.bytes(),
        with_its_block.bytes(),
        of_no_bytes.bytes(),
    ]));
    assert!(seen.limits().is_empty(), "{REQUIREMENT}: files of no bytes");

    let behind_one_without_its_bytes = [alone, solid_egg_archive(&files, &blocks)].concat();
    let seen = fixture.seen(&behind_one_without_its_bytes);
    assert_eq!(
        seen.members(),
        hashes(&[&first, &second, &last]),
        "{REQUIREMENT}: behind one without its bytes"
    );

    let behind_two_others = [
        solid(&[of_no_bytes.bytes()]),
        egg_archive(&[Entry::deflated("third", &last)]),
        solid_egg_archive(&files, &blocks),
    ]
    .concat();
    let seen = fixture.seen(&behind_two_others);
    assert_eq!(
        seen.members(),
        hashes(&[&last, &first, &second, &last]),
        "{REQUIREMENT}: behind two others"
    );
    assert!(seen.limits().is_empty(), "{REQUIREMENT}: behind two others");
}

#[test]
fn a_field_of_an_egg_that_takes_in_a_record_is_named() {
    const REQUIREMENT: &str = "A Damaged EGG Is Never Clean";
    let fixture = Fixture::new("egg-taking-in", "");
    let first = first();
    let second = second();
    let good = Entry::deflated("first.txt", &first);
    let last = Entry::deflated("second.txt", &second);
    let taking_in = Entry::of("a", Vec::new())
        .packed_on_windows(false)
        .packed_on_unix(false)
        .commented(b"a comment")
        .holding_a_dummy_record();
    let files = [taking_in.bytes(), good.bytes()].concat();
    let in_a_file = [head(), files.clone(), last.bytes(), END_MARK.to_vec()].concat();
    let whole = fixture.seen(&in_a_file);
    assert!(whole.limits().is_empty(), "{REQUIREMENT}");
    let of_a_file = FIELDS_OF_A_FILE.map(|field| (field, &in_a_file, head().len() + files.len()));
    let its_head = head_holding_every_field();
    let in_the_head = [
        its_head.clone(),
        good.bytes(),
        last.bytes(),
        END_MARK.to_vec(),
    ]
    .concat();
    let of_the_head = FIELDS_OF_AN_ARCHIVE
        .map(|field| (field, &in_the_head, its_head.len() + good.bytes().len()));
    for (field, archive, end) in of_a_file.into_iter().chain(of_the_head) {
        let damaged = with_the_first_field_ending_at(archive, field, end);
        let seen = fixture.seen(&damaged);
        assert_eq!(seen.found(), [FIRST, SECOND], "{REQUIREMENT}: {field:x}");
        assert_eq!(
            seen.limits(),
            ["damaged-structure"],
            "{REQUIREMENT}: {field:x}"
        );
    }

    let archive = egg_archive(&[good.clone(), last.clone()]);
    let [its_name, ..] = FIELDS_OF_A_FILE;
    let end = head().len() + good.bytes().len();
    for end in [end, archive.len() - END_MARK.len()] {
        let seen = fixture.seen(&with_the_first_field_ending_at(&archive, its_name, end));
        assert_eq!(
            seen.found(),
            [FIRST, SECOND],
            "{REQUIREMENT}: its own block"
        );
        assert_eq!(
            seen.limits(),
            ["damaged-structure"],
            "{REQUIREMENT}: its own block"
        );
    }

    let without_bytes = Entry::of("a", Vec::new()).commented(b"BESIDEBODY of a file");
    let archive = egg_archive(&[without_bytes]);
    let end = archive.len() - 2 * END_MARK.len();
    let seen = fixture.seen(&with_the_first_field_ending_at(&archive, its_name, end));
    assert_eq!(
        seen.limits(),
        ["damaged-structure"],
        "{REQUIREMENT}: a comment"
    );
    assert_eq!(seen.found(), [BESIDE], "{REQUIREMENT}: a comment");
}

#[test]
fn four_bytes_of_a_record_nobody_read_are_named() {
    const REQUIREMENT: &str = "A Damaged EGG Is Never Clean";
    let fixture = Fixture::new("egg-holding-marks", "");
    let good = Entry::deflated("first.txt", &first());
    let last = Entry::deflated("second.txt", &second());
    for (holds, limits) in [
        (b"a few words".as_slice(), [].as_slice()),
        (b"a mark, \xe3\x90\x85\x0a", &["damaged-structure"]),
        (b"a mark, \x72\x36\xc6\x04", &["damaged-structure"]),
        (b"a mark, BLZ\x01", &["damaged-structure"]),
    ] {
        let in_the_head = [
            head_of_a_solid_archive(holds),
            good.bytes(),
            END_MARK.to_vec(),
        ]
        .concat();
        let in_a_comment = egg_archive(&[good.clone().commented(holds)]);
        let in_a_name = egg_archive(&[good.clone().named_at_length(holds)]);
        for (archive, how) in [
            (in_the_head, "a solid field"),
            (in_a_comment, "a comment"),
            (in_a_name, "a name"),
        ] {
            let seen = fixture.seen(&archive);
            assert_eq!(seen.found(), [FIRST], "{REQUIREMENT}: {how}");
            assert_eq!(seen.limits(), limits, "{REQUIREMENT}: {how}");
        }
    }

    let an_egg = egg_archive(std::slice::from_ref(&last));
    let in_a_comments_text = [b"words, ".as_slice(), &comment(&an_egg)].concat();
    let seen = fixture.seen(&egg_archive(&[good.clone().commented(&in_a_comments_text)]));
    assert_eq!(
        seen.found(),
        [FIRST, SECOND],
        "{REQUIREMENT}: an EGG in a comment within another's text"
    );
    assert_eq!(
        seen.limits(),
        ["damaged-structure"],
        "{REQUIREMENT}: an EGG in a comment within another's text"
    );
    let encrypted = [
        head(),
        good.bytes(),
        encrypted_comment(&an_egg),
        END_MARK.to_vec(),
    ]
    .concat();
    assert_eq!(
        fixture.seen(&encrypted).limits(),
        ["encrypted", "damaged-structure"],
        "{REQUIREMENT}: marks in an encrypted comment"
    );
    let seen = fixture.seen(&egg_archive(&[good.commented(&an_egg)]));
    assert_eq!(
        seen.found(),
        [FIRST, SECOND],
        "{REQUIREMENT}: an EGG in a comment"
    );
    assert!(
        seen.limits().is_empty(),
        "{REQUIREMENT}: an EGG in a comment"
    );
}

#[test]
fn an_egg_inside_a_program_is_opened_where_a_type_signature_names_it() {
    const REQUIREMENT: &str = "An EGG Inside A Program Is Opened Where A Type Signature Names It";
    let fixture = Fixture::new("egg-inside", "");
    let first = first();
    let archive = egg_archive(&[Entry::deflated("first.txt", &first)]);
    let program = |held: &[u8]| {
        [
            b"MZ".as_slice(),
            &[0; 58],
            &[0x40, 0, 0, 0],
            b"PE\0\0",
            &[0; 400],
            held,
        ]
        .concat()
    };

    let seen = fixture.seen(&program(&archive));

    assert_eq!(seen.members(), [sha256(&archive)], "{REQUIREMENT}");
    assert_eq!(seen.found_on(&first), [FIRST], "{REQUIREMENT}");

    let mut damaged = archive;
    damaged[head().len() - 1] ^= 1;
    let seen = fixture.seen(&program(&damaged[..head().len() + 5]));
    assert_eq!(seen.verdict(), "incomplete", "{REQUIREMENT}");
}

#[test]
fn an_egg_file_debar_cannot_decode_is_named() {
    const REQUIREMENT: &str = "An EGG File Debar Cannot Decode Is Named";
    let fixture = Fixture::new("egg-not-decoded", "");
    let contents = unremarkable(400);
    let second = second();
    let stored = || Entry::stored("a", &contents);
    let mut lzma_with_six_properties = lzma(&contents);
    lzma_with_six_properties[2] = 6;
    for (entry, limit) in [
        (
            stored().encrypted(EncryptionSize::OfTheWholeField),
            "encrypted",
        ),
        (
            stored().encrypted(EncryptionSize::OfItsDataAlone),
            "encrypted",
        ),
        (
            Entry::of(
                "a",
                vec![Block::packed_as(AZO, &contents, contents.clone())],
            ),
            "undecoded-compression",
        ),
        (
            Entry::of("a", vec![Block::packed_as(99, &contents, contents.clone())]),
            "undecoded-compression",
        ),
        (
            Entry::of(
                "a",
                vec![Block::packed_as(LZMA, &contents, lzma_with_six_properties)],
            ),
            "undecoded-compression",
        ),
    ] {
        let alone = fixture.seen(&egg_archive(std::slice::from_ref(&entry)));
        assert_eq!(alone.verdict(), "incomplete", "{REQUIREMENT}: {limit}");
        assert_eq!(alone.limits(), [limit], "{REQUIREMENT}");
        assert!(alone.found().is_empty(), "{REQUIREMENT}: {limit}");

        let archive = egg_archive(&[entry, Entry::stored("second.txt", &second)]);
        let seen = fixture.seen(&archive);
        assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}: {limit}");
    }

    let files = [stored(), Entry::stored("second.txt", &second)];
    for (before, after) in [(0, 7), (7, 0), (6, 8)] {
        let seen = fixture.seen(&volume_of_an_egg(before, after, &files));
        assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}");
        assert_eq!(seen.limits(), ["missing-volume"], "{REQUIREMENT}");
    }
    let only_volume = fixture.seen(&volume_of_an_egg(0, 0, &files[..1]));
    assert_eq!(only_volume.verdict(), "clean", "{REQUIREMENT}");
}

#[test]
fn a_damaged_egg_is_never_clean() {
    const REQUIREMENT: &str = "A Damaged EGG Is Never Clean";
    let fixture = Fixture::new("egg-damaged", "");
    let first = first();
    let contents = unremarkable(2_000);
    let good = Entry::deflated("first.txt", &first);
    let last = Entry::deflated("last", &contents);
    let before = [head(), good.bytes()].concat();
    let whole = egg_archive(&[good.clone(), last.clone()]);
    let data_at = before.len() + last.header().len() + Block::deflated(&contents).header().len();
    let mut packed_damaged = whole.clone();
    packed_damaged[data_at + 40..data_at + 80].fill(0xff);
    let mut check_fails = whole.clone();
    check_fails[data_at - 5] ^= 1;
    let wrong_size = egg_archive(&[good, last.clone().declaring(9)]);
    let unknown_record = [before.as_slice(), &dummy_record(), &last.bytes(), &END_MARK].concat();
    for (damaged, how) in [
        (&whole[..whole.len() - END_MARK.len()], "no end mark"),
        (&whole[..before.len()], "cut behind a file"),
        (&whole[..before.len() + 10], "cut in a file's header"),
        (&whole[..data_at - 9], "cut in a block's header"),
        (&whole[..whole.len() - 90], "cut in a block"),
        (&packed_damaged, "data that does not decode"),
        (&check_fails, "a check that does not hold"),
        (&wrong_size, "a size that does not hold"),
        (&unknown_record, "a record that cannot be read"),
    ] {
        let seen = fixture.seen(damaged);
        assert_eq!(seen.found_on(&first), [FIRST], "{REQUIREMENT}: {how}");
        assert_eq!(seen.limits(), ["damaged-structure"], "{REQUIREMENT}: {how}");
    }

    let second = Entry::deflated("second.txt", &second());
    for (between, how) in [
        (dummy_record(), "a record that cannot be read"),
        (last.bytes()[..30].to_vec(), "a header cut short"),
        (b"stray bytes".to_vec(), "stray bytes"),
    ] {
        let archive = [
            before.as_slice(),
            &between,
            &second.bytes(),
            END_MARK.as_slice(),
        ]
        .concat();
        let seen = fixture.seen(&archive);
        assert_eq!(seen.found(), [FIRST, SECOND], "{REQUIREMENT}: {how}");
        assert_eq!(seen.limits(), ["damaged-structure"], "{REQUIREMENT}: {how}");
    }

    let long = text_holding(b"FIRSTBODY", "a file cut behind its body", 20_000);
    let kept = [long.as_slice(), &unremarkable(40_000)].concat();
    let archive = egg_archive(&[Entry::deflated("cut", &kept)]);
    let seen = fixture.seen(&archive[..archive.len() - 3_000]);
    assert!(
        seen.found().is_empty(),
        "{REQUIREMENT}: an archive cut short"
    );
    assert_eq!(seen.verdict(), "incomplete", "{REQUIREMENT}");
    let packed = egg_archive::deflated(&kept);
    let cut_inside = packed[..packed.len() - 3_000].to_vec();
    let archive = egg_archive(&[Entry::of(
        "cut",
        vec![Block::packed_as(DEFLATE, &kept, cut_inside)],
    )]);
    let seen = fixture.seen(&archive);
    assert_eq!(seen.found(), [FIRST], "{REQUIREMENT}: a block cut short");
    assert_eq!(seen.limits(), ["damaged-structure"], "{REQUIREMENT}");

    let only_the_letters = b"EGGA is how this text starts, and nothing more of it is an archive.";
    assert_eq!(
        fixture.seen(only_the_letters).verdict(),
        "clean",
        "{REQUIREMENT}"
    );
}

#[test]
fn an_egg_changed_in_one_byte_is_never_clean() {
    const REQUIREMENT: &str = "A Damaged EGG Is Never Clean";
    let fixture = Fixture::new("egg-one-byte", "");
    let good = Entry::deflated("first.txt", &first());
    let of_three = [
        egg_archive(&[Entry::of("a", Vec::new())]),
        egg_archive(&[Entry::deflated("a", &unremarkable(60))]),
        egg_archive(std::slice::from_ref(&good)),
    ]
    .concat();
    let solid = [
        head_of_a_solid_archive(&[]),
        Entry::deflated("a", &unremarkable(60)).bytes(),
        good.bytes(),
        END_MARK.to_vec(),
    ]
    .concat();
    for (archive, how) in [(&of_three, "three archives"), (&solid, "a solid archive")] {
        for at in HEADER_BYTES_RECOGNISED_AS_AN_EGG..archive.len() {
            for damaged in each_change(archive, at) {
                assert_ne!(
                    fixture.verdict_of(&damaged),
                    "clean",
                    "{REQUIREMENT}: byte {at} of {how}"
                );
            }
        }
    }
}

#[test]
fn damage_behind_the_end_of_an_egg_is_named() {
    const REQUIREMENT: &str = "A Damaged EGG Is Never Clean";
    let fixture = Fixture::new("egg-behind-the-end", "");
    let good = Entry::deflated("first.txt", &first());
    let last = Entry::deflated("last", &unremarkable(2_000));
    let second = Entry::deflated("second.txt", &second());
    let whole = egg_archive(&[good]);
    let lists_bytes_it_lacks = Entry::of("a", Vec::new()).declaring(9);
    let between = [last.bytes().as_slice(), b"stray bytes"].concat();
    for (behind_the_end, how) in [
        (lists_bytes_it_lacks.bytes(), "a file without its bytes"),
        (between, "stray bytes behind a file"),
    ] {
        let archive = [
            whole.as_slice(),
            &behind_the_end,
            &second.bytes(),
            END_MARK.as_slice(),
        ]
        .concat();
        let seen = fixture.seen(&archive);
        assert_eq!(seen.found(), [FIRST, SECOND], "{REQUIREMENT}: {how}");
        assert_eq!(
            seen.limits(),
            ["damaged-structure"],
            "{REQUIREMENT}: {how} behind the end mark"
        );
    }
}

#[test]
fn an_egg_with_a_wrong_block_name_or_head_is_never_clean() {
    const REQUIREMENT: &str = "A Damaged EGG Is Never Clean";
    let fixture = Fixture::new("egg-behind-a-stream", "");
    let contents = unremarkable(2_000);
    let behind_a_stream = b"what stands behind a stream in a block";
    for (method, stream) in [
        (DEFLATE, egg_archive::deflated(&contents)),
        (BZIP2, bzip2_file(&contents)),
        (LZMA, lzma(&contents)),
    ] {
        let packed = [stream.as_slice(), behind_a_stream].concat();
        let entry = Entry::of("a", vec![Block::packed_as(method, &contents, packed)]);
        assert_eq!(
            fixture.verdict_of(&egg_archive(&[entry])),
            "incomplete",
            "{REQUIREMENT}: method {method}"
        );
    }
    let of_a_long_name = Entry::deflated("a", &contents).named_at_length(&vec![b'n'; 70_000]);
    assert_eq!(
        fixture.seen(&egg_archive(&[of_a_long_name])).limits(),
        ["damaged-structure"],
        "{REQUIREMENT}: a name longer than is tested"
    );

    let mut of_a_damaged_head = egg_archive(&[Entry::deflated("a", &contents)]);
    of_a_damaged_head[5] ^= 3;
    of_a_damaged_head[head().len() - 1] ^= 1;
    assert_eq!(
        fixture.seen(&of_a_damaged_head).limits(),
        ["damaged-structure"],
        "{REQUIREMENT}: a head with two bytes changed"
    );
}

#[test]
fn what_an_egg_holds_beside_its_files_own_bytes_is_scanned() {
    const REQUIREMENT: &str = "What An EGG Holds Beside Its Files' Own Bytes Is Scanned";
    let fixture = Fixture::new("egg-beside", "");
    let contents = unremarkable(400);
    let beside = b"BESIDEBODY and a few words more";
    let entry = Entry::stored("a", &contents);
    let of_the_archive = [head(), entry.bytes(), comment(beside), END_MARK.to_vec()].concat();
    let in_its_head = egg_archive_commented_in_its_head(beside, std::slice::from_ref(&entry));
    let of_a_file = egg_archive(&[entry.clone().commented(beside)]);
    for archive in [of_the_archive, in_its_head, of_a_file] {
        let seen = fixture.seen(&archive);
        assert_eq!(seen.found_on(beside), [BESIDE], "{REQUIREMENT}");
        assert_eq!(seen.verdict(), "detected", "{REQUIREMENT}");
    }

    let behind_the_end = [
        egg_archive(std::slice::from_ref(&entry)),
        egg_archive(&[Entry::deflated("second.txt", &second())]),
    ]
    .concat();
    assert_eq!(
        fixture.seen(&behind_the_end).found(),
        [SECOND],
        "{REQUIREMENT}"
    );
    let an_alz_there = [
        egg_archive(std::slice::from_ref(&entry)),
        b"ALZ\x01 and what else an ALZ holds".to_vec(),
    ]
    .concat();
    let a_mark_alone = [
        egg_archive(std::slice::from_ref(&entry)),
        head()[..9].to_vec(),
    ]
    .concat();
    for archive in [an_alz_there, a_mark_alone] {
        assert_eq!(
            fixture.seen(&archive).limits(),
            ["damaged-structure"],
            "{REQUIREMENT}"
        );
    }
    let other_bytes = [
        egg_archive(&[entry]),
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
fn an_egg_file_a_limit_refuses_is_named() {
    const REQUIREMENT: &str = "An EGG File A Limit Refuses Is Named";
    let fixture = Fixture::new("egg-limits", "");
    let large = unremarkable(LONG);
    let second = second();
    let archive = egg_archive(&[
        Entry::deflated("large", &large),
        Entry::stored("second.txt", &second),
    ]);

    let seen = fixture.seen_with(&archive, &["--max-file-size", "40000"]);

    assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}");
    assert_eq!(seen.limits(), ["file-size"], "{REQUIREMENT}");
    assert!(!seen.members().contains(&sha256(&large)), "{REQUIREMENT}");

    let room = (archive.len() + 1_000).to_string();
    let seen = fixture.seen_with(&archive, &["--max-scan-size", &room]);
    assert!(!seen.members().contains(&sha256(&large)), "{REQUIREMENT}");
    assert_eq!(seen.limits(), ["scan-size"], "{REQUIREMENT}");

    let gives_more_than_it_lists = Block::deflated(&vec![0; 60_000]).declaring(77);
    let archive = egg_archive(&[
        Entry::of("large", vec![gives_more_than_it_lists]),
        Entry::stored("second.txt", &second),
    ]);
    let seen = fixture.seen_with(&archive, &["--max-file-size", "4000"]);
    assert_eq!(
        seen.found_on(&second),
        [SECOND],
        "{REQUIREMENT}: a size too small"
    );

    let comments = [b"a comment".to_vec(), b"another one".to_vec()];
    let of_the_second =
        Entry::of("second.txt", Vec::new()).declaring(u64::try_from(second.len()).unwrap());
    let archive = solid_egg_archive_of(&comments, &[of_the_second], &[Block::deflated(&second)]);
    let seen = fixture.seen_with(&archive, &["--max-files", "3"]);
    assert_eq!(seen.limits(), ["files"], "{REQUIREMENT}");
    assert_eq!(seen.members().len(), comments.len(), "{REQUIREMENT}");
}

const WHERE_EACH_FILE_WAS_COUNTED: &str = "\
Test.One:CL_TYPE_EGG:*:*:*:*:0:1:*:
Test.Two:CL_TYPE_EGG:*:*:*:*:*:2:*:
Test.Three:CL_TYPE_EGG:*:*:*:*:*:3:*:
Test.Four:CL_TYPE_EGG:*:*:*:*:*:4:*:
Test.Encrypted:CL_TYPE_EGG:*:*:*:*:1:*:*:
Test.Small:CL_TYPE_EGG:*:^name$:0-99:*:0:*:*:
Test.Listed:CL_TYPE_EGG:*:*:*:9000-90000:*:*:*:
";

fn a_file(numbers: &mut Numbers) -> Entry {
    let blocks: Vec<Block> = (0..numbers.one_of(&[0, 1, 1, 1, 2, 3]))
        .map(|_| {
            let contents = numbers.contents();
            let block = match numbers.below(19) {
                16.. => {
                    let coded = numbers.coded_runs();
                    let contents = contents_of(&coded, AfterACountOfNone::ARunStartsAnew);
                    let packed = bzip2_file_of_coded_runs(&coded, &contents);
                    Block::packed_as(BZIP2, &contents, packed)
                }
                0..5 => block(DEFLATE, &contents),
                5..9 => block(BZIP2, &contents),
                9..11 => block(LZMA, &contents),
                11 => Block::packed_as(AZO, &contents, contents.clone()),
                _ => block(STORED, &contents),
            };
            match numbers.below(20) {
                0 => block.with_the_check_of_other_bytes(),
                1 => block.declaring(77),
                _ => block,
            }
        })
        .collect();
    let entry = Entry::of("name", blocks);
    match numbers.below(33) {
        0 | 1 => entry.encrypted(EncryptionSize::OfTheWholeField),
        2 => entry.encrypted(EncryptionSize::OfItsDataAlone),
        3 => entry.commented(b"BESIDEBODY of a file"),
        4 => entry.declaring(5),
        number @ 5..9 => entry.packed_on_windows(number == 5),
        number @ 9..12 => entry.packed_on_unix(number == 9),
        12 | 13 => entry.named_in_a_code_page("name", NameSize::OfTheNameAlone),
        14 | 15 => entry.named_in_a_code_page("name", NameSize::OfTheNameAndWhatStandsBeforeIt),
        16 => entry.holding_a_record_of_no_known_kind(),
        17..20 => {
            let method = numbers.one_of(&[0, 1, 2, 5, 6, 0x10, 0x20, 9]);
            entry.encrypted_by(method, numbers.one_of(&[16, 20, 28]))
        }
        _ => entry,
    }
}

fn a_solid_archive(numbers: &mut Numbers) -> Vec<u8> {
    let held: Vec<Vec<u8>> = (0..=numbers.below(3)).map(|_| numbers.contents()).collect();
    let run = held.concat();
    let (start, rest) = run.split_at(numbers.below(run.len() + 1));
    let methods = [STORED, DEFLATE, BZIP2, LZMA, AZO];
    let blocks = [start, rest].map(|part| match numbers.one_of(&methods) {
        AZO => Block::packed_as(AZO, part, part.to_vec()),
        method if numbers.one_in(9) => block(method, part).with_the_check_of_other_bytes(),
        method => block(method, part),
    });
    let size_of_the_last = match numbers.below(6) {
        0 => 7,
        1 => 70_000,
        _ => held[held.len() - 1].len(),
    };
    let files = held.iter().enumerate().map(|(at, contents)| {
        let is_the_last = at + 1 == held.len();
        let size = if is_the_last {
            size_of_the_last
        } else {
            contents.len()
        };
        let entry = Entry::of("name", Vec::new()).declaring(u64::try_from(size).unwrap());
        match numbers.below(12) {
            0 => entry.encrypted(EncryptionSize::OfTheWholeField),
            1 => entry.packed_on_windows(true),
            2 => entry.named_in_a_code_page("name", NameSize::OfTheNameAlone),
            3 => entry.named_in_a_code_page("name", NameSize::OfTheNameAndWhatStandsBeforeIt),
            _ => entry,
        }
    });
    let files: Vec<Entry> = files.collect();
    let comments: Vec<Vec<u8>> = match numbers.below(3) {
        0 => vec![b"BESIDEBODY one".to_vec(), b"BESIDEBODY two".to_vec()],
        _ => Vec::new(),
    };
    solid_egg_archive_of(&comments, &files, &blocks)
}

fn an_archive(numbers: &mut Numbers) -> Vec<u8> {
    let files: Vec<Entry> = (0..=numbers.below(4)).map(|_| a_file(numbers)).collect();
    match numbers.below(12) {
        0 => volume_of_an_egg(0, 9, &files),
        1..4 => a_solid_archive(numbers),
        4 => egg_archive_commented_in_its_head(b"BESIDEBODY in the head", &files),
        5 | 6 => {
            let beside = if numbers.one_in(2) {
                encrypted_comment(b"BESIDEBODY that is encrypted")
            } else {
                Vec::new()
            };
            let files: Vec<u8> = files.iter().flat_map(Entry::bytes).collect();
            [
                head(),
                files,
                beside,
                comment(b"BESIDEBODY\0beside"),
                END_MARK.to_vec(),
            ]
            .concat()
        }
        _ => egg_archive(&files),
    }
}

#[test]
fn damaged_egg_archives_hold_what_the_reference_scanner_reads_in_them() {
    const REQUIREMENT: &str = "A Damaged EGG Is Never Clean";
    const READ_ALIKE_BY_THE_REFERENCE_SCANNER: &str =
        "b5ca850ca17aa418c4302ae8e728eff78dfceffb6e456e7aacf92bdd82b71b65";
    let fixture = Fixture::new("egg-damaged-many", WHERE_EACH_FILE_WAS_COUNTED);
    let mut numbers = Numbers::from_the_start();
    let mut read = ReadInAll::nothing_yet();
    for number in 0..800 {
        let mut archive = an_archive(&mut numbers);
        if numbers.one_in(12) {
            archive.extend_from_slice(&an_archive(&mut numbers));
        }
        if number % 4 != 0 {
            numbers.damage(&mut archive, HEADER_BYTES_RECOGNISED_AS_AN_EGG);
        }
        let limits: &[&str] = match number % 10 {
            7 => &["--max-files", "3"],
            8 => &["--max-file-size", "9000"],
            9 => &["--max-scan-size", "40000"],
            _ => &[],
        };
        let seen = fixture.seen_with(&archive, limits);
        read.and(&seen.objects, seen.verdict());
    }
    assert_eq!(
        read.digest(),
        READ_ALIKE_BY_THE_REFERENCE_SCANNER,
        "{REQUIREMENT}"
    );
}
