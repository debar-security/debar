#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/egg_archive.rs"]
mod egg_archive;

use std::io::Write as _;
use std::path::Path;

use acceptance::bzip2_files::bzip2_file;
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use egg_archive::{
    Block, DEFLATE, END_MARK, EncryptionSize, Entry, STORED, comment, dummy_record, egg_archive,
    head, solid_egg_archive, volume_of_an_egg,
};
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
const LONG: usize = 70_000;
const RANDOMISED_BIT: usize = 112;
const BLOCK_CHECK: std::ops::Range<usize> = 10..14;
const FIRST_BYTE_A_RANDOMISED_BLOCK_FLIPS: usize = 617;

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
    let mut options = lzma_rust2::LzmaOptions::with_preset(6);
    options.dict_size = 1 << 16;
    let properties = options.get_props();
    let mut writer = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &options, false).unwrap();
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

fn randomised_bzip2_file(contents: &[u8]) -> Vec<u8> {
    let mut flipped = contents.to_vec();
    flipped[FIRST_BYTE_A_RANDOMISED_BLOCK_FLIPS] ^= 1;
    let mut file = bzip2_file(&flipped);
    let check: Vec<u8> = bzip2_file(contents)[BLOCK_CHECK].to_vec();
    let check_bits = bits_of(&check);
    file[BLOCK_CHECK].copy_from_slice(&check);
    let mut bits = bits_of(&file);
    bits[RANDOMISED_BIT] = true;
    let end_magic = bits_of(&[0x17, 0x72, 0x45, 0x38, 0x50, 0x90]);
    let end = bits
        .windows(end_magic.len())
        .rposition(|window| window == end_magic)
        .unwrap();
    let stream_check = end + end_magic.len();
    bits[stream_check..stream_check + check_bits.len()].copy_from_slice(&check_bits);
    bits.chunks(8)
        .map(|byte| byte.iter().fold(0, |held, bit| held << 1 | u8::from(*bit)))
        .collect()
}

fn bits_of(bytes: &[u8]) -> Vec<bool> {
    bytes
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |shift| byte >> shift & 1 == 1))
        .collect()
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
        assert_eq!(
            seen.members(),
            hashes(&[&long, &long, &second]),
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
    let wrong_size = egg_archive(&[good.clone(), last.clone().declaring(9)]);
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
fn what_an_egg_holds_beside_its_files_own_bytes_is_scanned() {
    const REQUIREMENT: &str = "What An EGG Holds Beside Its Files' Own Bytes Is Scanned";
    let fixture = Fixture::new("egg-beside", "");
    let contents = unremarkable(400);
    let beside = b"BESIDEBODY and a few words more";
    let entry = Entry::stored("a", &contents);
    let of_the_archive = [head(), entry.bytes(), comment(beside), END_MARK.to_vec()].concat();
    let of_a_file = egg_archive(&[entry.clone().commented(beside)]);
    for archive in [of_the_archive, of_a_file] {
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

    assert_eq!(seen.found(), [SECOND], "{REQUIREMENT}");
    assert_eq!(seen.limits(), ["file-size"], "{REQUIREMENT}");
    assert!(!seen.members().contains(&sha256(&large)), "{REQUIREMENT}");

    let room = (archive.len() + 1_000).to_string();
    let seen = fixture.seen_with(&archive, &["--max-scan-size", &room]);
    assert!(!seen.members().contains(&sha256(&large)), "{REQUIREMENT}");
    assert_eq!(seen.limits(), ["scan-size"], "{REQUIREMENT}");
}
