#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/alz_archive.rs"]
mod alz_archive;
#[path = "builders/archive_damage.rs"]
mod archive_damage;
#[path = "builders/randomised_bzip2.rs"]
#[allow(dead_code)]
mod randomised_bzip2;

use std::path::Path;

use acceptance::bzip2_files::{
    bzip2_file, bzip2_file_listing_codes_longer_by, bzip2_file_of_coded_runs,
};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use alz_archive::{
    BZIP2, DEFLATE, Entry, STORED, alz_archive, blocks_as_alz_holds_them, deflated, ending, head,
    volume_of_an_alz,
};
use archive_damage::{AfterACountOfNone, Numbers, ReadInAll, contents_of};
use randomised_bzip2::randomised_bzip2_file;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "0:0:414c5a01:ALZ:CL_TYPE_ANY:CL_TYPE_ALZ\n";
const BODIES: &str = "\
Test.First:0:*:4649525354424f4459
Test.Second:0:*:5345434f4e44424f4459
";
const FIRST: &str = "Test.First.UNOFFICIAL";
const SECOND: &str = "Test.Second.UNOFFICIAL";
const UNKNOWN: u8 = 9;
const HEADER_BYTES_RECOGNISED_AS_AN_ALZ: usize = 4;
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
        let compiled = compile(&databases, &directory, "alz").unwrap();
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

fn entry(name: &str, method: u8, contents: &[u8]) -> Entry {
    match method {
        STORED => Entry::stored(name, contents),
        DEFLATE => Entry::deflated(name, contents),
        _ => Entry::packed_as(
            name,
            BZIP2,
            contents,
            blocks_as_alz_holds_them(&bzip2_file(contents)),
        ),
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
fn an_alzs_files_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "An ALZ's Files Are Scanned As Objects Of Their Own";
    let fixture = Fixture::new("alz-files", "");
    let long = text_holding(b"FIRSTBODY", "a file longer than the window", LONG);
    let second = second();
    for method in [STORED, BZIP2, DEFLATE] {
        for width in [4, 8] {
            let archive = alz_archive(&[
                Entry::directory("folder"),
                entry("folder/first.txt", method, &long).with_sizes_of(width),
                Entry::stored("empty", b""),
                entry("second.txt", method, &second).with_sizes_of(2),
                entry("small", method, b"a few words").with_sizes_of(1),
                entry("tiny", method, b"12345"),
            ]);

            let seen = fixture.seen(&archive);

            assert_eq!(seen.objects[0]["type"], "CL_TYPE_ALZ", "{REQUIREMENT}");
            assert_eq!(
                seen.members(),
                hashes(&[&long, &second, b"a few words"]),
                "{REQUIREMENT}: method {method}, width {width}"
            );
            assert_eq!(seen.found_on(&long), [FIRST], "{REQUIREMENT}: {method}");
            assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}: {method}");
            assert!(seen.limits().is_empty(), "{REQUIREMENT}: {method}");
        }

        let without = alz_archive(&[entry("a", method, &unremarkable(LONG))]);
        assert_eq!(fixture.seen(&without).verdict(), "clean", "{REQUIREMENT}");
    }

    let whole_stream = Entry::packed_as("first.txt", BZIP2, &long, bzip2_file(&long));
    let seen = fixture.seen(&alz_archive(&[whole_stream]));
    assert_eq!(seen.found_on(&long), [FIRST], "{REQUIREMENT}: bzip2 stream");
    assert!(seen.limits().is_empty(), "{REQUIREMENT}: bzip2 stream");

    let tables_not_full = bzip2_file_listing_codes_longer_by(&second, 1);
    let archive = alz_archive(&[Entry::packed_as("a", BZIP2, &second, tables_not_full)]);
    let seen = fixture.seen(&archive);
    assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}: tables");
    assert!(seen.limits().is_empty(), "{REQUIREMENT}: tables");

    let first = text_holding(b"FIRSTBODY", "a file in randomised blocks", 900);
    let randomised = randomised_bzip2_file(&first);
    let archive = alz_archive(&[
        Entry::packed_as("a", BZIP2, &first, randomised),
        Entry::deflated("second.txt", &second),
    ]);
    let seen = fixture.seen_with(&archive, &["--max-files", "2"]);
    assert_eq!(
        seen.members(),
        hashes(&[&second, &first]),
        "{REQUIREMENT}: randomised blocks"
    );

    for (method, packed) in [
        (DEFLATE, vec![3, 0]),
        (BZIP2, bzip2_file(b"")),
        (BZIP2, b"DLZ\x02".to_vec()),
    ] {
        let of_no_bytes = alz_archive(&[Entry::packed_as("a", method, b"", packed)]);
        assert_eq!(
            fixture.seen(&of_no_bytes).verdict(),
            "clean",
            "{REQUIREMENT}: method {method} without a byte"
        );
    }
}

#[test]
fn each_alz_file_is_tested_against_container_signatures_by_its_name_sizes_encryption_and_position()
{
    const REQUIREMENT: &str = "Each ALZ File Is Tested Against Container Signatures By Its Name, Sizes, Encryption And Position";
    let first = first();
    let packed = Entry::deflated("first.txt", &first);
    let signatures = format!(
        "\
Test.Packed:CL_TYPE_ALZ:*:^dir.first\\.txt$:{packed}:{size}:0:2:*:
Test.Encrypted:CL_TYPE_ALZ:*:^encrypted$:{size}:{size}:1:3:*:
Test.Unknown:CL_TYPE_ALZ:*:^unknown$:{size}:{size}:0:4:*:
Test.Refused:CL_TYPE_ALZ:*:^refused$:1:200000000:0:5:*:
Test.Empty:CL_TYPE_ALZ:*:^empty$:0:0:0:6:*:
Test.Directory:CL_TYPE_ALZ:*:*:*:*:*:1:*:
Test.Beside:CL_TYPE_ALZ:*:*:*:*:*:7:*:
",
        packed = packed.packed_size(),
        size = first.len(),
    );
    let fixture = Fixture::new("alz-container-signatures", &signatures);
    let archive = alz_archive(&[
        Entry::directory("dir"),
        Entry::deflated("dir\\first.txt", &first),
        Entry::stored("encrypted", &first).encrypted(),
        Entry::packed_as("unknown", UNKNOWN, &first, first.clone()),
        Entry::packed_as("refused", DEFLATE, b"", vec![0]).declaring(200_000_000),
        Entry::stored("empty", b""),
    ]);

    let seen = fixture.seen(&archive);

    let mut names = detections(&seen.objects[0]);
    names.retain(|name| name != FIRST);
    names.sort_unstable();
    names.dedup();
    let wanted: Vec<String> = ["Empty", "Encrypted", "Packed", "Refused", "Unknown"]
        .iter()
        .map(|name| format!("Test.{name}.UNOFFICIAL"))
        .collect();
    assert_eq!(names, wanted, "{REQUIREMENT}");

    let last_is_tested = "Test.Last:CL_TYPE_ALZ:*:^last$:*:*:*:*:*:\n";
    let fixture = Fixture::new("alz-tested-first", last_is_tested);
    let archive = alz_archive(&[
        Entry::stored("first.txt", &first),
        Entry::stored("last", b"last"),
    ]);
    let input = fixture.directory.join("input");
    write_file(&input, &archive).unwrap();
    let first_match = native_scan(&fixture.compiled.image, &[], &input).unwrap();
    assert!(
        first_match.to_string().contains("Test.Last"),
        "{REQUIREMENT}: {first_match}"
    );
}

#[test]
fn an_alz_file_debar_cannot_decode_is_named() {
    const REQUIREMENT: &str = "An ALZ File Debar Cannot Decode Is Named";
    let fixture = Fixture::new("alz-not-decoded", "");
    let contents = unremarkable(400);
    let second = second();
    for (entry, limit) in [
        (Entry::stored("a", &contents).encrypted(), "encrypted"),
        (
            Entry::packed_as("a", UNKNOWN, &contents, contents.clone()),
            "undecoded-compression",
        ),
    ] {
        let alone = fixture.seen(&alz_archive(std::slice::from_ref(&entry)));
        assert_eq!(alone.verdict(), "incomplete", "{REQUIREMENT}: {limit}");
        assert_eq!(alone.limits(), [limit], "{REQUIREMENT}");
        assert!(alone.found().is_empty(), "{REQUIREMENT}: {limit}");

        let archive = alz_archive(&[entry, Entry::stored("second.txt", &second)]);
        let seen = fixture.seen(&archive);
        assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}: {limit}");
    }

    let files = [
        Entry::stored("a", &contents),
        Entry::stored("second.txt", &second),
    ];
    for (number, is_last) in [(0, false), (1, false), (1, true)] {
        let seen = fixture.seen(&volume_of_an_alz(number, is_last, &files));
        assert_eq!(seen.found_on(&second), [SECOND], "{REQUIREMENT}");
        assert_eq!(seen.limits(), ["missing-volume"], "{REQUIREMENT}");
    }
    let only_volume = fixture.seen(&volume_of_an_alz(0, true, &files[..1]));
    assert_eq!(only_volume.verdict(), "clean", "{REQUIREMENT}");
}

#[test]
fn a_damaged_alz_is_never_clean() {
    const REQUIREMENT: &str = "A Damaged ALZ Is Never Clean";
    let fixture = Fixture::new("alz-damaged", "");
    let first = first();
    let contents = unremarkable(2_000);
    let good = Entry::deflated("first.txt", &first);
    let last = Entry::deflated("last", &contents);
    let before = [head(), good.bytes()].concat();
    let whole = alz_archive(&[good.clone(), last.clone()]);
    let data_at = before.len() + last.header().len();
    let mut packed_damaged = whole.clone();
    packed_damaged[data_at + 40..data_at + 80].fill(0xff);
    let mut check_fails = whole.clone();
    check_fails[before.len() + 15] ^= 1;
    let wrong_size = alz_archive(&[good.clone(), last.clone().declaring(9)]);
    let stray = [before.clone(), b"stray bytes".to_vec(), ending()].concat();
    for (damaged, how) in [
        (&whole[..whole.len() - ending().len()], "no end mark"),
        (&whole[..before.len()], "cut behind a file"),
        (&whole[..before.len() + 10], "cut in a header"),
        (&whole[..whole.len() - 90], "cut in a file"),
        (&packed_damaged, "data that does not decode"),
        (&check_fails, "a check that does not hold"),
        (&wrong_size, "a size that does not hold"),
        (&stray, "bytes that are no header"),
    ] {
        let seen = fixture.seen(damaged);
        assert_eq!(seen.found_on(&first), [FIRST], "{REQUIREMENT}: {how}");
        assert_eq!(seen.limits(), ["damaged-structure"], "{REQUIREMENT}: {how}");
    }

    let second = Entry::deflated("second.txt", &second());
    for (between, how) in [
        (last.bytes()[..14].to_vec(), "a header cut short"),
        (b"stray bytes".to_vec(), "stray bytes"),
    ] {
        let archive = [before.clone(), between, second.bytes(), ending()].concat();
        let seen = fixture.seen(&archive);
        assert_eq!(seen.found(), [FIRST, SECOND], "{REQUIREMENT}: {how}");
        assert_eq!(seen.limits(), ["damaged-structure"], "{REQUIREMENT}: {how}");
    }

    let lists_bytes_it_lacks = Entry::packed_as("a", STORED, b"", Vec::new()).declaring(9);
    let in_its_place = alz_archive(std::slice::from_ref(&lists_bytes_it_lacks));
    let behind_an_end = [
        alz_archive(std::slice::from_ref(&good)),
        lists_bytes_it_lacks.bytes(),
        ending(),
    ]
    .concat();
    for archive in [in_its_place, behind_an_end] {
        assert_eq!(
            fixture.seen(&archive).limits(),
            ["damaged-structure"],
            "{REQUIREMENT}: a file without the bytes it lists"
        );
    }
    let nothing = unremarkable(400);
    let whole_stream = Entry::packed_as("a", BZIP2, &nothing, bzip2_file(&nothing));
    for (entry, how) in [
        (entry("a", DEFLATE, &nothing), "deflate"),
        (entry("a", BZIP2, &nothing), "ALZ's bzip2 blocks"),
        (whole_stream, "a bzip2 stream"),
    ] {
        let behind_it = entry.with_bytes_behind_its_stream(b"what stands behind a stream");
        assert_eq!(
            fixture.verdict_of(&alz_archive(&[behind_it])),
            "incomplete",
            "{REQUIREMENT}: {how}"
        );
    }

    let of_three = [
        alz_archive(&[Entry::directory("a")]),
        alz_archive(&[Entry::deflated("a", &unremarkable(60))]),
        alz_archive(std::slice::from_ref(&good)),
    ]
    .concat();
    for at in HEADER_BYTES_RECOGNISED_AS_AN_ALZ..of_three.len() {
        for damaged in each_change(&of_three, at) {
            assert_ne!(
                fixture.verdict_of(&damaged),
                "clean",
                "{REQUIREMENT}: byte {at}"
            );
        }
    }

    let long = text_holding(b"FIRSTBODY", "a file cut behind its body", 40_000);
    let kept = [long.as_slice(), &unremarkable(90_000)].concat();
    let packed = deflated(&kept);
    let cut_inside = packed[..packed.len() - 3_000].to_vec();
    let archive = alz_archive(&[Entry::packed_as("cut", DEFLATE, &kept, cut_inside)]);
    let seen = fixture.seen(&archive);
    assert_eq!(seen.found(), [FIRST], "{REQUIREMENT}: a file cut short");
    assert_eq!(seen.limits(), ["damaged-structure"], "{REQUIREMENT}");
}

#[test]
fn a_bzip2_block_longer_than_the_reference_scanner_loads_is_named() {
    const REQUIREMENT: &str = "A Damaged ALZ Is Never Clean";
    let fixture = Fixture::new("alz-long-block", "");
    let mut numbers = Numbers::from_the_start();
    let mut no_text: Vec<u8> = (0..99_900)
        .map(|_| u8::try_from(numbers.below(256)).unwrap())
        .collect();
    no_text.extend_from_slice(b"FIRSTBODY");
    let of_a_long_block = Entry::packed_as("a", BZIP2, &no_text, bzip2_file(&no_text));
    let whole = fixture.seen(&alz_archive(std::slice::from_ref(&of_a_long_block)));
    assert_eq!(whole.found(), [FIRST], "{REQUIREMENT}: a long block");
    assert!(whole.limits().is_empty(), "{REQUIREMENT}: a long block");
    let of_a_wrong_check = of_a_long_block.with_the_check_of_other_bytes();
    let seen = fixture.seen(&alz_archive(&[of_a_wrong_check]));
    assert!(
        seen.found().is_empty(),
        "{REQUIREMENT}: a block longer than that scanner loads"
    );
    assert_eq!(seen.limits(), ["damaged-structure"], "{REQUIREMENT}");
}

#[test]
fn a_file_an_alz_name_takes_in_is_named() {
    const REQUIREMENT: &str = "A Damaged ALZ Is Never Clean";
    let fixture = Fixture::new("alz-taking-in", "");
    let good = Entry::deflated("first.txt", &first());
    let second = Entry::deflated("second.txt", &second());
    for taking_in in [Entry::directory("a"), Entry::stored("a", b"")] {
        let taking_in = taking_in.with_a_name_that_takes_in(&good.bytes());
        let seen = fixture.seen(&alz_archive(&[taking_in, second.clone()]));
        assert_eq!(seen.found(), [SECOND], "{REQUIREMENT}: a name too long");
        assert_eq!(
            seen.limits(),
            ["damaged-structure"],
            "{REQUIREMENT}: a name that takes in a file"
        );
    }
    let in_the_central_part =
        [head(), good.bytes(), b"CLZ\x01 BLZ\x01   CLZ\x02".to_vec()].concat();
    assert_eq!(
        fixture.seen(&in_the_central_part).limits(),
        ["damaged-structure"],
        "{REQUIREMENT}: a mark in the central part"
    );
    for mark in [b"EGGA", b"CLZ\x02", b"BLZ\x01", b"\x13\x0c\xb5\x02"] {
        let named = good.clone().with_a_name_that_takes_in(mark);
        let seen = fixture.seen(&alz_archive(&[named]));
        assert_eq!(seen.found(), [FIRST], "{REQUIREMENT}: {mark:?}");
        assert_eq!(
            seen.limits(),
            ["damaged-structure"],
            "{REQUIREMENT}: a name that holds a mark"
        );
    }
}

#[test]
fn an_alz_behind_anothers_end_is_opened() {
    const REQUIREMENT: &str = "An ALZ Behind Another's End Is Opened";
    let fixture = Fixture::new("alz-behind", "");
    let one = alz_archive(&[Entry::stored("a", &unremarkable(400))]);
    let two = alz_archive(&[Entry::deflated("second.txt", &second())]);
    let seen = fixture.seen(&[one.clone(), two].concat());
    assert_eq!(seen.found(), [SECOND], "{REQUIREMENT}");

    for (there, how) in [
        (b"EGGA and what else an EGG holds".to_vec(), "an EGG"),
        (head(), "a header alone"),
        (
            Entry::stored("a", b"").bytes()[..9].to_vec(),
            "a file's mark",
        ),
    ] {
        let seen = fixture.seen(&[one.clone(), there].concat());
        assert_eq!(seen.limits(), ["damaged-structure"], "{REQUIREMENT}: {how}");
    }
    let other_bytes = [one, b"bytes of nothing Debar knows".to_vec()].concat();
    assert_eq!(
        fixture.seen(&other_bytes).verdict(),
        "clean",
        "{REQUIREMENT}"
    );
}

#[test]
fn an_alz_file_a_limit_refuses_is_named() {
    const REQUIREMENT: &str = "An ALZ File A Limit Refuses Is Named";
    let fixture = Fixture::new("alz-limits", "");
    let large = unremarkable(LONG);
    let second = second();
    for method in [STORED, DEFLATE] {
        let archive = alz_archive(&[
            entry("large", method, &large),
            entry("second.txt", method, &second),
        ]);

        let seen = fixture.seen_with(&archive, &["--max-file-size", "75000"]);
        assert!(seen.limits().is_empty(), "{REQUIREMENT}: {method}");
        let seen = fixture.seen_with(&archive, &["--max-scan-size", "300"]);
        assert!(!seen.members().contains(&sha256(&large)), "{REQUIREMENT}");
        assert!(
            seen.limits().contains(&"scan-size".to_owned()),
            "{REQUIREMENT}: {method}"
        );
    }

    let archive = alz_archive(&[
        entry("large", DEFLATE, &large),
        entry("second.txt", DEFLATE, &second),
    ]);
    let seen = fixture.seen_with(&archive, &["--max-file-size", "40000"]);
    assert_eq!(
        seen.members(),
        hashes(&[&large[..40_000], &second]),
        "{REQUIREMENT}"
    );
    assert_eq!(seen.found(), [SECOND], "{REQUIREMENT}");
    assert_eq!(seen.limits(), ["file-size"], "{REQUIREMENT}");
}

const WHERE_EACH_FILE_WAS_COUNTED: &str = "\
Test.One:CL_TYPE_ALZ:*:*:*:*:0:1:*:
Test.Two:CL_TYPE_ALZ:*:*:*:*:*:2:*:
Test.Three:CL_TYPE_ALZ:*:*:*:*:*:3:*:
Test.Four:CL_TYPE_ALZ:*:*:*:*:*:4:*:
Test.Encrypted:CL_TYPE_ALZ:*:*:*:*:1:*:*:
Test.Small:CL_TYPE_ALZ:*:^name$:0-99:*:0:*:*:
Test.Listed:CL_TYPE_ALZ:*:*:*:9000-90000:*:*:*:
";

fn a_file(numbers: &mut Numbers) -> Entry {
    let contents = numbers.contents();
    let name = numbers.one_of(&["name", "name", "name", "na\0me"]);
    let entry = match numbers.below(20) {
        16.. => {
            let coded = numbers.coded_runs();
            let after_a_count_of_none = numbers.one_of(&[
                AfterACountOfNone::ARunStartsAnew,
                AfterACountOfNone::TheByteStillCounts,
            ]);
            let contents = contents_of(&coded, after_a_count_of_none);
            let packed = bzip2_file_of_coded_runs(&coded, &contents);
            Entry::packed_as(name, BZIP2, &contents, packed)
        }
        0..5 => entry(name, DEFLATE, &contents),
        5..8 => Entry::packed_as(name, BZIP2, &contents, bzip2_file(&contents)),
        8 => {
            let tables_not_full = bzip2_file_listing_codes_longer_by(&contents, 1);
            Entry::packed_as(name, BZIP2, &contents, tables_not_full)
        }
        9 | 10 if !contents.is_empty() => entry(name, BZIP2, &contents),
        11 => Entry::directory(name),
        12 => Entry::packed_as(name, UNKNOWN, &contents, contents.clone()),
        _ => entry(name, STORED, &contents),
    };
    match numbers.below(20) {
        0 => entry.with_the_check_of_other_bytes(),
        1 => entry.declaring(77),
        2 => entry.encrypted(),
        3..6 => entry.with_sizes_of(8),
        _ => entry,
    }
}

fn an_archive(numbers: &mut Numbers) -> Vec<u8> {
    let files: Vec<Entry> = (0..=numbers.below(4)).map(|_| a_file(numbers)).collect();
    match numbers.below(16) {
        0 => volume_of_an_alz(0, false, &files),
        1 => volume_of_an_alz(1, true, &files),
        _ => alz_archive(&files),
    }
}

#[test]
fn damaged_alz_archives_hold_what_the_reference_scanner_reads_in_them() {
    const REQUIREMENT: &str = "A Damaged ALZ Is Never Clean";
    const READ_ALIKE_BY_THE_REFERENCE_SCANNER: &str =
        "fa2bdc47179d1e9ae73193121c359dd989e5dd17236877f2f0601bb863f26bd8";
    let fixture = Fixture::new("alz-damaged-many", WHERE_EACH_FILE_WAS_COUNTED);
    let mut numbers = Numbers::from_the_start();
    let mut read = ReadInAll::nothing_yet();
    for number in 0..800 {
        let mut archive = an_archive(&mut numbers);
        if numbers.one_in(12) {
            archive.extend_from_slice(&an_archive(&mut numbers));
        }
        if number % 4 != 0 {
            numbers.damage(&mut archive, HEADER_BYTES_RECOGNISED_AS_AN_ALZ);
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
