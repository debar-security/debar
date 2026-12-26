#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::{Path, PathBuf};

use acceptance::binhex::{
    BinHexFile, LineEnd, NOTICE, RUN_MARKER, Runs, check_of, followed_by_its_check, notice_line,
    stream_of,
};
use acceptance::xml_document::base64_lines;
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use debar::{EffectiveSettings, FileResult, GivenSettings, Image, Scanner as Library};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:28546869732066696c65206d75737420626520636f6e76657274656420776974682042696e48657820342e3029:BinHex:CL_TYPE_ANY:CL_TYPE_BINHEX
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
";
const BODIES: &str = "\
Test.Data:0:*:44415441464f524b4d41524b
Test.Resource:0:*:5245534f55524345464f524b4d41524b
";
const DATA_MARK: &[u8] = b"DATAFORKMARK";
const RESOURCE_MARK: &[u8] = b"RESOURCEFORKMARK";
const DATA: &str = "Test.Data.UNOFFICIAL";
const RESOURCE: &str = "Test.Resource.UNOFFICIAL";
const UNPROVED: &str = "--unproved-extra-content";
const DAMAGED: &str = "damaged-structure";
const BINHEX_OFF: &[u8] = b"ARCHIVE:0x3FFFFDFF\n";
const LINE_ENDS: [LineEnd; 3] = [LineEnd::CarriageReturn, LineEnd::LineFeed, LineEnd::Both];
const BOTH_RUNS: [Runs; 2] = [Runs::Compressed, Runs::WrittenOut];

type Wrapping<'w> = (&'w str, &'w dyn Fn(&[u8]) -> Vec<u8>);

struct Scanner {
    directory: ScratchDirectory,
    compiled: CompiledImage,
}

#[derive(Debug)]
struct Native {
    verdict: String,
    detections: Vec<String>,
    named: Vec<String>,
}

impl Scanner {
    fn named(test: &str) -> Self {
        Self::configured(test, &[])
    }

    fn configured(test: &str, more: &[(&str, &[u8])]) -> Self {
        let directory = scratch_directory(test).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        let ours: [(&str, &[u8]); 2] = [
            ("types.ftm", FILE_TYPES.as_bytes()),
            ("local.ndb", BODIES.as_bytes()),
        ];
        for (name, contents) in ours.iter().chain(more) {
            write_file(&databases.join(name), contents).unwrap();
        }
        let compiled = compile(&databases, &directory, "loose").unwrap();
        Self {
            directory,
            compiled,
        }
    }

    fn input(&self, contents: &[u8]) -> PathBuf {
        let input = self.directory.join("input");
        write_file(&input, contents).unwrap();
        input
    }

    fn image(&self) -> &Path {
        &self.compiled.image
    }

    fn objects(&self, contents: &[u8], options: &[&str]) -> Vec<Value> {
        let mut all = vec!["--every-match"];
        all.extend_from_slice(options);
        comparison_report_objects(self.image(), &all, &self.input(contents), &self.directory)
            .unwrap()
    }

    fn below(&self, contents: &[u8], options: &[&str]) -> Vec<(String, u64)> {
        self.objects(contents, options)
            .iter()
            .skip(1)
            .map(|object| {
                (
                    object["sha256"].as_str().unwrap().to_owned(),
                    object["depth"].as_u64().unwrap(),
                )
            })
            .collect()
    }

    fn hashes_below(&self, contents: &[u8], options: &[&str]) -> Vec<String> {
        self.below(contents, options)
            .into_iter()
            .map(|(hash, _)| hash)
            .collect()
    }

    fn native(&self, contents: &[u8], settings: &[&str]) -> Native {
        let mut all = vec!["--matching.every-match=true"];
        all.extend_from_slice(settings);
        let record = native_scan(self.image(), &all, &self.input(contents)).unwrap();
        let texts = |field: &str, key: &str| {
            record[field]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|entry| entry[key].as_str().map(str::to_owned))
                .collect::<Vec<_>>()
        };
        let mut named = texts("findings", "limit");
        named.extend(texts("findings", "what"));
        named.sort();
        named.dedup();
        Native {
            verdict: record["verdict"].as_str().unwrap().to_owned(),
            detections: texts("detections", "name"),
            named,
        }
    }
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn unlike_anything(seed: u32, length: usize) -> Vec<u8> {
    let mut state = seed;
    let mut bytes = b"\x01\x00\xfe".to_vec();
    while bytes.len() < length {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        bytes.push(state.to_le_bytes()[2]);
    }
    bytes.truncate(length);
    bytes
}

fn marked(seed: u32, length: usize, mark: &[u8]) -> Vec<u8> {
    [unlike_anything(seed, length).as_slice(), mark].concat()
}

fn both_marked(data: usize, resource: usize) -> BinHexFile {
    BinHexFile::holding(
        &marked(1, data, DATA_MARK),
        &marked(2, resource, RESOURCE_MARK),
    )
}

fn the_two_forks(file: &BinHexFile, depth: u64) -> [(String, u64); 2] {
    [
        (sha256(&file.data_fork), depth),
        (sha256(&file.resource_fork), depth),
    ]
}

fn run_across_a_forks_edge() -> BinHexFile {
    let resource = [RUN_MARKER; 900];
    let header = BinHexFile::holding(&[0; 124], &resource).header();
    let header_ends_with = *header.last().unwrap();
    let data = (0..u32::MAX)
        .map(|seed| {
            [
                [header_ends_with; 12].as_slice(),
                &unlike_anything(seed, 100),
                &[seed.to_le_bytes()[0]; 12],
            ]
            .concat()
        })
        .find(|data| data.last() == Some(&check_of(data).to_be_bytes()[0]))
        .unwrap();
    BinHexFile::holding(&data, &resource)
}

#[test]
fn the_two_forks_of_a_binhex_file_are_each_scanned_as_one_object() {
    const REQUIREMENT: &str = "The Two Forks Of A BinHex File Are Each Scanned As One Object";
    let scanner = Scanner::named("binhex-forks");
    let file = both_marked(300, 200);
    let found = scanner.objects(&file.bytes(), &[]);
    assert_eq!(found[0]["type"], "CL_TYPE_BINHEX", "{REQUIREMENT}");
    assert_eq!(
        scanner.below(&file.bytes(), &[]),
        the_two_forks(&file, 1),
        "{REQUIREMENT}"
    );
    let native = scanner.native(&file.bytes(), &[]);
    assert_eq!(native.detections, [DATA, RESOURCE], "{REQUIREMENT}");

    let archive = zip_archive(&[Member::deflated("a.hqx", &file.bytes())]);
    let [data, resource] = the_two_forks(&file, 2);
    assert_eq!(
        scanner.below(&archive, &[]),
        [(sha256(&file.bytes()), 1), data, resource],
        "{REQUIREMENT}: inside a ZIP archive"
    );

    for resource_length in [0, 4] {
        let short = BinHexFile::holding(&file.data_fork, &b"abcd"[..resource_length]);
        assert_eq!(
            scanner.hashes_below(&short.bytes(), &[]),
            [sha256(&short.data_fork)],
            "{REQUIREMENT}: a resource fork of {resource_length} bytes"
        );
    }

    let literals = BinHexFile::holding(
        &[
            [RUN_MARKER; 1].repeat(3),
            vec![b'a'; 700],
            vec![RUN_MARKER; 600],
            b"end".to_vec(),
        ]
        .concat(),
        &[vec![b'b'; 3], vec![RUN_MARKER], vec![b'b'; 300]].concat(),
    );
    for line_end in LINE_ENDS {
        for runs in BOTH_RUNS {
            for mut file in [
                literals.clone(),
                run_across_a_forks_edge(),
                both_marked(300, 200),
            ] {
                file.line_end = line_end;
                file.runs = runs;
                assert_eq!(
                    scanner.below(&file.bytes(), &[]),
                    the_two_forks(&file, 1),
                    "{REQUIREMENT}: {line_end:?}, {runs:?}, {} bytes",
                    file.data_fork.len()
                );
            }
        }
    }

    for length in 7_900..=7_960 {
        let file = both_marked(length - DATA_MARK.len(), 200);
        assert_eq!(file.data_fork.len(), length);
        assert_eq!(
            scanner.below(&file.bytes(), &[]),
            the_two_forks(&file, 1),
            "{REQUIREMENT}: a data fork of {length} bytes"
        );
    }
    let long = both_marked(70_000, 20_000);
    assert_eq!(
        scanner.below(&long.bytes(), &[]),
        the_two_forks(&long, 1),
        "{REQUIREMENT}"
    );
}

fn with_a_foreign_character(mut file: Vec<u8>, at: usize) -> Vec<u8> {
    file[at] = b'~';
    file
}

fn character_near(file: &[u8], at: usize) -> usize {
    (at..file.len())
        .find(|place| !file[*place].is_ascii_whitespace())
        .unwrap()
}

#[test]
fn a_binhex_file_cut_short_or_damaged_is_scanned_as_far_as_it_goes() {
    const REQUIREMENT: &str = "A BinHex File Cut Short Or Damaged Is Scanned As Far As It Goes";
    let scanner = Scanner::named("binhex-cut");
    let file = BinHexFile::holding(&marked(1, 0, &marked(4, 30_000, DATA_MARK)), &[7; 3000]);
    let mut whole_data = file.clone();
    whole_data.data_fork = [DATA_MARK, &unlike_anything(4, 30_000)].concat();
    let bytes = whole_data.bytes();
    for cut in [200, 9_000, 20_000, 35_000] {
        let found = scanner.objects(&bytes[..cut], &[]);
        assert_eq!(found.len(), 2, "{REQUIREMENT}: cut at {cut}: {found:?}");
        let size = usize::try_from(found[1]["size"].as_u64().unwrap()).unwrap();
        assert!(
            size + 120 > cut * 2 / 3,
            "{REQUIREMENT}: cut at {cut}: {size}"
        );
        assert_eq!(
            found[1]["sha256"],
            sha256(&whole_data.data_fork[..size]),
            "{REQUIREMENT}: cut at {cut}"
        );
        let native = scanner.native(&bytes[..cut], &[]);
        assert_eq!(native.detections, [DATA], "{REQUIREMENT}: cut at {cut}");
        assert_eq!(native.named, [DAMAGED], "{REQUIREMENT}: cut at {cut}");
    }
    let mut marked_late = both_marked(20_000, 20_000);
    marked_late.runs = Runs::WrittenOut;
    let bytes = marked_late.bytes();
    let cut_within_the_resource_fork = bytes.len() - 5_000;
    let below = scanner.hashes_below(&bytes[..cut_within_the_resource_fork], &[]);
    assert_eq!(below.len(), 2, "{REQUIREMENT}");
    assert_eq!(below[0], sha256(&marked_late.data_fork), "{REQUIREMENT}");

    for (at, expected) in [
        (bytes.len() - 5_000, vec![DATA]),
        (bytes.len() - 4, vec![DATA, RESOURCE]),
    ] {
        let damaged = with_a_foreign_character(bytes.clone(), character_near(&bytes, at));
        let native = scanner.native(&damaged, &[]);
        assert_eq!(native.detections, expected, "{REQUIREMENT}: {native:?}");
        assert!(
            native.named.iter().any(|named| named == DAMAGED),
            "{REQUIREMENT}: {native:?}"
        );
    }
}

fn holding_a_broken_header(file: &BinHexFile) -> Vec<u8> {
    let mut decoded = file.stream_bytes();
    decoded[file.header().len() - 1] ^= 1;
    stream_of(&decoded, file.runs, file.line_end)
}

#[test]
fn what_the_reference_scanner_leaves_unread_of_a_binhex_file_is_scanned_in_native_mode() {
    const REQUIREMENT: &str =
        "What The Reference Scanner Leaves Unread Of A BinHex File Is Scanned In Native Mode";
    let scanner = Scanner::named("binhex-unread");
    let clean = BinHexFile::holding(&unlike_anything(7, 500), b"resources");
    let member = both_marked(500, 200);
    let notice = notice_line(LineEnd::LineFeed);

    let damaged = {
        let bytes = member.bytes();
        with_a_foreign_character(bytes.clone(), character_near(&bytes, bytes.len() - 4))
    };
    let second_stream = [clean.bytes(), b"\n".to_vec(), member.stream()].concat();
    let behind_the_forks = {
        let decoded = [clean.stream_bytes(), marked(3, 300, DATA_MARK)].concat();
        [
            notice.clone(),
            stream_of(&decoded, Runs::Compressed, LineEnd::LineFeed),
        ]
        .concat()
    };
    let after_a_line = [notice.clone(), b"Hello there\n".to_vec(), member.stream()].concat();
    let broken_header = [
        clean.bytes(),
        b"\n".to_vec(),
        holding_a_broken_header(&member),
    ]
    .concat();

    for (case, file, hashes, detections) in [
        (
            "the forks before the damage",
            damaged,
            vec![sha256(&member.data_fork), sha256(&member.resource_fork)],
            vec![DATA, RESOURCE],
        ),
        (
            "a stream further down",
            second_stream,
            vec![sha256(&member.data_fork), sha256(&member.resource_fork)],
            vec![DATA, RESOURCE],
        ),
        (
            "bytes behind the forks",
            behind_the_forks,
            vec![sha256(&marked(3, 300, DATA_MARK))],
            vec![DATA],
        ),
        (
            "a stream after a line of text",
            after_a_line,
            vec![sha256(&member.data_fork), sha256(&member.resource_fork)],
            vec![DATA, RESOURCE],
        ),
        (
            "a stream whose header does not hold",
            broken_header,
            vec![sha256(&{
                let mut decoded = member.stream_bytes();
                decoded[member.header().len() - 1] ^= 1;
                decoded
            })],
            vec![DATA, RESOURCE],
        ),
    ] {
        let without = scanner.hashes_below(&file, &[]);
        let with = scanner.hashes_below(&file, &[UNPROVED]);
        for hash in &hashes {
            assert!(!without.contains(hash), "{REQUIREMENT}: {case}");
            assert!(with.contains(hash), "{REQUIREMENT}: {case}: {with:?}");
        }
        let native = scanner.native(&file, &[]);
        assert_eq!(
            native.detections, detections,
            "{REQUIREMENT}: {case}: {native:?}"
        );
    }
}

fn library(scanner: &Scanner) -> (Image, Library) {
    let settings = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![
            ("matching.every-match".to_owned(), "true".to_owned()),
            ("image.check-interval".to_owned(), "unbounded".to_owned()),
        ],
    })
    .unwrap();
    let image = Image::open(scanner.image(), &settings).unwrap();
    let library = Library::new(&image, settings).unwrap();
    (image, library)
}

fn is_lost_silently(library: &Library, file: &[u8]) -> bool {
    let (result, _) = library
        .per_scan_settings(&[])
        .unwrap()
        .scan_stream(&mut &file[..], PathBuf::from("damaged"));
    if result.detections().len() == 2 {
        return false;
    }
    match result {
        FileResult::Scanned { not_scanned, .. } => not_scanned.is_empty(),
        FileResult::Failed { .. } => false,
        FileResult::Skipped { .. } => true,
    }
}

fn streams_behind_their_own_notices_are_not_lost(
    library: &Library,
    file: &BinHexFile,
    requirement: &str,
) {
    let first = BinHexFile::holding(b"clean data fork", b"").bytes();
    let notice = notice_line(file.line_end);
    let whole = [first.as_slice(), b"\n", &file.bytes()].concat();
    let notice_ends_at = first.len() + 1 + notice.len();
    let first_characters = notice_ends_at - 1..notice_ends_at + 40;
    assert!(!is_lost_silently(library, &whole), "{requirement}");
    for at in first_characters {
        for changed in [b'!', b'r', b'~', b' ', b':', 0] {
            let mut damaged = whole.clone();
            damaged[at] = changed;
            assert!(
                !is_lost_silently(library, &damaged),
                "{requirement}: a second stream with {changed} at {at}"
            );
        }
        let mut without = whole.clone();
        without.remove(at);
        assert!(
            !is_lost_silently(library, &without),
            "{requirement}: a second stream without its byte at {at}"
        );
        if at > notice_ends_at {
            assert!(
                !is_lost_silently(library, &whole[..at]),
                "{requirement}: a second stream cut at {at}"
            );
        }
    }
    let on_one_line: Vec<u8> = file
        .stream()
        .into_iter()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let on_the_line_of_its_notice = [
        notice.trim_ascii_end(),
        &on_one_line,
        b"\n",
        &BinHexFile::holding(b"clean data fork", b"").stream(),
    ]
    .concat();
    assert!(
        !is_lost_silently(library, &on_the_line_of_its_notice),
        "{requirement}: a stream on the line of its notice"
    );
}

fn streams_without_a_notice_are_not_lost(library: &Library, file: &BinHexFile, requirement: &str) {
    let first = BinHexFile::holding(b"clean data fork", b"").bytes();
    let first = first.trim_ascii_end();
    for between in [b"\n".as_slice(), b"", b"\0", b"\nHere is the other file:\n"] {
        let before_it = [first, between].concat();
        let whole = [before_it.as_slice(), &file.stream(), b"\n"].concat();
        assert!(
            !is_lost_silently(library, &whole),
            "{requirement}: {between:?}"
        );
        for at in before_it.len()..before_it.len() + 40 {
            for changed in [b'!', b'"', b'r', b'~', b' ', b':', 0] {
                let mut damaged = whole.clone();
                damaged[at] = changed;
                let mut longer = whole.clone();
                longer.insert(at, changed);
                for (how, damaged) in [("set", damaged), ("put in", longer)] {
                    assert!(
                        !is_lost_silently(library, &damaged),
                        "{requirement}: a second stream behind {between:?}, {changed} {how} at {at}"
                    );
                }
            }
        }
        let mut three_changed = whole.clone();
        three_changed[before_it.len() + 8..][..3].copy_from_slice(b"~~~");
        assert!(
            !is_lost_silently(library, &three_changed),
            "{requirement}: a second stream behind {between:?}, three characters changed"
        );
    }
}

fn a_colon_two_streams_share_is_not_missed(
    library: &Library,
    file: &BinHexFile,
    requirement: &str,
) {
    let first = BinHexFile::holding(b"clean data fork", b"").bytes();
    let first = first.trim_ascii_end();
    let whole = [&first[..first.len() - 1], &file.stream(), b"\n"].concat();
    let shared_at = first.len() - 1;
    for changed in 0..=u8::MAX {
        let mut damaged = whole.clone();
        damaged[shared_at] = changed;
        assert!(
            !is_lost_silently(library, &damaged),
            "{requirement}: the colon two streams share is {changed}"
        );
    }
    let mut without = whole.clone();
    without.remove(shared_at);
    assert!(
        !is_lost_silently(library, &without),
        "{requirement}: the colon two streams share is missing"
    );
}

fn other_text_beside_the_streams_is_named(scanner: &Scanner, requirement: &str) {
    let first = BinHexFile::holding(b"clean data fork", b"");
    let marked = both_marked(20, 20);
    let notice = notice_line(LineEnd::LineFeed);
    let stream = marked.stream();
    let last = stream.len() - 1;
    let prose = b"This is the second of the two files that I promised to post here last week.\n";
    let found = vec![DATA, RESOURCE];
    let joined = |parts: &[&[u8]]| parts.concat();
    for (case, file, detections) in [
        (
            "a stream behind prose that lost its first colon",
            joined(&[&first.bytes(), b"\n", prose, &stream[1..]]),
            None,
        ),
        (
            "a first stream behind prose whose first colon was changed",
            joined(&[&notice, prose, b"~", &stream[1..]]),
            None,
        ),
        (
            "a short last stream whose header was changed",
            joined(&[&first.bytes(), &stream[..5], b"~", &stream[6..]]),
            None,
        ),
        (
            "prose between two streams",
            joined(&[&first.bytes(), b"\n", prose, &stream]),
            Some(&found),
        ),
        (
            "a checksum behind the stream",
            joined(&[
                &marked.bytes(),
                b"\nMD5: d41d8cd98f00b204e9800998ecf8427e\n",
            ]),
            Some(&found),
        ),
        (
            "one letter behind the stream",
            joined(&[&marked.bytes(), b"\nx"]),
            Some(&found),
        ),
        (
            "a letter where the last colon was",
            joined(&[&notice, &stream[..last], b"x\n"]),
            Some(&found),
        ),
        (
            "a letter behind long blanks",
            joined(&[&marked.bytes(), &b"\n".repeat(20_000), b"x"]),
            Some(&found),
        ),
        (
            "a notice cut short",
            joined(&[&marked.bytes(), b"\n", &NOTICE[..NOTICE.len() - 1]]),
            Some(&found),
        ),
        (
            "prose after the notice and no stream",
            joined(&[&notice, b"is the line such a file starts with.\n"]),
            None,
        ),
    ] {
        let native = scanner.native(&file, &[]);
        assert!(
            native.named.iter().any(|named| named == DAMAGED),
            "{requirement}: {case}: {native:?}"
        );
        assert_ne!(native.verdict, "clean", "{requirement}: {case}");
        if let Some(detections) = detections {
            assert_eq!(
                &native.detections, detections,
                "{requirement}: {case}: {native:?}"
            );
        }
    }
}

fn text_and_streams_beside_other_text_are_scanned(scanner: &Scanner, requirement: &str) {
    let marked = both_marked(20, 20);
    let stream = marked.stream();
    let notice = notice_line(LineEnd::LineFeed);
    let another_in_place_of_the_colon = [&notice, b"~".as_slice(), &stream[1..]].concat();
    assert_eq!(
        scanner
            .native(&another_in_place_of_the_colon, &[])
            .detections,
        [DATA, RESOURCE],
        "{requirement}: another character in place of the first colon"
    );

    let first = BinHexFile::holding(b"clean data fork", b"");
    let mut text = b"a line that somebody wrote\n".repeat(20);
    text.extend(DATA_MARK);
    let beside = [first.bytes(), text].concat();
    let native = scanner.native(&beside, &[]);
    assert_eq!(native.detections, [DATA], "{requirement}: text: {native:?}");
    assert!(native.named.iter().any(|named| named == DAMAGED));

    let blank = b" \n".repeat(3_000);
    let beside_blanks = [first.bytes(), blank].concat();
    let mut below = scanner.hashes_below(&beside_blanks, &[UNPROVED]);
    below.retain(|hash| *hash != sha256(&beside_blanks));
    assert_eq!(
        below,
        [sha256(b"clean data fork")],
        "{requirement}: what is blank is not scanned a second time"
    );
}

fn headers_that_say_little_are_named(scanner: &Scanner, file: &BinHexFile, requirement: &str) {
    let clean = BinHexFile::holding(b"clean data fork", b"").bytes();
    let mut nameless_of_nothing = BinHexFile::holding(b"", b"");
    nameless_of_nothing.name = Vec::new();
    let mut header_check_fails = file.stream_bytes();
    header_check_fails[file.header().len() - 1] ^= 1;
    for (case, damaged) in [
        (
            "a second stream cut within its header",
            [clean.as_slice(), b"\n", &file.stream()[..12]].concat(),
        ),
        (
            "a second header of no name and no forks",
            [
                clean.as_slice(),
                b"\n",
                &nameless_of_nothing.stream(),
                b"\n",
            ]
            .concat(),
        ),
        (
            "a header whose check fails",
            [
                notice_line(file.line_end),
                stream_of(&header_check_fails, file.runs, file.line_end),
            ]
            .concat(),
        ),
    ] {
        let native = scanner.native(&damaged, &[]);
        assert_eq!(native.named, [DAMAGED], "{requirement}: {case}: {native:?}");
    }
    let mut only_a_resource_fork = BinHexFile::holding(b"", &marked(2, 200, RESOURCE_MARK));
    only_a_resource_fork.name = Vec::new();
    let native = scanner.native(
        &[clean.as_slice(), b"\n", &only_a_resource_fork.stream()].concat(),
        &[],
    );
    assert_eq!(
        (native.detections.as_slice(), native.named.len()),
        ([RESOURCE.to_owned()].as_slice(), 0),
        "{requirement}: no name and only a resource fork: {native:?}"
    );
}

#[test]
fn damage_in_a_binhex_file_is_named() {
    const REQUIREMENT: &str = "Damage In A BinHex File Is Named";
    let scanner = Scanner::named("binhex-damage");
    let file = both_marked(20, 20);
    let bytes = file.bytes();
    let stream_starts_at = notice_line(file.line_end).len();
    let closing_colon_at = stream_starts_at + file.stream().len() - 1;

    let mut failing_check = file.stream_bytes();
    let last = failing_check.len() - 1;
    failing_check[last] ^= 1;
    let with_a_failing_check = [
        notice_line(file.line_end),
        stream_of(&failing_check, file.runs, file.line_end),
    ]
    .concat();
    for (case, damaged) in [
        ("a check that fails", with_a_failing_check),
        (
            "a stream cut short",
            bytes[..stream_starts_at + 60].to_vec(),
        ),
        (
            "a header that does not hold",
            [
                BinHexFile::holding(b"clean data fork", b"").bytes(),
                holding_a_broken_header(&file),
            ]
            .concat(),
        ),
    ] {
        let native = scanner.native(&damaged, &[]);
        assert!(
            native.named.iter().any(|named| named == DAMAGED),
            "{REQUIREMENT}: {case}: {native:?}"
        );
        assert_ne!(native.verdict, "clean", "{REQUIREMENT}: {case}");
    }

    let mut two_bad_characters = bytes.clone();
    for at in [3, 8] {
        two_bad_characters[stream_starts_at + at] = b'~';
    }
    let native = scanner.native(&two_bad_characters, &[]);
    assert_eq!(
        native.named,
        [DAMAGED],
        "{REQUIREMENT}: a header with two bad characters"
    );

    let (_image, library) = library(&scanner);
    streams_behind_their_own_notices_are_not_lost(&library, &file, REQUIREMENT);
    streams_without_a_notice_are_not_lost(&library, &file, REQUIREMENT);
    a_colon_two_streams_share_is_not_missed(&library, &file, REQUIREMENT);
    headers_that_say_little_are_named(&scanner, &file, REQUIREMENT);
    other_text_beside_the_streams_is_named(&scanner, REQUIREMENT);
    text_and_streams_beside_other_text_are_scanned(&scanner, REQUIREMENT);
    assert!(!is_lost_silently(&library, &bytes), "{REQUIREMENT}");
    let changed_silently: Vec<(usize, u8)> = (stream_starts_at..bytes.len())
        .flat_map(|at| {
            let whole = bytes[at];
            [whole ^ 0x01, whole ^ 0x80, b':', b' ', b'!', b'r', 0]
                .into_iter()
                .filter(move |changed| *changed != whole)
                .map(move |changed| (at, changed))
        })
        .filter(|(at, changed)| {
            let mut damaged = bytes.clone();
            damaged[*at] = *changed;
            is_lost_silently(&library, &damaged)
        })
        .collect();
    let cut_silently: Vec<usize> = (stream_starts_at + 1..closing_colon_at)
        .filter(|length| is_lost_silently(&library, &bytes[..*length]))
        .collect();
    assert!(
        changed_silently.is_empty() && cut_silently.is_empty(),
        "{REQUIREMENT}: changed {changed_silently:?}, cut {cut_silently:?}"
    );
}

#[test]
fn a_binhex_fork_declared_longer_than_the_largest_file_names_that_limit() {
    const REQUIREMENT: &str =
        "A BinHex Fork Declared Longer Than The Largest File Names That Limit";
    let scanner = Scanner::named("binhex-declared");
    let file = both_marked(500, 200);
    let settings = ["--limits.file-size=1MiB"];
    let mut data_too_long = file.clone();
    data_too_long.declared_data_fork = 2 << 20;
    let mut resource_too_long = file.clone();
    resource_too_long.declared_resource_fork = 2 << 20;
    for (case, declaring, detections) in [
        ("the data fork", data_too_long, Vec::new()),
        ("the resource fork", resource_too_long, vec![DATA]),
    ] {
        let native = scanner.native(&declaring.bytes(), &settings);
        assert!(
            native.named.iter().any(|named| named == "file-size"),
            "{REQUIREMENT}: {case}: {native:?}"
        );
        assert_ne!(native.verdict, "clean", "{REQUIREMENT}: {case}");
        assert!(
            detections
                .iter()
                .all(|name| native.detections.iter().any(|found| found == name)),
            "{REQUIREMENT}: {case}: {native:?}"
        );
    }
}

#[test]
fn a_whole_binhex_file_with_nothing_detected_is_clean() {
    const REQUIREMENT: &str = "A Whole BinHex File With Nothing Detected Is Clean";
    let scanner = Scanner::named("binhex-clean");
    let member = BinHexFile::holding(b"clean data fork", b"");
    let mut without_a_name = member.clone();
    without_a_name.name = Vec::new();
    let without_a_name = [member.bytes(), without_a_name.bytes()].concat();
    for (case, file) in [
        ("seven files one after another", member.bytes().repeat(7)),
        ("a second file without a name", without_a_name),
    ] {
        let native = scanner.native(&file, &[]);
        assert!(native.named.is_empty(), "{REQUIREMENT}: {case}: {native:?}");
        assert_eq!(native.verdict, "clean", "{REQUIREMENT}: {case}");
    }
    let file = BinHexFile::holding(&unlike_anything(7, 20_000), &unlike_anything(8, 300));
    let mut files = Vec::new();
    for line_end in LINE_ENDS {
        let mut file = file.clone();
        file.line_end = line_end;
        files.push(("a whole file", file.bytes()));
    }
    let mut blanks_around = file.clone();
    blanks_around.text_after = b" \n".repeat(1500);
    files.push(("blank lines after the stream", blanks_around.bytes()));
    files.push((
        "a file of empty forks",
        BinHexFile::holding(b"", b"").bytes(),
    ));
    let mut blanks_and_notices = file.clone();
    blanks_and_notices.text_after = [
        b" \n\0".repeat(3_000),
        notice_line(LineEnd::LineFeed).repeat(500),
        b"\n".repeat(9_000),
    ]
    .concat();
    files.push((
        "long blanks and notices after the stream",
        blanks_and_notices.bytes(),
    ));
    files.push(("the notice alone", notice_line(LineEnd::LineFeed)));
    files.push((
        "a text that quotes the notice",
        [
            b"The line reads ".as_slice(),
            NOTICE,
            b" and nothing else.\n",
        ]
        .concat(),
    ));
    for (case, contents) in files {
        let native = scanner.native(&contents, &[]);
        assert_eq!(native.verdict, "clean", "{REQUIREMENT}: {case}: {native:?}");
        assert!(native.named.is_empty(), "{REQUIREMENT}: {case}: {native:?}");
    }

    a_whole_file_in_a_mail_is_clean(REQUIREMENT);

    let off = Scanner::configured("binhex-off", &[("daily.cfg", BINHEX_OFF)]);
    let file = BinHexFile::holding(&followed_by_its_check(b"clean"), b"");
    let native = off.native(&file.bytes(), &[]);
    assert_eq!(native.verdict, "incomplete", "{REQUIREMENT}: {native:?}");
    assert!(
        native.named.iter().any(|named| named == "binhex-file"),
        "{REQUIREMENT}: {native:?}"
    );
    assert_eq!(off.below(&file.bytes(), &[]), [], "{REQUIREMENT}");
}

fn part_of_a_mail(headers: &str, content: &[u8]) -> Vec<u8> {
    [
        b"--b\nContent-Type: text/plain\n\nwords\n--b\n".as_slice(),
        headers.as_bytes(),
        b"\n",
        content,
        b"\n--b--\n",
    ]
    .concat()
}

fn mail_holding(entity: &[u8]) -> Vec<u8> {
    [
        b"Received: by a.b\nMIME-Version: 1.0\n\
Content-Type: multipart/mixed; boundary=b\n\n"
            .as_slice(),
        entity,
    ]
    .concat()
}

fn a_whole_file_in_a_mail_is_clean(requirement: &str) {
    const MAIL_TYPES: &[u8] = b"0:0:52656365697665643a20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL\n\
0:0:46726f6d20:Mailbox:CL_TYPE_ANY:CL_TYPE_MAIL\n";
    let scanner = Scanner::configured("binhex-in-mail", &[("mail.ftm", MAIL_TYPES)]);
    let whole = BinHexFile::holding(b"clean data fork", b"clean resource fork").bytes();
    let marked = both_marked(200, 100).bytes();
    let mut cut_short = marked.clone();
    cut_short.truncate(marked.len() / 2);
    let of_type = "Content-Type: application/mac-binhex40; name=\"a.hqx\"\n";
    let stated = format!("{of_type}Content-Transfer-Encoding: 7bit\n");
    let as_binhex = format!("{of_type}Content-Transfer-Encoding: binhex\n");
    let in_base64 = format!("{of_type}Content-Transfer-Encoding: base64\n");
    let as_bytes = "Content-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n";
    let wrappings: [Wrapping<'_>; 9] = [
        ("a type of its own", &|file| {
            mail_holding(&part_of_a_mail(&stated, file))
        }),
        ("an encoding of its own", &|file| {
            mail_holding(&part_of_a_mail(&as_binhex, file))
        }),
        ("blank lines before it", &|file| {
            mail_holding(&part_of_a_mail(&stated, &[b"\n\n", file].concat()))
        }),
        ("base64", &|file| {
            mail_holding(&part_of_a_mail(&in_base64, base64_lines(file).as_bytes()))
        }),
        ("base64 of any type", &|file| {
            mail_holding(&part_of_a_mail(as_bytes, base64_lines(file).as_bytes()))
        }),
        ("a part of text", &|file| {
            mail_holding(&part_of_a_mail("Content-Type: text/plain\n", file))
        }),
        ("the message's own text", &|file| {
            [b"Received: by a.b\nSubject: a\n\n".as_slice(), file].concat()
        }),
        ("a message forwarded", &|file| {
            let forwarded = String::from_utf8(mail_holding(&part_of_a_mail(&stated, file)))
                .unwrap()
                .replace("--b", "--c")
                .replace("boundary=b", "boundary=c");
            mail_holding(&part_of_a_mail(
                "Content-Type: message/rfc822\n",
                forwarded.as_bytes(),
            ))
        }),
        ("a mailbox", &|file| {
            let message = mail_holding(&part_of_a_mail(&stated, file));
            [
                b"From a@b Thu Jan  1 00:00:00 2026\n".as_slice(),
                &message,
                b"\nFrom a@b Thu Jan  1 00:00:00 2026\n",
                &message,
            ]
            .concat()
        }),
    ];
    for (case, wrapped) in wrappings {
        let native = scanner.native(&wrapped(&whole), &[]);
        assert_eq!(native.verdict, "clean", "{requirement}: {case}: {native:?}");
        let native = scanner.native(&wrapped(&marked), &[]);
        assert_eq!(native.detections, [DATA, RESOURCE], "{requirement}: {case}");
        let native = scanner.native(&wrapped(&cut_short), &[]);
        assert!(
            !native.named.is_empty(),
            "{requirement}: {case}: {native:?}"
        );
    }
    only_what_was_not_opened_is_named(requirement, &scanner, &whole, &stated);
}

fn only_what_was_not_opened_is_named(
    requirement: &str,
    scanner: &Scanner,
    whole: &[u8],
    stated: &str,
) {
    let quoted: Vec<u8> = whole
        .split_inclusive(|byte| *byte == b'\n')
        .flat_map(|line| [b"> ", line].concat())
        .collect();
    let not_binhex = b"no file at all\n".as_slice();
    for (case, file, headers) in [
        ("quoted", quoted.as_slice(), "Content-Type: text/plain\n"),
        ("no BinHex file where one is stated", not_binhex, stated),
    ] {
        let native = scanner.native(&mail_holding(&part_of_a_mail(headers, file)), &[]);
        assert_eq!(native.named, ["binhex-file"], "{requirement}: {case}");
    }
    let next_part = b"--b\nContent-Type: text/plain\n\nwords after it\n";
    for behind_it in [next_part.as_slice(), b""] {
        for empty in [b"".as_slice(), b"\n\n"] {
            let native = scanner.native(
                &mail_holding(&part_of_a_mail(stated, &[empty, behind_it].concat())),
                &[],
            );
            assert_eq!(native.verdict, "clean", "{requirement}: empty: {native:?}");
        }
    }
    let first_line = whole.windows(2).position(|two| two == b"\n:").unwrap();
    let without_notice = &whole[first_line + 1..];
    let message = "Content-Type: message/rfc822\nContent-Transfer-Encoding: binhex\n";
    let native = scanner.native(&mail_holding(&part_of_a_mail(message, without_notice)), &[]);
    assert_eq!(
        native.named,
        ["binhex-file"],
        "{requirement}: without its notice"
    );
}
