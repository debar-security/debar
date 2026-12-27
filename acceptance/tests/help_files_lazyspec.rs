#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write as _;
use std::path::Path;

use acceptance::help_file::{HelpFile, RESET_TABLE};
use acceptance::lzx_compression::{FRAME_BYTES, LzxBlocks, LzxSettings};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:49545346:MS CHM:CL_TYPE_ANY:CL_TYPE_MSCHM
0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ
";
const LITTLE_ROOM: &str = "--memory.extra-content=1KiB";
const BODIES: &str = "Test.Member:0:*:4d454d424552424f4459\n";
const MEMBER: &str = "Test.Member.UNOFFICIAL";
const MAX_FILES: &str = "Heuristics.Limits.Exceeded.MaxFiles";
const UNPROVED: &str = "--unproved-extra-content";
const DAMAGED: &str = "damaged-structure";
const DECLARED_LENGTH_AT: usize = 104;
const CHUNK_COUNT_AT: usize = 164;
const STORED_PIECE: usize = 512;
const INTERVAL_BYTES: usize = 2 * FRAME_BYTES;

fn databases(test: &str, container_signatures: &str) -> (ScratchDirectory, CompiledImage) {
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

fn members(found: &[Value]) -> Vec<&Value> {
    found
        .iter()
        .filter(|object| object["parent"] == found[0]["id"])
        .collect()
}

fn member_hashes(found: &[Value]) -> Vec<String> {
    members(found)
        .into_iter()
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect()
}

struct Scanned {
    verdict: String,
    detections: Vec<String>,
    limits_named: Vec<String>,
    findings: usize,
}

fn scanned(directory: &Path, image: &Path, contents: &[u8], settings: &[&str]) -> Scanned {
    let input = directory.join("scanned");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--matching.every-match=true"];
    all.extend_from_slice(settings);
    let record = native_scan(image, &all, &input).unwrap();
    let texts = |field: &str, key: &str| -> Vec<String> {
        record[field]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| entry[key].as_str().map(str::to_owned))
            .collect()
    };
    Scanned {
        verdict: record["verdict"].as_str().unwrap().to_owned(),
        detections: texts("detections", "name"),
        limits_named: texts("findings", "limit"),
        findings: record["findings"].as_array().map_or(0, Vec::len),
    }
}

fn text(tag: &str, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of {tag}, plain words\n").into_bytes())
        .take(length)
        .collect()
}

fn holding(body: &[u8], tag: &str) -> Vec<u8> {
    [text(tag, 700).as_slice(), body, b"\n"].concat()
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn bytes_of(help: &HelpFile) -> Vec<u8> {
    help.written().unwrap().bytes
}

fn settings_of_each_kind() -> [LzxSettings; 4] {
    [
        (15, LzxBlocks::Verbatim, None),
        (17, LzxBlocks::Aligned, None),
        (16, LzxBlocks::Uncompressed, None),
        (21, LzxBlocks::Verbatim, Some(12_000_000)),
    ]
    .map(|(window_bits, blocks, translation_size)| LzxSettings {
        window_bits,
        blocks,
        translation_size,
    })
}

#[test]
fn a_help_files_pages_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "A Help File's Pages Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("chm-pages", "");
    let stored = text("a stored file", 1_300);
    let first = text("the first page", 90_000);
    let second = holding(b"MEMBERBODY", "the second page");
    let third = text("the third page", 200_000);
    for settings in settings_of_each_kind() {
        let help = HelpFile::of(&[
            ("/c.htm", &third),
            ("/a.htm", &first),
            ("/b.htm", &second),
            ("/empty.htm", b""),
        ])
        .with_stored("/#SYSTEM", &stored)
        .compressed_by(settings);

        let found = objects(&directory, &compiled.image, &bytes_of(&help), &[]);

        assert_eq!(found[0]["type"], "CL_TYPE_MSCHM", "{REQUIREMENT}");
        assert_eq!(
            member_hashes(&found),
            [
                sha256(&stored),
                sha256(&first),
                sha256(&second),
                sha256(&third)
            ],
            "{REQUIREMENT}: {settings:?}"
        );
        assert!(
            members(&found).iter().all(|member| member["depth"] == 1),
            "{REQUIREMENT}"
        );
        assert_eq!(detections(members(&found)[2]), [MEMBER], "{REQUIREMENT}");
        assert_eq!(
            detections(&found[0]).is_empty(),
            settings.blocks != LzxBlocks::Uncompressed,
            "{REQUIREMENT}: {settings:?}"
        );
    }

    let text_alone = [b"ITSF".as_slice(), &text("no help file", 900)].concat();
    assert_eq!(
        objects(&directory, &compiled.image, &text_alone, &[]).len(),
        1,
        "{REQUIREMENT}"
    );
    let seen = scanned(&directory, &compiled.image, &text_alone, &[]);
    assert_eq!(seen.verdict, "clean", "{REQUIREMENT}");
    assert_eq!(seen.findings, 0, "{REQUIREMENT}");
}

#[test]
fn each_help_file_entry_is_tested_against_container_signatures_by_its_name_size_and_position() {
    const REQUIREMENT: &str = "Each Help File Entry Is Tested Against Container Signatures By Its Name, Size And Position";
    let (directory, compiled) = databases(
        "chm-container-signatures",
        "\
Test.First:CL_TYPE_MSCHM:*:^/#system$:0:*:0:0:*:
Test.Entry:CL_TYPE_MSCHM:*:^/d/evil\\.js$:0:17:0:1:*:
Test.Empty:CL_TYPE_MSCHM:*:^/e\\.htm$:0:0:*:2:*:
Test.Cut:CL_TYPE_MSCHM:*:^/f$:0:5:*:3:*:
Test.Lost:CL_TYPE_MSCHM:*:^/lost\\.htm$:0:3000:*:4:*:
Test.AsCabinet:CL_TYPE_MSCAB:*:evil:*:*:*:*:*:
Test.WrongPosition:CL_TYPE_MSCHM:*:^/d/evil\\.js$:*:*:*:2:*:
",
    );
    let help = HelpFile::of(&[
        ("/d/evil.js", b"seventeen bytes!\n"),
        ("/e.htm", b""),
        ("/f\0rest", b"five\n"),
    ])
    .with_stored("/#system", &text("a stored file", 100))
    .with_entry("/lost.htm", 1, 10_000_000, 3_000);

    let found = objects(&directory, &compiled.image, &bytes_of(&help), &[]);

    let mut names = detections(&found[0]);
    names.sort_unstable();
    names.dedup();
    assert_eq!(
        names,
        [
            "Test.Cut.UNOFFICIAL",
            "Test.Empty.UNOFFICIAL",
            "Test.Entry.UNOFFICIAL",
            "Test.First.UNOFFICIAL",
            "Test.Lost.UNOFFICIAL",
        ],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_damaged_help_file_keeps_what_its_listing_and_its_section_still_give() {
    const REQUIREMENT: &str =
        "A Damaged Help File Keeps What Its Listing And Its Section Still Give";
    let (directory, compiled) = databases("chm-damaged", "");
    let named_as_damaged = |case: &str, file: &[u8]| {
        let seen = scanned(&directory, &compiled.image, file, &[]);
        assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}: {case}");
        assert!(
            seen.limits_named.contains(&DAMAGED.to_owned()),
            "{REQUIREMENT}: {case}: {:?}",
            seen.limits_named
        );
    };

    let long = text("a long page", INTERVAL_BYTES);
    let later = text("a later page", 900);
    let help_of_two_pages = HelpFile::of(&[("/a.htm", &long), ("/b.htm", &later)]);
    let written = help_of_two_pages.written().unwrap();
    let mut damaged = written.bytes.clone();
    damaged[written.frames_at[1] + 40..written.frames_at[2]].fill(0xff);
    let found = objects(&directory, &compiled.image, &damaged, &[]);
    assert_eq!(
        member_hashes(&found),
        [sha256(&long[..FRAME_BYTES]), sha256(&later)],
        "{REQUIREMENT}: the second frame"
    );
    named_as_damaged("the second frame", &damaged);

    let tail = holding(b"MEMBERBODY", "the end of a stored file");
    let stored = [text("a stored file", 4 * STORED_PIECE).as_slice(), &tail].concat();
    let mut help = HelpFile::of(&[("/a.htm", &later)]);
    help.after_the_file = stored.clone();
    let whole = bytes_of(&help);
    let start = help.written().unwrap();
    let from_the_section = whole.len() - stored.len() - start.structure.end;
    help.entries.push(acceptance::help_file::Entry::new(
        "/cut.bin",
        0,
        from_the_section,
        stored.len() + 5_000,
    ));
    let file = bytes_of(&help);
    let found = objects(&directory, &compiled.image, &file, &[]);
    let pieces = stored.len() - stored.len() % STORED_PIECE;
    assert_eq!(
        member_hashes(&found),
        [sha256(&later), sha256(&stored[..pieces])],
        "{REQUIREMENT}: a stored file cut short"
    );
    let seen = scanned(&directory, &compiled.image, &file, &[]);
    assert_eq!(seen.detections, [MEMBER], "{REQUIREMENT}");
    help.after_the_file = text("a stored file", 1_700);
    named_as_damaged("a stored file cut short", &bytes_of(&help));

    let mut more_chunks_than_it_holds = written.bytes.clone();
    more_chunks_than_it_holds[DECLARED_LENGTH_AT..DECLARED_LENGTH_AT + 4]
        .copy_from_slice(&u32::MAX.to_le_bytes());
    more_chunks_than_it_holds[CHUNK_COUNT_AT..CHUNK_COUNT_AT + 4]
        .copy_from_slice(&1_000u32.to_le_bytes());
    let found = objects(&directory, &compiled.image, &more_chunks_than_it_holds, &[]);
    assert_eq!(
        member_hashes(&found),
        [sha256(&long), sha256(&later)],
        "{REQUIREMENT}: more chunks than it holds"
    );
    named_as_damaged("more chunks than it holds", &more_chunks_than_it_holds);

    let mut past_the_end = help_of_two_pages.clone();
    let last = past_the_end.entries.last_mut().unwrap();
    last.offset += last.length / 2;
    let past_the_end = bytes_of(&past_the_end);
    let found = objects(&directory, &compiled.image, &past_the_end, &[]);
    assert_eq!(
        member_hashes(&found).first(),
        Some(&sha256(&long)),
        "{REQUIREMENT}: a page past the end"
    );
    named_as_damaged("a page past the end", &past_the_end);

    for (case, length) in [("its header", 90), ("its listing", 2_000)] {
        let cut = &written.bytes[..length];
        assert_eq!(
            objects(&directory, &compiled.image, cut, &[]).len(),
            1,
            "{REQUIREMENT}: {case}"
        );
        named_as_damaged(case, cut);
    }
}

fn with_a_misleading_table(hidden: &[u8]) -> Vec<u8> {
    let page = [text("a page", 70_000).as_slice(), hidden].concat();
    let written = HelpFile::of(&[("/a.htm", &page)]).written().unwrap();
    let mut bytes = written.bytes.clone();
    let entries = written.system_files[RESET_TABLE].start + 40;
    let first = bytes[entries..entries + 8].to_vec();
    bytes[entries + 16..entries + 24].copy_from_slice(&first);
    bytes
}

fn gzip_file(contents: &[u8]) -> Vec<u8> {
    let mut compressed = GzEncoder::new(Vec::new(), Compression::default());
    compressed.write_all(contents).unwrap();
    compressed.finish().unwrap()
}

fn what_leaves_it_out_is_named(
    directory: &Path,
    image: &Path,
    ordinary: &HelpFile,
    harmless: &[u8],
    requirement: &str,
) {
    let holds_a_gzip_file = bytes_of(
        &ordinary
            .clone()
            .with_unlisted_compressed(&gzip_file(&text("nothing", 5_000))),
    );
    let in_little_room = scanned(directory, image, &holds_a_gzip_file, &[LITTLE_ROOM]);
    assert_eq!(in_little_room.verdict, "clean", "{requirement}");
    let left_out = scanned(
        directory,
        image,
        harmless,
        &["--limits.extra-content-objects=0"],
    );
    assert_eq!(left_out.verdict, "incomplete", "{requirement}");
    assert!(
        left_out
            .limits_named
            .contains(&"extra-content-objects".to_owned()),
        "{requirement}: {:?}",
        left_out.limits_named
    );
}

#[test]
fn what_a_help_file_holds_beside_its_listed_files_is_scanned_in_native_mode() {
    const REQUIREMENT: &str =
        "What A Help File Holds Beside Its Listed Files Is Scanned In Native Mode";
    let (directory, compiled) = databases("chm-beside-its-listing", "");
    let hidden = holding(b"MEMBERBODY", "what the listing leaves out");
    let ordinary = HelpFile::of(&[
        ("/a.htm", &text("the first page", 90_000)),
        ("/b.htm", &text("the second page", 900)),
    ])
    .with_stored("/#SYSTEM", &text("a stored file", 300));
    let mut past_the_declared_end = ordinary.clone().with_unlisted_compressed(&hidden);
    past_the_declared_end.declared_length = Some(u64::try_from(ordinary.compressed.len()).unwrap());
    let mut after_the_data = ordinary.clone();
    after_the_data.after_the_compressed_data = hidden.clone();
    let mut after_the_file = ordinary.clone();
    after_the_file.after_the_file = hidden.clone();
    let mut in_the_directory = ordinary.clone();
    in_the_directory.in_the_unused_space_of_each_chunk = hidden.clone();
    let table_misled = with_a_misleading_table(&hidden);

    for (place, file) in [
        (
            "the compressed section",
            bytes_of(&ordinary.clone().with_unlisted_compressed(&hidden)),
        ),
        (
            "the stored section",
            bytes_of(&ordinary.clone().with_unlisted_stored(&hidden)),
        ),
        (
            "a file of the format's own",
            bytes_of(&ordinary.clone().with_stored("::Another", &hidden)),
        ),
        ("past the declared end", bytes_of(&past_the_declared_end)),
        ("after the compressed data", bytes_of(&after_the_data)),
        ("after the file", bytes_of(&after_the_file)),
        (
            "the unused space of the directory",
            bytes_of(&in_the_directory),
        ),
    ] {
        let of_a_member = |options: &[&str]| -> usize {
            objects(&directory, &compiled.image, &file, options)
                .iter()
                .skip(1)
                .filter(|object| {
                    detections(object)
                        .first()
                        .is_some_and(|name| name == MEMBER)
                })
                .count()
        };
        assert_eq!(of_a_member(&[]), 0, "{REQUIREMENT}: {place}");
        assert!(of_a_member(&[UNPROVED]) > 0, "{REQUIREMENT}: {place}");
        for options in [&[][..], &[LITTLE_ROOM]] {
            let seen = scanned(&directory, &compiled.image, &file, options);
            assert_eq!(seen.detections, [MEMBER], "{REQUIREMENT}: {place}");
        }
    }
    let seen = scanned(&directory, &compiled.image, &table_misled, &[]);
    assert_eq!(seen.detections, [MEMBER], "{REQUIREMENT}: a table");

    let harmless = bytes_of(
        &ordinary
            .clone()
            .with_unlisted_compressed(&text("nothing", 5_000)),
    );
    let whole = scanned(&directory, &compiled.image, &harmless, &[]);
    assert_eq!(
        (whole.verdict.as_str(), whole.findings),
        ("clean", 0),
        "{REQUIREMENT}"
    );
    let objects_of =
        |help: &HelpFile| objects(&directory, &compiled.image, &bytes_of(help), &[UNPROVED]).len();
    assert_eq!(
        objects_of(&ordinary.clone().with_unlisted_compressed(&[0; 5_000])),
        objects_of(&ordinary),
        "{REQUIREMENT}: one byte repeated"
    );
    what_leaves_it_out_is_named(
        &directory,
        &compiled.image,
        &ordinary,
        &harmless,
        REQUIREMENT,
    );
}

#[test]
fn a_help_files_page_over_a_size_limit_is_cut_to_fit() {
    const REQUIREMENT: &str = "A Help File's Page Over A Size Limit Is Cut To Fit";
    let (directory, compiled) = databases(
        "chm-size-limits",
        "\
Test.B:CL_TYPE_MSCHM:*:^/b\\.htm$:*:*:*:1:*:
Test.C:CL_TYPE_MSCHM:*:^/c\\.htm$:*:*:*:2:*:
",
    );
    let large = text("a large page", 300_000);
    let small = holding(b"MEMBERBODY", "a small page");
    let help = HelpFile::of(&[
        ("/a.htm", &large),
        ("/b.htm", &small),
        ("/c.htm", &text("the last page", 900)),
    ]);
    let file = bytes_of(&help);
    let limit = 140_000;
    assert!(file.len() < limit);
    let limit_text = limit.to_string();

    let found = objects(
        &directory,
        &compiled.image,
        &file,
        &["--max-file-size", &limit_text],
    );
    assert_eq!(
        member_hashes(&found)[..2],
        [sha256(&large[..limit]), sha256(&small)],
        "{REQUIREMENT}: the file-size limit"
    );
    let setting = format!("--limits.file-size={limit_text}B");
    let seen = scanned(&directory, &compiled.image, &file, &[&setting]);
    assert!(
        seen.limits_named.contains(&"file-size".to_owned()),
        "{REQUIREMENT}: {:?}",
        seen.limits_named
    );

    let left_for_the_page = 69_218;
    let scan_size = (file.len() + left_for_the_page).to_string();
    let found = objects(
        &directory,
        &compiled.image,
        &file,
        &["--max-scan-size", &scan_size],
    );
    assert_eq!(
        member_hashes(&found),
        [sha256(&large[..left_for_the_page])],
        "{REQUIREMENT}: the scan-size limit"
    );

    let found = objects(
        &directory,
        &compiled.image,
        &file,
        &["--max-files", "2", "--alert-exceeds-max"],
    );
    assert_eq!(
        member_hashes(&found),
        [sha256(&large)],
        "{REQUIREMENT}: the file-count limit"
    );
    let names: Vec<String> = found.iter().flat_map(detections).collect();
    assert!(
        names.contains(&MAX_FILES.to_owned()),
        "{REQUIREMENT}: {names:?}"
    );
    assert!(
        !names.contains(&"Test.C.UNOFFICIAL".to_owned()),
        "{REQUIREMENT}: {names:?}"
    );
}
