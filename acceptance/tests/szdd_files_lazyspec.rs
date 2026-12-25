#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write as _;
use std::path::Path;

use acceptance::szdd_file::{
    HEADER_BYTES, NO_LETTER, Token, compressed, compressed_with_the_early_method, data_of,
    literals, szdd_file, tokens_with_copies,
};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:535a4444:compress.exed:CL_TYPE_ANY:CL_TYPE_MSSZDD
0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ
";
const BODIES: &str = "\
Test.Member:0:*:4d454d424552424f4459
Test.Spaces:0:0:20202020204d454d424552424f4459
";
const MEMBER: &str = "Test.Member.UNOFFICIAL";
const SPACES: &str = "Test.Spaces.UNOFFICIAL";
const MAX_FILE_SIZE: &str = "Heuristics.Limits.Exceeded.MaxFileSize";
const OUTPUT_STEP: usize = 2048;
const UNPROVED: &str = "--unproved-extra-content";

fn databases(test: &str) -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, contents) in [("types.ftm", FILE_TYPES), ("local.ndb", BODIES)] {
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

fn contents_reported(found: &[Value]) -> Vec<String> {
    found
        .iter()
        .filter(|object| object["parent"] == found[0]["id"])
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

fn text_holding(body: &[u8], repeated: usize) -> Vec<u8> {
    let mut text = Vec::new();
    for line in 0..repeated {
        text.extend_from_slice(
            format!("line {line} of a packed file, words and words\n").as_bytes(),
        );
    }
    text.extend_from_slice(body);
    text.push(b'\n');
    text
}

fn far_copies(length: usize) -> Vec<u8> {
    let mut state = 1u32;
    let mut contents: Vec<u8> = Vec::new();
    while contents.len() < length {
        if contents.len() >= 4_000 && contents.len() % 100 < 90 {
            contents.push(contents[contents.len() - 4_000]);
        } else {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            contents.push(state.to_le_bytes()[2]);
        }
    }
    contents
}

fn gzip_named(name: &str, contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::GzBuilder::new()
        .filename(name)
        .write(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn gzip_whose_spaces_come_from_before_the_start(letter: u8, contents: &[u8]) -> Vec<u8> {
    let gzip = gzip_named("my      file.txt", contents);
    let spaces = Token::Copy {
        back: 100,
        length: 6,
    };
    let (before, after) = (&gzip[..12], &gzip[18..]);
    let tokens = [literals(before), vec![spaces], tokens_with_copies(after)].concat();
    szdd_file(letter, length_of(&gzip), &data_of(&tokens))
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn after_five_bytes_from_before_the_start(contents: &[u8]) -> Vec<u8> {
    let from_before = Token::Copy {
        back: 100,
        length: 5,
    };
    data_of(&[vec![from_before], tokens_with_copies(contents)].concat())
}

fn length_of(contents: &[u8]) -> u32 {
    u32::try_from(contents.len()).unwrap()
}

#[test]
fn an_szdd_file_that_keeps_no_letter_of_its_name_has_its_content_scanned_as_one_object() {
    const REQUIREMENT: &str =
        "An SZDD File That Keeps No Letter Of Its Name Has Its Content Scanned As One Object";
    let (directory, compiled) = databases("szdd-content");
    let contents = text_holding(b"MEMBERBODY", 200);

    let found = objects(
        &directory,
        &compiled.image,
        &compressed(NO_LETTER, &contents),
        &[],
    );

    assert_eq!(found[0]["type"], "CL_TYPE_MSSZDD", "{REQUIREMENT}");
    assert_eq!(found.len(), 2, "{REQUIREMENT}: {found:?}");
    assert_eq!(found[1]["sha256"], sha256(&contents), "{REQUIREMENT}");
    assert_eq!(found[1]["depth"], 1, "{REQUIREMENT}");
    assert_eq!(found[1]["type"], "CL_TYPE_TEXT_ASCII", "{REQUIREMENT}");
    assert_eq!(detections(&found[1]), [MEMBER], "{REQUIREMENT}");

    let member = b"MEMBERBODY".to_vec();
    let zeros_first = [b"\0\0\0\0\0".as_slice(), &member].concat();
    let long = text_holding(b"MEMBERBODY", 300);
    let packed = data_of(&tokens_with_copies(&long));
    let longer_than_the_decoder_keeps = far_copies(60_000);
    let one_from_before = data_of(
        &[
            literals(b"abc"),
            vec![Token::Copy { back: 4, length: 3 }],
            literals(&member),
        ]
        .concat(),
    );
    let cut_in_a_copy = [data_of(&literals(&member)), vec![0]].concat();
    for (case, file, content) in [
        (
            "a copy from before the start",
            szdd_file(
                NO_LETTER,
                length_of(&zeros_first),
                &after_five_bytes_from_before_the_start(&member),
            ),
            zeros_first.as_slice(),
        ),
        (
            "a copy from one byte before the start",
            szdd_file(NO_LETTER, 16, &one_from_before),
            b"abc\0abMEMBERBODY".as_slice(),
        ),
        (
            "copies as far back as they reach, over many pieces",
            compressed(NO_LETTER, &longer_than_the_decoder_keeps),
            &longer_than_the_decoder_keeps,
        ),
        (
            "declared one byte into the second step",
            szdd_file(NO_LETTER, 2049, &packed),
            &long[..2 * OUTPUT_STEP],
        ),
        (
            "declared a whole step",
            szdd_file(NO_LETTER, 4096, &packed),
            &long[..2 * OUTPUT_STEP],
        ),
        (
            "declared empty",
            szdd_file(NO_LETTER, 0, &packed),
            &long[..OUTPUT_STEP],
        ),
        (
            "declared longer than it is",
            szdd_file(NO_LETTER, 1_000_000, &packed),
            &long,
        ),
        (
            "cut within a copy",
            szdd_file(NO_LETTER, 1_000, &cut_in_a_copy),
            &member,
        ),
    ] {
        let found = objects(&directory, &compiled.image, &file, &[]);
        assert_eq!(
            contents_reported(&found),
            [sha256(content)],
            "{REQUIREMENT}: {case}"
        );
    }
}

#[test]
fn an_szdd_file_is_unpacked_in_native_mode_as_its_format_defines() {
    const REQUIREMENT: &str = "An SZDD File Is Unpacked In Native Mode As Its Format Defines";
    let (directory, compiled) = databases("szdd-as-its-format-defines");
    let contents = text_holding(b"MEMBERBODY", 200);
    let keeping_a_letter = compressed(b'e', &contents);
    let member = b"MEMBERBODY".to_vec();
    let from_before = szdd_file(
        NO_LETTER,
        length_of(&member) + 5,
        &after_five_bytes_from_before_the_start(&member),
    );
    let zeros_first = [b"\0\0\0\0\0".as_slice(), &member].concat();
    let spaces_first = [b"     ".as_slice(), &member].concat();
    let one_from_before = szdd_file(
        NO_LETTER,
        6,
        &data_of(&[literals(b"abc"), vec![Token::Copy { back: 4, length: 3 }]].concat()),
    );
    let declared_shorter = szdd_file(NO_LETTER, 100, &data_of(&tokens_with_copies(&contents)));

    for (case, file, proved, every) in [
        (
            "a letter kept",
            &keeping_a_letter,
            vec![],
            vec![sha256(&contents)],
        ),
        (
            "the early method",
            &compressed_with_the_early_method(NO_LETTER, &contents),
            vec![],
            vec![sha256(&contents)],
        ),
        (
            "read alike",
            &compressed(NO_LETTER, &contents),
            vec![sha256(&contents)],
            vec![sha256(&contents)],
        ),
        (
            "a copy from before the start",
            &from_before,
            vec![sha256(&zeros_first)],
            vec![sha256(&zeros_first), sha256(&spaces_first)],
        ),
        (
            "a copy from one byte before the start",
            &one_from_before,
            vec![sha256(b"abc\0ab")],
            vec![sha256(b"abc\0ab"), sha256(b"abc ab")],
        ),
        (
            "declared shorter than it is",
            &declared_shorter,
            vec![sha256(&contents[..OUTPUT_STEP])],
            vec![sha256(&contents[..OUTPUT_STEP]), sha256(&contents[..100])],
        ),
    ] {
        let plain = objects(&directory, &compiled.image, file, &[]);
        let unproved = objects(&directory, &compiled.image, file, &[UNPROVED]);
        assert_eq!(contents_reported(&plain), proved, "{REQUIREMENT}: {case}");
        assert_eq!(contents_reported(&unproved), every, "{REQUIREMENT}: {case}");
    }

    let kept = scanned(&directory, &compiled.image, &keeping_a_letter, &[]);
    assert_eq!(kept.detections, [MEMBER], "{REQUIREMENT}");
    let spaces = scanned(&directory, &compiled.image, &from_before, &[]);
    assert!(
        spaces.detections.contains(&SPACES.to_owned()),
        "{REQUIREMENT}: {:?}",
        spaces.detections
    );
    let harmless = compressed(b'e', &text_holding(b"nothing", 200));
    let whole = scanned(&directory, &compiled.image, &harmless, &[]);
    assert_eq!(whole.verdict, "clean", "{REQUIREMENT}");
    assert_eq!(whole.findings, 0, "{REQUIREMENT}");
    for (setting, limit) in [
        ("--limits.extra-content-objects=0", "extra-content-objects"),
        ("--memory.extra-content=1KiB", "extra-content"),
        ("--limits.extra-content-work=0ms", "extra-content-work"),
    ] {
        let left_out = scanned(&directory, &compiled.image, &harmless, &[setting]);
        assert_eq!(left_out.verdict, "incomplete", "{REQUIREMENT}: {setting}");
        assert_eq!(left_out.limits_named, [limit], "{REQUIREMENT}: {setting}");
    }
}

#[test]
fn an_szdd_file_whose_data_does_not_end_with_its_content_is_named_as_damaged() {
    const REQUIREMENT: &str =
        "An SZDD File Whose Data Does Not End With Its Content Is Named As Damaged";
    let (directory, compiled) = databases("szdd-damaged");
    let harmless = text_holding(b"nothing", 200);
    let run = data_of(&[
        Token::Literal(b'x'),
        Token::Copy {
            back: 1,
            length: 18,
        },
    ]);
    for letter in [NO_LETTER, b'e'] {
        let whole = compressed(letter, &harmless);
        let one_too_many = length_of(&harmless) + 1;
        let packed = &whole[HEADER_BYTES..];
        for (case, file, limits) in [
            ("whole", whole.clone(), vec![]),
            (
                "filled up with zeros",
                [whole.as_slice(), &[0; 700]].concat(),
                vec![],
            ),
            ("nothing packed", szdd_file(letter, 0, &[]), vec![]),
            (
                "zeros and then other bytes, each a whole piece",
                [whole.as_slice(), &[0; 4096], &[1; 4096]].concat(),
                vec!["damaged-structure"],
            ),
            (
                "header cut short",
                whole[..HEADER_BYTES - 1].to_vec(),
                vec!["damaged-structure"],
            ),
            (
                "data cut short",
                whole[..whole.len() - 1].to_vec(),
                vec!["damaged-structure"],
            ),
            (
                "one byte fewer than declared",
                szdd_file(letter, one_too_many, packed),
                vec!["damaged-structure"],
            ),
            (
                "a copy past the declared length",
                szdd_file(letter, 12, &run),
                vec!["damaged-structure"],
            ),
            (
                "other bytes after the data",
                [whole.as_slice(), b"followed by something"].concat(),
                vec!["damaged-structure"],
            ),
            (
                "another method",
                [&whole[..8], b"C", &whole[9..]].concat(),
                vec!["undecoded-compression"],
            ),
            (
                "the letters alone",
                [b"SZDD".as_slice(), &harmless].concat(),
                vec![],
            ),
        ] {
            let seen = scanned(&directory, &compiled.image, &file, &[]);
            assert_eq!(
                seen.limits_named, limits,
                "{REQUIREMENT}: {case}, letter {letter}"
            );
            let verdict = if limits.is_empty() {
                "clean"
            } else {
                "incomplete"
            };
            assert_eq!(
                seen.verdict, verdict,
                "{REQUIREMENT}: {case}, letter {letter}"
            );
        }
        let holding = [
            compressed(letter, &text_holding(b"MEMBERBODY", 200)).as_slice(),
            b"followed by something",
        ]
        .concat();
        let seen = scanned(&directory, &compiled.image, &holding, &[]);
        assert!(
            seen.detections.contains(&MEMBER.to_owned()),
            "{REQUIREMENT}: letter {letter}"
        );
    }
}

#[test]
fn damage_in_either_reading_of_an_szdd_files_content_is_named() {
    const REQUIREMENT: &str =
        "An SZDD File Whose Data Does Not End With Its Content Is Named As Damaged";
    let (directory, compiled) = databases("szdd-either-reading");
    let contents = text_holding(b"nothing", 200);
    for (letter, limits) in [(NO_LETTER, vec!["damaged-structure"]), (b'e', vec![])] {
        let file = gzip_whose_spaces_come_from_before_the_start(letter, &contents);
        let seen = scanned(&directory, &compiled.image, &file, &[]);
        assert_eq!(seen.limits_named, limits, "{REQUIREMENT}: letter {letter}");
    }
}

#[test]
fn an_szdd_file_declaring_more_than_a_size_limit_allows_has_its_content_skipped() {
    const REQUIREMENT: &str =
        "An SZDD File Declaring More Than A Size Limit Allows Has Its Content Skipped";
    let (directory, compiled) = databases("szdd-over-limit");
    let contents = text_holding(b"MEMBERBODY", 300);
    let packed = data_of(&tokens_with_copies(&contents));
    let over = szdd_file(NO_LETTER, 20_001, &packed);
    let within = szdd_file(NO_LETTER, 20_000, &packed);
    let limited = ["--max-file-size", "20000", "--alert-exceeds-max"];

    let skipped = objects(&directory, &compiled.image, &over, &limited);
    let opened = objects(&directory, &compiled.image, &within, &limited);

    assert_eq!(skipped.len(), 1, "{REQUIREMENT}: {skipped:?}");
    assert_eq!(detections(&skipped[0]), [MAX_FILE_SIZE], "{REQUIREMENT}");
    assert_eq!(
        contents_reported(&opened),
        [sha256(&contents)],
        "{REQUIREMENT}"
    );
    let native = scanned(
        &directory,
        &compiled.image,
        &over,
        &["--limits.file-size=20000B"],
    );
    assert_eq!(native.detections, [MEMBER], "{REQUIREMENT}");
}
