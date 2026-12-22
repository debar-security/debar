#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/upack_packed.rs"]
mod upack_packed;

use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

use acceptance::cabinet::{Compression, File, Folder, cabinet};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, native_verdict,
    release_binaries, run, scratch_directory, write_file,
};
use upack_packed::{
    ThreeSectionForm, ThreeSections, Token, TwoSections039, greedy_tokens, literals, marked_text,
    two_sections_11,
};

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n\
0:0:4d53434600000000:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB\n";
const MSZIP_HISTORY_BYTES: u64 = 32 * 1024;
const UNPACKED_MARKER: &[u8] = b"DEBARUPACKMARKER";
const IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage";
const WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage";
const REPORTED_IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage.UNOFFICIAL";
const REPORTED_WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage.UNOFFICIAL";
const UPACK_UNPACKING_OFF: &[u8] = b"PE:0xFBF7F\n";
const UPACK_UPX_FSG_AND_MEW_UNPACKING_OFF: &[u8] = b"PE:0xF9F1F\n";
const UPX_FSG_AND_MEW_UNPACKING_OFF: &[u8] = b"PE:0xFDF1F\n";
const UPACK_OFF_UPX_ON: &[u8] = b"PE:0xF9F3F\n";
const UPACK_OFF_FSG_ON: &[u8] = b"PE:0xF9F5F\n";
const UPACK_OFF_MEW_ON: &[u8] = b"PE:0xFBF1F\n";
const UNPACKED_LENGTH: usize = 1024;

const LITERALS_ONLY_SHA256: &str =
    "6e6a2532f85cb6485d6e2df88f2b0f30184913d9ac71675912931614a47c41d8";
const MATCHES_AND_CALLS_SHA256: &str =
    "f174625501e5e94c2280304d09fbf9049968497bc4f560c89511da00d7c31bdb";
const IMAGE_START_FOR_0297729_SHA256: &str =
    "ae137cd8916d305d3b78a306846af2bff6277a8d970367ec45157cfe508ecb33";
const IMAGE_START_BEFORE_THE_OUTPUT_SHA256: &str =
    "f50933ae7524f6db86c4c88d7131879aa42f3ca97702c87a749a43fef39a602a";
const TWO_SECTIONS_SHA256: &str =
    "7668267bf1fac5e3fdf97012aca9225bacbceab722aa5066691a3c16e82a442e";
const COPIED_FROM_BEFORE_THE_OUTPUT_SHA256: &str =
    "86435fc575c82c1b8277dfbe5212420c325338096c751fd80f81427876485b7d";
const FILLED_FROM_A_WRAPPED_LOOP_SHA256: &str =
    "14103085f86b7523a42177933d05c287c94f2fb170ed59e0f9537e97c667997d";
const BEHIND_AN_EMPTY_SECTION_SHA256: &str =
    "cf38ef398cda5a7383f89ca0b6f4dff3e8e27da2398a2a6e9ad44a60c9940d65";
const BEHIND_AN_EMPTY_SECTION_LENGTH: usize = 1536;

fn databases(
    test: &str,
    whole_image: Option<(usize, &str)>,
    switches: Option<&[u8]>,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(
        &databases.join("local.ndb"),
        format!(
            "{IN_THE_UNPACKED_IMAGE}:0:*:{}\n",
            lowercase_hex(UNPACKED_MARKER)
        )
        .as_bytes(),
    )
    .unwrap();
    if let Some((length, sha256)) = whole_image {
        write_file(
            &databases.join("local.hsb"),
            format!("{sha256}:{length}:{WHOLE_UNPACKED_IMAGE}\n").as_bytes(),
        )
        .unwrap();
    }
    if let Some(switches) = switches {
        write_file(&databases.join("daily.cfg"), switches).unwrap();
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

fn matched_content_ending(image: &Path, input: &Path, settings: &[&str]) -> Value {
    let output = run(Command::new(&release_binaries().unwrap().debar)
        .arg("matched-content")
        .arg("--image")
        .arg(image)
        .args(settings)
        .arg(input))
    .unwrap();
    let text = String::from_utf8(output).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    serde_json::from_str(lines[lines.len() - 2]).unwrap()
}

fn unpacked_objects(objects: &[Value]) -> Vec<&Value> {
    objects
        .iter()
        .filter(|object| object["depth"] == 1)
        .collect()
}

fn the_unpacked_image(requirement: &str, case: &str, objects: &[Value]) -> Value {
    let unpacked = unpacked_objects(objects);
    assert_eq!(unpacked.len(), 1, "{requirement}: {case}: {objects:?}");
    unpacked[0].clone()
}

fn three_sections(payload: &[u8], literal_context_bits: u32) -> (ThreeSections, u32) {
    ThreeSections::of(payload, literal_context_bits)
}

fn literals_only() -> Vec<u8> {
    let (mut packed, calls) = three_sections(b"", 0);
    packed.tokens = literals(&b"DEBARUPACKMARKER-minimal literal-only file ".repeat(3));
    packed.bytes(calls)
}

fn matches_and_calls_as(
    form: ThreeSectionForm,
    change: impl FnOnce(&mut ThreeSections),
) -> Vec<u8> {
    let (mut packed, calls) = three_sections(&marked_text(), 3);
    packed.form = form;
    change(&mut packed);
    packed.bytes(calls)
}

fn matches_and_calls() -> Vec<u8> {
    matches_and_calls_as(ThreeSectionForm::Upack039, |_| ())
}

fn output_past_the_image_start() -> Vec<u8> {
    let (mut packed, calls) = three_sections(b"", 0);
    let mut tokens = literals(UNPACKED_MARKER);
    tokens.push(Token::Match {
        distance: 0x90,
        length: 0x40,
    });
    packed.tokens = tokens;
    packed.out_at = 0x100;
    packed.bytes(calls)
}

fn match_from_before_the_image() -> Vec<u8> {
    let (mut packed, calls) = three_sections(b"", 0);
    let mut tokens = literals(UNPACKED_MARKER);
    tokens.push(Token::Match {
        distance: 0x200,
        length: 0x10,
    });
    packed.tokens = tokens;
    packed.out_at = 0x100;
    packed.bytes(calls)
}

fn two_sections(change: impl FnOnce(&mut TwoSections039)) -> Vec<u8> {
    let mut packed = TwoSections039 {
        tokens: greedy_tokens(&marked_text()),
        literal_context_bits: 3,
        loops: 6,
        step: 0,
        first_section_at: 0x1000,
    };
    change(&mut packed);
    packed.bytes()
}

fn copying_from_before_the_output() -> Vec<u8> {
    two_sections(|packed| {
        let mut tokens = literals(UNPACKED_MARKER);
        tokens.push(Token::Match {
            distance: 0x1000 - 0x80 + 16,
            length: 0x40,
        });
        packed.tokens = tokens;
        packed.literal_context_bits = 0;
    })
}

fn every_form() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("three sections, 0.39, literals only", literals_only()),
        (
            "three sections, 0.39, matches and calls",
            matches_and_calls(),
        ),
        (
            "three sections, 0151477",
            matches_and_calls_as(ThreeSectionForm::Upack0151477, |_| ()),
        ),
        ("two sections, 0.39", two_sections(|_| ())),
        (
            "two sections, 1.1 and 1.2",
            two_sections_11(&marked_text(), 3),
        ),
    ]
}

#[test]
fn a_upack_packed_windows_executables_unpacked_image_is_scanned_as_one_object() {
    const REQUIREMENT: &str =
        "A Upack-Packed Windows Executable's Unpacked Image Is Scanned As One Object";
    let (directory, compiled) = databases("upack-scanned-as-one-object", None, None);
    for (case, contents) in every_form() {
        assert!(
            !contents
                .windows(UNPACKED_MARKER.len())
                .any(|window| window == UNPACKED_MARKER),
            "{REQUIREMENT}: {case}: the marker is not in the packed file"
        );
        let found = objects(&directory, &compiled.image, &contents, &[]);
        assert!(detections(&found[0]).is_empty(), "{REQUIREMENT}: {case}");
        let unpacked = the_unpacked_image(REQUIREMENT, case, &found);
        assert_eq!(unpacked["parent"], found[0]["id"], "{REQUIREMENT}: {case}");
        assert_eq!(unpacked["type"], "CL_TYPE_MSEXE", "{REQUIREMENT}: {case}");
        assert_eq!(
            detections(&unpacked),
            [REPORTED_IN_THE_UNPACKED_IMAGE],
            "{REQUIREMENT}: {case}"
        );
        assert_eq!(
            found[0]["verdict"], "strong_indicator",
            "{REQUIREMENT}: {case}"
        );
    }
}

fn unpacked_to_the_reference_bytes() -> Vec<(&'static str, Vec<u8>, usize, &'static str)> {
    let mut cases: Vec<(&'static str, Vec<u8>, usize, &'static str)> = vec![
        (
            "three sections, literals only",
            literals_only(),
            UNPACKED_LENGTH,
            LITERALS_ONLY_SHA256,
        ),
        (
            "three sections, matches and calls",
            matches_and_calls(),
            UNPACKED_LENGTH,
            MATCHES_AND_CALLS_SHA256,
        ),
        (
            "three sections, 0151477",
            matches_and_calls_as(ThreeSectionForm::Upack0151477, |_| ()),
            UNPACKED_LENGTH,
            MATCHES_AND_CALLS_SHA256,
        ),
        (
            "three sections whose rooms add up past 2^32 to the same working image",
            room_wrapping_to_the_same_size(),
            UNPACKED_LENGTH,
            MATCHES_AND_CALLS_SHA256,
        ),
        (
            "three sections, 0297729, its output at its first section's address",
            matches_and_calls_as(ThreeSectionForm::Upack0297729, |packed| {
                packed.out_at = 0x1000;
            }),
            UNPACKED_LENGTH,
            IMAGE_START_FOR_0297729_SHA256,
        ),
        (
            "three sections, its output past the image start",
            output_past_the_image_start(),
            UNPACKED_LENGTH,
            IMAGE_START_BEFORE_THE_OUTPUT_SHA256,
        ),
        (
            "two sections, 0.39",
            two_sections(|_| ()),
            UNPACKED_LENGTH,
            TWO_SECTIONS_SHA256,
        ),
        (
            "two sections, a match copying from before the output",
            copying_from_before_the_output(),
            UNPACKED_LENGTH,
            COPIED_FROM_BEFORE_THE_OUTPUT_SHA256,
        ),
        (
            "two sections, a fill loop of 2^32 steps that wraps onto its own table",
            two_sections(|packed| {
                packed.loops = 0;
                packed.step = 0xffff_fffc;
            }),
            UNPACKED_LENGTH,
            FILLED_FROM_A_WRAPPED_LOOP_SHA256,
        ),
        (
            "two sections, 1.1 and 1.2",
            two_sections_11(&marked_text(), 3),
            UNPACKED_LENGTH,
            TWO_SECTIONS_SHA256,
        ),
    ];
    cases.push((
        "two sections, the first at 0x2000, behind a section named empty",
        two_sections(|packed| packed.first_section_at = 0x2000),
        BEHIND_AN_EMPTY_SECTION_LENGTH,
        BEHIND_AN_EMPTY_SECTION_SHA256,
    ));
    cases
}

#[test]
fn a_upack_packed_windows_executable_unpacks_to_the_bytes_the_reference_scanner_scans() {
    const REQUIREMENT: &str =
        "A Upack-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans";
    for (case, contents, length, sha256) in unpacked_to_the_reference_bytes() {
        let (directory, compiled) = databases(
            &format!("upack-unpacked-bytes-{}", sha256.get(..12).unwrap()),
            Some((length, sha256)),
            None,
        );
        let found = objects(&directory, &compiled.image, &contents, &[]);
        let unpacked = the_unpacked_image(REQUIREMENT, case, &found);
        assert_eq!(unpacked["size"], json!(length), "{REQUIREMENT}: {case}");
        assert_eq!(unpacked["sha256"], json!(sha256), "{REQUIREMENT}: {case}");
        assert!(
            detections(&unpacked).contains(&REPORTED_WHOLE_UNPACKED_IMAGE.to_owned()),
            "{REQUIREMENT}: {case}: {unpacked}"
        );
    }
    let (directory, compiled) = databases("upack-backward-jump", None, None);
    let found = objects(
        &directory,
        &compiled.image,
        &matches_and_calls_as(ThreeSectionForm::Upack039, |packed| {
            packed.stub_at = 0x260 + 0xc + 0x90;
        }),
        &[],
    );
    assert_eq!(
        (found.len(), &found[0]["limits"]),
        (1, &json!(["damaged-structure"])),
        "{REQUIREMENT}: a jump by 0x90 lands 0x70 before its stub: {found:?}"
    );
    for (case, head_reads_the_stub_jump_unsigned, unpacked) in [
        (
            "the stub's jump byte 0x90 read signed in the head's address",
            false,
            1,
        ),
        (
            "the stub's jump byte 0x90 read unsigned in the head's address",
            true,
            0,
        ),
    ] {
        let found = objects(
            &directory,
            &compiled.image,
            &matches_and_calls_as(ThreeSectionForm::Upack039, |packed| {
                packed.stub_jump = 0x90;
                packed.head_reads_the_stub_jump_unsigned = head_reads_the_stub_jump_unsigned;
            }),
            &[],
        );
        assert_eq!(
            unpacked_objects(&found).len(),
            unpacked,
            "{REQUIREMENT}: {case}: {found:?}"
        );
        if unpacked == 0 {
            assert_eq!(
                found[0]["limits"],
                json!(["damaged-structure"]),
                "{REQUIREMENT}: {case}"
            );
        }
    }
}

fn damaged() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "more calls declared than marked",
            matches_and_calls_as(ThreeSectionForm::Upack039, |packed| {
                packed.calls = Some(3);
            }),
        ),
        (
            "nine context bits",
            matches_and_calls_as(ThreeSectionForm::Upack039, |packed| {
                packed.shift = Some(9);
            }),
        ),
        (
            "no probabilities set",
            matches_and_calls_as(ThreeSectionForm::Upack039, |packed| {
                packed.probability_count = Some(0);
            }),
        ),
        (
            "its data cut to 40 bytes",
            matches_and_calls_as(ThreeSectionForm::Upack039, |packed| {
                packed.stream_cut_to = Some(40);
            }),
        ),
        (
            "a match from before the image's start, its section's bytes all in the file",
            match_from_before_the_image(),
        ),
        (
            "three sections whose rooms add up past 2^32 to less than the second section's place",
            room_wrapping_to_a_smaller_size(),
        ),
        (
            "a fill loop of 2^32 steps that leaves the image",
            two_sections(|packed| packed.loops = 0),
        ),
    ]
}

#[test]
fn a_upack_packed_executable_that_does_not_unpack_is_scanned_as_its_packed_bytes_alone() {
    const REQUIREMENT: &str =
        "A Upack-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone";
    let (directory, compiled) = databases("upack-not-unpacked", None, None);
    let input = directory.join("input");
    for (case, contents) in damaged() {
        let found = objects(&directory, &compiled.image, &contents, &[]);
        assert_eq!(
            (found.len(), &found[0]["limits"]),
            (1, &json!(["damaged-structure"])),
            "{REQUIREMENT}: {case}: {found:?}"
        );
        assert_eq!(
            matched_content_ending(&compiled.image, &input, &[])["verdict"],
            "NotWhollyScanned",
            "{REQUIREMENT}: {case}"
        );
    }

    let (directory, compiled) = databases("upack-switched-off", None, Some(UPACK_UNPACKING_OFF));
    let input = directory.join("input");
    write_file(&input, &matches_and_calls()).unwrap();
    let scanned = native_verdict(&compiled.image, &input).unwrap();
    assert_eq!(
        (scanned.verdict, scanned.not_scanned),
        (json!("incomplete"), vec![json!("upack-packed-image")]),
        "{REQUIREMENT}: three sections, switched off"
    );
    for (case, contents) in [
        ("two sections, 0.39, switched off", two_sections(|_| ())),
        (
            "two sections, 1.1 and 1.2, switched off",
            two_sections_11(&marked_text(), 3),
        ),
    ] {
        let found = objects(&directory, &compiled.image, &contents, &[]);
        assert_eq!(
            detections(&the_unpacked_image(REQUIREMENT, case, &found)),
            [REPORTED_IN_THE_UNPACKED_IMAGE],
            "{REQUIREMENT}: {case}"
        );
    }

    two_sections_with_the_empty_section_unpackers_off(REQUIREMENT);

    two_sections_behind_a_0x148_byte_optional_header(REQUIREMENT);
    rooms_with_the_sign_bit_are_not_tried(REQUIREMENT);

    for (unpacker, switches) in [
        ("UPX", UPACK_OFF_UPX_ON),
        ("FSG", UPACK_OFF_FSG_ON),
        ("MEW", UPACK_OFF_MEW_ON),
    ] {
        let (directory, compiled) = databases(
            &format!("upack-off-{}-on", unpacker.to_lowercase()),
            None,
            Some(switches),
        );
        for (case, contents) in two_section_forms() {
            let found = objects(&directory, &compiled.image, &contents, &[]);
            assert_eq!(
                detections(&the_unpacked_image(REQUIREMENT, case, &found)),
                [REPORTED_IN_THE_UNPACKED_IMAGE],
                "{REQUIREMENT}: {case}, Upack unpacking off and {unpacker} on alone"
            );
        }
    }
}

const NEW_HEADER_AT: usize = 0x80;
const OPTIONAL_HEADER_AT: usize = NEW_HEADER_AT + 0x18;
const RAW_DATA_MOVED_BY: usize = 0x200;

fn half_at(file: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([file[at], file[at + 1]]))
}

fn word_at(file: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(file[at..at + 4].try_into().unwrap())
}

fn section_entries_at(file: &[u8]) -> (usize, usize) {
    let count = half_at(file, NEW_HEADER_AT + 6);
    let table = OPTIONAL_HEADER_AT + half_at(file, NEW_HEADER_AT + 0x14);
    (table, count)
}

fn with_a_0x148_byte_optional_header(file: &[u8]) -> Vec<u8> {
    let (table, count) = section_entries_at(file);
    let entries = file[table..table + 40 * count].to_vec();
    let first_raw = usize::try_from(word_at(file, OPTIONAL_HEADER_AT + 60)).unwrap();
    let mut moved = file[..first_raw].to_vec();
    moved[table..table + 40 * count].fill(0);
    moved.resize(first_raw + RAW_DATA_MOVED_BY, 0);
    moved.extend_from_slice(&file[first_raw..]);
    moved[NEW_HEADER_AT + 0x14..NEW_HEADER_AT + 0x16].copy_from_slice(&0x148u16.to_le_bytes());
    let new_table = OPTIONAL_HEADER_AT + 0x148;
    moved[new_table..new_table + 40 * count].copy_from_slice(&entries);
    let headers_bytes = u32::try_from(first_raw + RAW_DATA_MOVED_BY).unwrap();
    moved[OPTIONAL_HEADER_AT + 60..OPTIONAL_HEADER_AT + 64]
        .copy_from_slice(&headers_bytes.to_le_bytes());
    for index in 0..count {
        let raw_at = new_table + 40 * index + 20;
        let start = word_at(&moved, raw_at);
        if usize::try_from(start).unwrap() >= first_raw {
            let start = start + u32::try_from(RAW_DATA_MOVED_BY).unwrap();
            moved[raw_at..raw_at + 4].copy_from_slice(&start.to_le_bytes());
        }
    }
    moved
}

fn with_rooms(file: &[u8], rooms: [u32; 3]) -> Vec<u8> {
    let (table, count) = section_entries_at(file);
    assert_eq!(count, 3, "three sections");
    let mut changed = file.to_vec();
    for (index, room) in rooms.into_iter().enumerate() {
        let at = table + 40 * index + 8;
        changed[at..at + 4].copy_from_slice(&room.to_le_bytes());
    }
    changed
}

fn rooms_of(file: &[u8]) -> [u32; 3] {
    let (table, _) = section_entries_at(file);
    [0, 1, 2].map(|index| word_at(file, table + 40 * index + 8))
}

const HALF_ROOM_PAST_THE_SIGN_BIT: u32 = 0x7fff_f001;

fn room_wrapping_to_the_same_size() -> Vec<u8> {
    let file = matches_and_calls();
    let room: u32 = rooms_of(&file).iter().sum();
    with_rooms(
        &file,
        [
            HALF_ROOM_PAST_THE_SIGN_BIT,
            HALF_ROOM_PAST_THE_SIGN_BIT,
            room,
        ],
    )
}

fn room_wrapping_to_a_smaller_size() -> Vec<u8> {
    let file = matches_and_calls();
    let [first, ..] = rooms_of(&file);
    with_rooms(
        &file,
        [
            first,
            HALF_ROOM_PAST_THE_SIGN_BIT,
            HALF_ROOM_PAST_THE_SIGN_BIT,
        ],
    )
}

fn rooms_with_the_sign_bit() -> [(&'static str, Vec<u8>); 2] {
    let file = matches_and_calls();
    let [first, second, third] = rooms_of(&file);
    [
        (
            "a second section's room with its sign bit set",
            with_rooms(&file, [first, 0xffff_f000, second + third + 0x1000]),
        ),
        (
            "a third section's room with its sign bit set",
            with_rooms(&file, [first, second, 0xffff_f000]),
        ),
    ]
}

fn two_sections_with_the_empty_section_unpackers_off(requirement: &str) {
    for (upack, switches) in [
        ("off", UPACK_UPX_FSG_AND_MEW_UNPACKING_OFF),
        ("on", UPX_FSG_AND_MEW_UNPACKING_OFF),
    ] {
        let (directory, compiled) = databases(
            &format!("upack-{upack}-empty-section-unpackers-off"),
            None,
            Some(switches),
        );
        let input = directory.join("input");
        for (case, contents) in two_section_forms() {
            let found = objects(&directory, &compiled.image, &contents, &[]);
            assert_eq!(
                unpacked_objects(&found).len(),
                0,
                "{requirement}: {case}, Upack unpacking {upack}, UPX, FSG and MEW unpacking off: {found:?}"
            );
            let scanned = native_verdict(&compiled.image, &input).unwrap();
            assert_eq!(
                scanned.verdict,
                json!("incomplete"),
                "{requirement}: {case}, Upack unpacking {upack}, UPX, FSG and MEW unpacking off"
            );
            assert!(
                scanned.not_scanned.contains(&json!("upack-packed-image")),
                "{requirement}: {case}, Upack unpacking {upack}, UPX, FSG and MEW unpacking off: {:?}",
                scanned.not_scanned
            );
        }
    }
}

fn two_sections_behind_a_0x148_byte_optional_header(requirement: &str) {
    for (case, contents) in two_section_forms() {
        let contents = with_a_0x148_byte_optional_header(&contents);
        let (directory, compiled) = databases("upack-0x148-two-sections", None, None);
        let found = objects(&directory, &compiled.image, &contents, &[]);
        assert_eq!(
            unpacked_objects(&found).len(),
            0,
            "{requirement}: {case} with a 0x148-byte optional header, Upack unpacking on: {found:?}"
        );
        let (directory, compiled) = databases(
            "upack-0x148-two-sections-off",
            None,
            Some(UPACK_UNPACKING_OFF),
        );
        let found = objects(&directory, &compiled.image, &contents, &[]);
        assert_eq!(
            detections(&the_unpacked_image(requirement, case, &found)),
            [REPORTED_IN_THE_UNPACKED_IMAGE],
            "{requirement}: {case} with a 0x148-byte optional header, Upack unpacking off"
        );
    }
}

fn rooms_with_the_sign_bit_are_not_tried(requirement: &str) {
    let (directory, compiled) = databases("upack-room-sign-bit", None, None);
    for (case, contents) in rooms_with_the_sign_bit() {
        let found = objects(&directory, &compiled.image, &contents, &[]);
        assert_eq!(
            (found.len(), &found[0]["limits"], &found[0]["verdict"]),
            (1, &json!([]), &json!("nothing_found")),
            "{requirement}: {case} is not tried as any packer, as the reference scanner refuses its header: {found:?}"
        );
    }
}

fn two_section_forms() -> [(&'static str, Vec<u8>); 2] {
    [
        ("two sections, 0.39", two_sections(|_| ())),
        (
            "two sections, 1.1 and 1.2",
            two_sections_11(&marked_text(), 3),
        ),
    ]
}

const LONG_RUN: usize = 0x1e0_0000;

fn long_second_section() -> Vec<u8> {
    let (mut packed, calls) = three_sections(b"", 0);
    packed.tokens = literals(&b"DEBARUPACKMARKER held beside its working image ".repeat(120));
    packed.bytes(calls)
}

#[derive(Clone, Copy)]
struct SectionEntry {
    address: u64,
    room: u64,
    raw_start: u64,
    raw_length: u64,
}

fn section_table(file: &[u8]) -> Vec<SectionEntry> {
    let half = |at: usize| u64::from(u16::from_le_bytes([file[at], file[at + 1]]));
    let word = |at: usize| u64::from(u32::from_le_bytes(file[at..at + 4].try_into().unwrap()));
    let new_header = usize::try_from(word(0x3c)).unwrap();
    let count = usize::try_from(half(new_header + 6)).unwrap();
    let table = new_header + 24 + usize::try_from(half(new_header + 20)).unwrap();
    (0..count)
        .map(|index| {
            let entry = table + 40 * index;
            SectionEntry {
                address: word(entry + 12),
                room: word(entry + 8).next_multiple_of(0x1000),
                raw_start: word(entry + 20),
                raw_length: word(entry + 16),
            }
        })
        .collect()
}

fn three_sections_held(file: &[u8]) -> u64 {
    let sections = section_table(file);
    let room: u64 = sections.iter().map(|section| section.room).sum();
    let file_prefix = sections[0].raw_start + sections[0].raw_length;
    room + file_prefix.max(sections[1].raw_length)
}

fn two_sections_held(file: &[u8]) -> u64 {
    let sections = section_table(file);
    let (first, second) = (sections[0], sections[1]);
    second.address + first.room + second.room + second.raw_start.max(second.raw_length)
}

fn fits_exactly(requirement: &str, case: &str, image: &Path, input: &Path, held: u64) {
    let short = decoder_held_to(image, input, held - 1);
    assert_eq!(
        (&short["limits"], &short["verdict"]),
        (
            &json!(["LargestDecoderHistory"]),
            &json!("NotWhollyScanned")
        ),
        "{requirement}: {case}: one byte short of what unpacking holds"
    );
    let exact = decoder_held_to(image, input, held);
    assert_eq!(
        (&exact["limits"], &exact["verdict"]),
        (&json!([]), &json!("StrongIndicator")),
        "{requirement}: {case}: exactly what unpacking holds, the unpacked image scanned"
    );
}

fn decoder_held_to(image: &Path, input: &Path, bytes: u64) -> Value {
    matched_content_ending(image, input, &[&format!("--memory.decoder={bytes}B")])
}

fn long_run() -> Vec<u8> {
    let (mut packed, calls) = three_sections(b"", 0);
    let mut tokens = literals(b"R");
    tokens.extend(std::iter::repeat_n(
        Token::Match {
            distance: 1,
            length: 273,
        },
        LONG_RUN / 273,
    ));
    packed.tokens = tokens;
    packed.first_room = 0x200_0000;
    packed.bytes(calls)
}

#[test]
fn a_upack_packed_executable_past_a_limit_is_not_unpacked_and_names_the_limit() {
    const REQUIREMENT: &str =
        "A Upack-Packed Executable Past A Limit Is Not Unpacked And Names The Limit";
    let (directory, compiled) = databases("upack-past-a-limit", None, None);
    let contents = matches_and_calls();
    let file_size = (contents.len() + 1).to_string();
    let found = objects(
        &directory,
        &compiled.image,
        &contents,
        &["--max-file-size", &file_size],
    );
    assert_eq!(
        (found.len(), &found[0]["limits"]),
        (1, &json!(["file-size"])),
        "{REQUIREMENT}: {found:?}"
    );
    let scan_size = (contents.len() * 2).to_string();
    let found = objects(
        &directory,
        &compiled.image,
        &contents,
        &["--max-scan-size", &scan_size],
    );
    assert_eq!(
        (found.len(), &found[0]["limits"]),
        (1, &json!(["scan-size"])),
        "{REQUIREMENT}: {found:?}"
    );

    let input = directory.join("input");
    let second_held_too = long_second_section();
    write_file(&input, &second_held_too).unwrap();
    let sections = section_table(&second_held_too);
    assert!(
        sections[1].raw_length > sections[0].raw_start + sections[0].raw_length,
        "{REQUIREMENT}: the second section's bytes are the larger"
    );
    let held = three_sections_held(&second_held_too);
    fits_exactly(REQUIREMENT, "three sections", &compiled.image, &input, held);
    let in_a_cabinet = cabinet(&[Folder::of(
        Compression::Mszip,
        vec![File::new("packed.exe", &second_held_too)],
    )])
    .unwrap();
    write_file(&input, &in_a_cabinet).unwrap();
    fits_exactly(
        REQUIREMENT,
        "three sections in an MSZIP CAB folder",
        &compiled.image,
        &input,
        held + MSZIP_HISTORY_BYTES,
    );

    let two = two_sections(|_| ());
    write_file(&input, &two).unwrap();
    fits_exactly(
        REQUIREMENT,
        "two sections",
        &compiled.image,
        &input,
        two_sections_held(&two),
    );

    let long = long_run();
    write_file(&input, &long).unwrap();
    let held_back = matched_content_ending(&compiled.image, &input, &["--memory.decoder=1MiB"]);
    assert_eq!(
        held_back["limits"],
        json!(["LargestDecoderHistory"]),
        "{REQUIREMENT}"
    );
    assert_eq!(held_back["verdict"], "NotWhollyScanned", "{REQUIREMENT}");

    let found = objects(&directory, &compiled.image, &long, &[]);
    assert_eq!(
        unpacked_objects(&found).len(),
        1,
        "{REQUIREMENT}: a long run within the scan time"
    );
    let found = objects(
        &directory,
        &compiled.image,
        &long,
        &["--max-scan-time", "1"],
    );
    assert_eq!(
        found[0]["limits"],
        json!(["scan-time"]),
        "{REQUIREMENT}: decoding a long run of matches past the scan time, the bytes it writes counted"
    );
}
