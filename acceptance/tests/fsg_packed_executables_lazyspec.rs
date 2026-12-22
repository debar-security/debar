#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/fsg_packed.rs"]
mod fsg_packed;
#[allow(dead_code)]
#[path = "builders/upx_packed.rs"]
mod upx_packed;

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

use acceptance::cabinet::{Compression, File, Folder, cabinet};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, native_verdict,
    release_binaries, run, scratch_directory, write_file,
};
use fsg_packed::{
    Fsg20, Fsg131, Fsg133, IMAGE_BASE, MARKER, Token, encoded, far_matches, literal_stream,
    marked_text, parts, stream, support_two_bytes_before_the_second_section,
};
use upx_packed::{Decompressor, NrvStream, UpxPacked, nrv_compressed};

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n\
0:0:4d53434600000000:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB\n";
const MSZIP_HISTORY_BYTES: usize = 32 * 1024;
const IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage";
const WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage";
const REPORTED_IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage.UNOFFICIAL";
const REPORTED_WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage.UNOFFICIAL";
const FSG_UNPACKING_OFF: &[u8] = b"PE:0xFFF3F\n";
const UPX_FSG_AND_MEW_UNPACKING_OFF: &[u8] = b"PE:0xFDF1F\n";
const FSG131_SECTION_TABLE_AT: usize = 0x80 + 0x18 + 0xe0;
const FSG131_CODE_AT: usize = 0x400 + 0x4000;
const FSG131_DESTINATION_AT: usize = FSG131_CODE_AT + 6;

struct ReferenceChild {
    case: &'static str,
    contents: Vec<u8>,
    length: usize,
    sha256: &'static str,
}

fn databases(
    test: &str,
    whole_images: &[ReferenceChild],
    switches: Option<&[u8]>,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(
        &databases.join("local.ndb"),
        format!("{IN_THE_UNPACKED_IMAGE}:0:*:{}\n", lowercase_hex(MARKER)).as_bytes(),
    )
    .unwrap();
    if !whole_images.is_empty() {
        let mut lines = String::new();
        for child in whole_images {
            writeln!(
                lines,
                "{}:{}:{WHOLE_UNPACKED_IMAGE}",
                child.sha256, child.length
            )
            .unwrap();
        }
        write_file(&databases.join("local.hsb"), lines.as_bytes()).unwrap();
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

fn fsg20(change: impl FnOnce(&mut Fsg20)) -> Vec<u8> {
    let mut packed = Fsg20::of(stream(&marked_text()));
    change(&mut packed);
    packed.bytes()
}

fn fsg133(payloads: &[Vec<u8>], change: impl FnOnce(&mut Fsg133)) -> Vec<u8> {
    let mut packed = Fsg133::of(payloads);
    change(&mut packed);
    packed.bytes()
}

fn fsg131(payloads: &[Vec<u8>], change: impl FnOnce(&mut Fsg131)) -> Vec<u8> {
    let mut packed = Fsg131::of(payloads);
    change(&mut packed);
    packed.bytes()
}

fn spread_addresses(from: u32, count: u32) -> Vec<u32> {
    (1..count).map(|index| from + 0x40 * index).collect()
}

fn literals_then(first: u8, mut tokens: Vec<Token>) -> Vec<u8> {
    tokens.extend(MARKER.iter().map(|&byte| Token::Literal(byte)));
    tokens.push(Token::End);
    encoded(first, &tokens)
}

fn every_form() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("FSG 2.0", fsg20(|_| ())),
        ("FSG 1.33", fsg133(&[marked_text()], |_| ())),
        ("FSG 1.31", fsg131(&parts(2), |_| ())),
    ]
}

#[test]
fn an_fsg_packed_windows_executables_unpacked_image_is_scanned_as_one_object() {
    const REQUIREMENT: &str =
        "An FSG-Packed Windows Executable's Unpacked Image Is Scanned As One Object";
    let (directory, compiled) = databases("fsg-scanned-as-one-object", &[], None);
    for (case, contents) in every_form() {
        assert!(
            !contents
                .windows(MARKER.len())
                .any(|window| window == MARKER),
            "{REQUIREMENT}: {case}: the marker is not in the packed file"
        );
        let found = objects(&directory, &compiled.image, &contents, &[]);
        assert!(detections(&found[0]).is_empty(), "{REQUIREMENT}: {case}");
        let unpacked = the_unpacked_image(REQUIREMENT, case, &found);
        assert_eq!(unpacked["parent"], found[0]["id"], "{REQUIREMENT}: {case}");
        assert_eq!(unpacked["type"], "CL_TYPE_MSEXE", "{REQUIREMENT}: {case}");
        assert!(
            detections(&unpacked).contains(&REPORTED_IN_THE_UNPACKED_IMAGE.to_owned()),
            "{REQUIREMENT}: {case}: {unpacked}"
        );
        assert_eq!(
            found[0]["verdict"], "strong_indicator",
            "{REQUIREMENT}: {case}"
        );
    }
    let found = objects(
        &directory,
        &compiled.image,
        &fsg133(&parts(2), |packed| {
            packed.after_the_move = vec![0xad, 0x8b, 0xf8];
        }),
        &[],
    );
    assert_eq!(
        detections(&the_unpacked_image(
            REQUIREMENT,
            "FSG 1.33 tried as Upack first",
            &found
        )),
        [REPORTED_IN_THE_UNPACKED_IMAGE],
        "{REQUIREMENT}: FSG 1.33 whose entry code Upack also recognises"
    );
}

#[allow(clippy::too_many_lines)]
fn unpacked_to_the_reference_bytes() -> Vec<ReferenceChild> {
    let child = |case, contents, length, sha256| ReferenceChild {
        case,
        contents,
        length,
        sha256,
    };
    let short_marked = [MARKER, b" literal only"].concat();
    vec![
        child(
            "FSG 2.0, literals only",
            fsg20(|packed| packed.stream = literal_stream(&short_marked)),
            16896,
            "f12e71933d5d8c85b553366f564e371979b9a36be01ae3cac74002aef4164b7b",
        ),
        child(
            "FSG 2.0, every kind of match",
            fsg20(|_| ()),
            16896,
            "3e2aeac5e925279fd82b17bd87364e673746a3f94b6e6ca26e09ed3ea3778026",
        ),
        child(
            "FSG 2.0, matches 0x500 bytes back and more",
            fsg20(|packed| {
                packed.stream = stream(&far_matches());
                packed.first_memory = 0x8000;
            }),
            33280,
            "0992f95bdefdd126d22eb7ade7a799ca4927b119163dcf2e7ec4bcc4a7fc5a65",
        ),
        child(
            "FSG 2.0, behind a section named empty",
            fsg20(|packed| packed.first_address = 0x3000),
            17408,
            "032c3d7fa9dea98b7d3fdfae62d69cc3203a3e3796b53d9d57b9c318ee414b3a",
        ),
        child(
            "FSG 2.0, a repeat before any distance is set",
            fsg20(|packed| packed.stream = literals_then(b'A', vec![Token::Repeat(5)])),
            16896,
            "a6d9fbdf109935b3048c916dc651c19daf7e2af047f0b5a3db0921f7d1725282",
        ),
        child(
            "FSG 1.33, one stream",
            fsg133(&[marked_text()], |_| ()),
            1024,
            "ad89ab36596a3f37d9e55f4fc25b31e4ddd7b17b51a22af2e8ad631feebaca09",
        ),
        child(
            "FSG 1.33, three streams out of order",
            fsg133(&parts(3), |packed| {
                packed.addresses = Some(vec![0x3000, 0x2000]);
            }),
            2560,
            "125f289ce7e14b6ec5f5e73e571ccde2ca53af299b36aa66b3beac747e530813",
        ),
        child(
            "FSG 1.33, behind a section named empty",
            fsg133(&parts(2), |packed| {
                packed.first_address = 0x3000;
                packed.addresses = Some(vec![0x4000]);
            }),
            2048,
            "64853ef32c10c87e82fca20c12d525e11fd21b659518f2f0dbb83f02915f6e2a",
        ),
        child(
            "FSG 1.33, two streams at one address",
            fsg133(&parts(3), |packed| {
                packed.addresses = Some(vec![0x2000, 0x2000]);
            }),
            2560,
            "60198c38bf2916c616ba6950c577dcdc5f8bd2280a1ec091d320878d5e1ef66e",
        ),
        child(
            "FSG 1.33, a misaligned address",
            fsg133(&parts(2), |packed| packed.addresses = Some(vec![0x2010])),
            2048,
            "d6cbdaa320dce5ae85db665c725a642cf35b710678bb38fe18e566a58307025f",
        ),
        child(
            "FSG 1.33, 96 sections",
            fsg133(&parts(96), |packed| {
                packed.addresses = Some(spread_addresses(0x1000, 96));
                packed.first_memory = 0x3000;
            }),
            53760,
            "4f4391fd95fe290be6d470102a989b68a5178a09df9fc718d609688edd40f366",
        ),
        child(
            "FSG 1.33, 97 sections, decompressed and not rebuilt",
            fsg133(&parts(97), |packed| {
                packed.addresses = Some(spread_addresses(0x1000, 97));
                packed.first_memory = 0x3000;
            }),
            12288,
            "2a52687d2bbc09eaebbddfcee2fad0b855f638338de3b963d4526a0459f641e6",
        ),
        child(
            "FSG 1.33, 120 sections, decompressed and not rebuilt",
            fsg133(&parts(120), |packed| {
                packed.addresses = Some(spread_addresses(0x1000, 120));
                packed.first_memory = 0x3000;
            }),
            12288,
            "a4fe581a65cd3dfe80efa9445bb2356244283f7aa63e738d2bc362b08ccc9b75",
        ),
        child(
            "FSG 1.33, 96 sections behind a section named empty, decompressed and not rebuilt",
            fsg133(&parts(96), |packed| {
                packed.first_address = 0x3000;
                packed.addresses = Some(spread_addresses(0x3000, 96));
                packed.first_memory = 0x3000;
            }),
            12288,
            "7c0c6e85352849c58d240df594257622dca3a8dd11694667c75f100cc91b06d3",
        ),
        child(
            "FSG 1.33, entry code Upack also recognises",
            fsg133(&parts(2), |packed| {
                packed.after_the_move = vec![0xad, 0x8b, 0xf8];
            }),
            2048,
            "825588990d61d7429ceeb17e7e42f8616829ddce72351465d679a6deb11965d3",
        ),
        child(
            "FSG 1.33, the packer's data two bytes before the second section",
            support_two_bytes_before_the_second_section(),
            2048,
            "825588990d61d7429ceeb17e7e42f8616829ddce72351465d679a6deb11965d3",
        ),
        child(
            "FSG 1.31, two streams",
            fsg131(&parts(2), |_| ()),
            2048,
            "714139b40ebdb472d1c2c480801bccd720d8fd246f185396f4ec2aa99d5fe621",
        ),
        child(
            "FSG 1.31, three streams out of order",
            fsg131(&parts(3), |packed| {
                packed.addresses = Some(vec![0x3000, 0x2000]);
            }),
            2560,
            "1ebab9849e0c2300ff4f1653b67837b2ee99e3c8c111da128d3e153ecf11dd62",
        ),
        child(
            "FSG 1.31, a call before the jump",
            fsg131(&parts(2), |packed| packed.calls_first = true),
            2048,
            "714139b40ebdb472d1c2c480801bccd720d8fd246f185396f4ec2aa99d5fe621",
        ),
        child(
            "FSG 1.31, words with a byte of 0x80 or more, read as on x86-64",
            fsg131(&parts(3), |packed| {
                packed.image_base = 0x48_0000;
                packed.words = Some(
                    [
                        &[0x83, 0x04, 0x84, 0x04, 0x01, 0x00][..],
                        &2u32.to_le_bytes(),
                        &2u32.to_le_bytes(),
                    ]
                    .concat(),
                );
            }),
            2048,
            "0d64c8fd7b056ca5084816a70f6d49789dabd228bd8f47821555ad5c010851a3",
        ),
        child(
            "FSG 1.31, an out-of-bounds address the reference scanner accepts",
            fsg131(&parts(2), |packed| {
                packed.words = Some(
                    [
                        &[0x00, 0x05, 0x01, 0x00, 0xaa, 0xaa][..],
                        &2u32.to_le_bytes(),
                    ]
                    .concat(),
                );
            }),
            2048,
            "07ab43b88b20ea9b5ac9fd0664663e69eafb0ecff29bbd3b6caa1540a9571646",
        ),
    ]
}

#[test]
fn an_fsg_packed_windows_executable_unpacks_to_the_bytes_the_reference_scanner_scans() {
    const REQUIREMENT: &str =
        "An FSG-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans";
    let children = unpacked_to_the_reference_bytes();
    let (directory, compiled) = databases("fsg-unpacked-bytes", &children, None);
    for child in &children {
        let case = child.case;
        let found = objects(&directory, &compiled.image, &child.contents, &[]);
        let unpacked = the_unpacked_image(REQUIREMENT, case, &found);
        assert_eq!(
            unpacked["size"],
            json!(child.length),
            "{REQUIREMENT}: {case}"
        );
        assert_eq!(
            unpacked["sha256"],
            json!(child.sha256),
            "{REQUIREMENT}: {case}"
        );
        assert!(
            detections(&unpacked).contains(&REPORTED_WHOLE_UNPACKED_IMAGE.to_owned()),
            "{REQUIREMENT}: {case}: {unpacked}"
        );
    }
    let found = objects(
        &directory,
        &compiled.image,
        &fsg131(&parts(2), |packed| packed.image_base = 0x48_0000),
        &[],
    );
    assert_eq!(
        (found.len(), &found[0]["limits"]),
        (1, &json!(["damaged-structure"])),
        "{REQUIREMENT}: a word with a byte of 0x80 or more is out of bounds on x86-64: {found:?}"
    );
}

#[allow(clippy::too_many_lines)]
fn damaged() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "FSG 2.0, the exchanged word outside the second section",
            fsg20(|packed| packed.exchanged_at = Some(0x9000)),
        ),
        (
            "FSG 2.0, the new stack outside the second section",
            fsg20(|packed| packed.stack_at = Some(0x10_0000)),
        ),
        (
            "FSG 2.0, the stack within 32 bytes of the section's end",
            fsg20(|packed| packed.stack_at = Some(0x5000 + 0x200 - 0x1c)),
        ),
        (
            "FSG 2.0, the destination not the first section",
            fsg20(|packed| packed.destination = Some(0x2000)),
        ),
        (
            "FSG 2.0, the functions crossing the section's end",
            fsg20(|packed| packed.functions_address = Some(IMAGE_BASE + 0x5000 + 0x400 - 8)),
        ),
        (
            "FSG 2.0, its stream cut short",
            fsg20(|packed| {
                packed.cut_to = Some(60);
                packed.file_bytes = Some(0x200 - 0x100 + 60 + 0x100);
            }),
        ),
        (
            "FSG 2.0, a match reaching before the decompressed bytes",
            fsg20(|packed| {
                packed.stream = literals_then(
                    b'A',
                    vec![
                        Token::Literal(0x42),
                        Token::Long {
                            distance: 0x90,
                            length: 8,
                        },
                    ],
                );
            }),
        ),
        (
            "FSG 2.0, decompressing past the first section's room",
            fsg20(|packed| {
                let mut payload: Vec<u8> = (0..=255u8).cycle().take(256 * 20).collect();
                payload.extend_from_slice(MARKER);
                packed.stream = stream(&payload);
                packed.first_memory = 0x1000;
            }),
        ),
        (
            "FSG 1.33, a section list with no end",
            fsg133(&parts(2), |packed| {
                packed.entries = Some((IMAGE_BASE + 0x2000 + 1).to_le_bytes().repeat(200));
            }),
        ),
        (
            "FSG 1.33, an address outside the first section",
            fsg133(&parts(2), |packed| packed.addresses = Some(vec![0x9000])),
        ),
        (
            "FSG 1.33, the destination not the first section",
            fsg133(&parts(1), |packed| packed.destination = Some(0x2000)),
        ),
        (
            "FSG 1.33, the packer's data beyond the file",
            fsg133(&parts(1), |packed| {
                packed.support_address = Some(IMAGE_BASE + 0xf00);
            }),
        ),
        ("FSG 1.33, its second stream cut short", {
            let first = parts(1).remove(0);
            let second = parts(2).remove(1);
            let mut packed =
                Fsg133::of_streams(vec![stream(&first), stream(&second)[..12].to_vec()]);
            packed.tail = 0;
            packed.bytes()
        }),
        (
            "FSG 1.33, a match reaching into the stream before",
            Fsg133::of_streams(vec![
                stream(&parts(1)[0]),
                encoded(
                    b'X',
                    &[
                        Token::Long {
                            distance: 0x20,
                            length: 8,
                        },
                        Token::Literal(0x41),
                        Token::End,
                    ],
                ),
            ])
            .bytes(),
        ),
        (
            "FSG 1.31, its stream at the second section's file offset",
            fsg131(&parts(1), |packed| packed.stream_offset = 0x400),
        ),
        (
            "FSG 1.31, a section list with no end",
            fsg131(&parts(2), |packed| {
                packed.words = Some([0x03, 0x04].repeat(40));
            }),
        ),
    ]
}

#[test]
fn an_fsg_packed_executable_that_does_not_unpack_is_scanned_as_its_packed_bytes_alone() {
    const REQUIREMENT: &str =
        "An FSG-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone";
    let (directory, compiled) = databases("fsg-not-unpacked", &[], None);
    let input = directory.join("input");
    let ending = [
        (
            "FSG 2.0, the first section's room no larger than the second's bytes",
            fsg20(|packed| {
                packed.first_memory = 0x1000;
                packed.file_bytes = Some(0x1000);
            }),
        ),
        (
            "FSG 1.33, the packer's data at the second section's start",
            fsg133(&parts(1), |packed| {
                packed.support_address = Some(IMAGE_BASE + 0x400);
            }),
        ),
    ];
    for (case, contents) in damaged().into_iter().chain(ending) {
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

    its_unpacking_ends_before_upx(REQUIREMENT);

    let (directory, compiled) = databases("fsg-switched-off", &[], Some(FSG_UNPACKING_OFF));
    let input = directory.join("input");
    for (case, contents) in every_form() {
        write_file(&input, &contents).unwrap();
        let scanned = native_verdict(&compiled.image, &input).unwrap();
        assert_eq!(
            (scanned.verdict, scanned.not_scanned),
            (json!("incomplete"), vec![json!("fsg-packed-image")]),
            "{REQUIREMENT}: {case}, switched off"
        );
    }

    let (directory, compiled) = databases(
        "fsg-upx-and-mew-switched-off",
        &[],
        Some(UPX_FSG_AND_MEW_UNPACKING_OFF),
    );
    let input = directory.join("input");
    for (case, contents) in every_form() {
        write_file(&input, &contents).unwrap();
        let scanned = native_verdict(&compiled.image, &input).unwrap();
        assert_eq!(
            scanned.verdict,
            json!("incomplete"),
            "{REQUIREMENT}: {case}, UPX, FSG and MEW switched off"
        );
        assert!(
            scanned.not_scanned.contains(&json!("fsg-packed-image")),
            "{REQUIREMENT}: {case}, UPX, FSG and MEW switched off: {:?}",
            scanned.not_scanned
        );
    }
}

fn decoder_held_to(image: &Path, input: &Path, bytes: usize) -> Value {
    matched_content_ending(image, input, &[&format!("--memory.decoder={bytes}B")])
}

fn fits_exactly(requirement: &str, case: &str, image: &Path, input: &Path, held: usize) {
    let short = decoder_held_to(image, input, held - 1);
    assert_eq!(
        (&short["limits"], &short["verdict"]),
        (
            &json!(["LargestDecoderHistory"]),
            &json!("NotWhollyScanned")
        ),
        "{requirement}: {case}: the first section's room fits, but not with the second section's bytes beside it"
    );
    let exact = decoder_held_to(image, input, held);
    assert_eq!(
        (&exact["limits"], &exact["verdict"]),
        (&json!([]), &json!("StrongIndicator")),
        "{requirement}: {case}: the first section's room and the second section's bytes fit together, the unpacked image scanned"
    );
}

fn second_held_too() -> Vec<u8> {
    let mut payload = MARKER.to_vec();
    for line in 0..200u32 {
        payload
            .extend_from_slice(format!("line {line} held beside its working image; ").as_bytes());
    }
    fsg20(|packed| {
        packed.stream = literal_stream(&payload);
        packed.first_memory = 0x3000;
    })
}

const HEADERS_BYTES: usize = 0x400;
const UPX_ROOM_IN_MEMORY: u32 = 0x1000;

fn upx_packed_behind_fsg_entry_bytes() -> Vec<u8> {
    let mut state = 0x2545_f491_u32;
    let mut plain: Vec<u8> = (0..0xc00)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect();
    plain.extend_from_slice(MARKER);
    let packed = nrv_compressed(NrvStream::TwoB, &plain);
    let entry_at = HEADERS_BYTES + packed.len().next_multiple_of(16);
    let mut file = UpxPacked {
        packed,
        decompressor: Decompressor::Named(NrvStream::TwoB),
        room_in_memory: UPX_ROOM_IN_MEMORY,
        packed_room_in_memory: None,
        wide: false,
        bytes_after_the_entry_point: None,
        skew: 0,
        import_pointer: None,
        packed_address: None,
        file_alignment: None,
        packed_bytes_in_the_file: None,
        entry_point_address: None,
        image_base: None,
    }
    .bytes();
    file[entry_at..entry_at + 2].copy_from_slice(&[0x87, 0x25]);
    file
}

fn fsg131_sized(first_room: u32, second_bytes: u32, destination_right: bool) -> Vec<u8> {
    let mut file = fsg131(&parts(2), |_| ());
    let first = FSG131_SECTION_TABLE_AT;
    let second = FSG131_SECTION_TABLE_AT + 40;
    file[first + 8..first + 12].copy_from_slice(&first_room.to_le_bytes());
    file[second + 16..second + 20].copy_from_slice(&second_bytes.to_le_bytes());
    if !destination_right {
        file[FSG131_DESTINATION_AT..FSG131_DESTINATION_AT + 4]
            .copy_from_slice(&(IMAGE_BASE + 0x2000).to_le_bytes());
    }
    file
}

fn its_unpacking_ends_before_upx(requirement: &str) {
    let contents = upx_packed_behind_fsg_entry_bytes();
    let second_section_bytes = contents.len() - HEADERS_BYTES;
    assert!(
        second_section_bytes >= usize::try_from(UPX_ROOM_IN_MEMORY).unwrap(),
        "{requirement}: the first section's room is no larger than the second's bytes"
    );
    let (directory, compiled) = databases("fsg-ends-before-upx-off", &[], Some(FSG_UNPACKING_OFF));
    let found = objects(&directory, &compiled.image, &contents, &[]);
    assert_eq!(
        detections(&the_unpacked_image(requirement, "UPX alone", &found)),
        [REPORTED_IN_THE_UNPACKED_IMAGE],
        "{requirement}: with FSG unpacking off, UPX unpacks the file"
    );
    let (directory, compiled) = databases("fsg-ends-before-upx", &[], None);
    let found = objects(&directory, &compiled.image, &contents, &[]);
    assert_eq!(
        (found.len(), &found[0]["limits"]),
        (1, &json!(["damaged-structure"])),
        "{requirement}: FSG refuses its sizes and UPX is not tried: {found:?}"
    );
}

const LONG_RUN: u32 = 0x1e0_0000;

fn long_run() -> Vec<u8> {
    fsg20(|packed| {
        packed.stream = encoded(
            b'R',
            &[
                Token::Long {
                    distance: 1,
                    length: LONG_RUN,
                },
                Token::End,
            ],
        );
        packed.first_memory = 0x200_0000;
    })
}

fn its_1_31_limits_come_after_its_destination(requirement: &str, directory: &Path, image: &Path) {
    for (destination_right, named) in [
        (true, vec!["file-size"]),
        (false, vec!["damaged-structure", "file-size"]),
    ] {
        let found = objects(
            directory,
            image,
            &fsg131_sized(0x10_0000, 0x600, destination_right),
            &["--max-file-size", "65536"],
        );
        let mut limits: Vec<&str> = found[0]["limits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|limit| limit.as_str().unwrap())
            .collect();
        limits.sort_unstable();
        assert_eq!(
            (found.len(), limits),
            (1, named),
            "{requirement}: FSG 1.31 past the file-size limit, its destination right: {destination_right}; a wrong destination fails before the limits, as the reference scanner orders them, and UPX tried next names the limit"
        );
    }
}

#[test]
fn an_fsg_packed_executable_past_a_limit_is_not_unpacked_and_names_the_limit() {
    const REQUIREMENT: &str =
        "An FSG-Packed Executable Past A Limit Is Not Unpacked And Names The Limit";
    let (directory, compiled) = databases("fsg-past-a-limit", &[], None);
    let found = objects(
        &directory,
        &compiled.image,
        &fsg20(|packed| packed.first_memory = 0x640_1000),
        &[],
    );
    assert_eq!(
        (found.len(), &found[0]["limits"]),
        (1, &json!(["file-size"])),
        "{REQUIREMENT}: the first section's room past the file-size limit: {found:?}"
    );
    its_1_31_limits_come_after_its_destination(REQUIREMENT, &directory, &compiled.image);
    let contents = fsg20(|_| ());
    let scan_size = (contents.len() + 0x1000).to_string();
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
    let found = objects(
        &directory,
        &compiled.image,
        &fsg133(&parts(1), |packed| {
            packed.support_address = Some(IMAGE_BASE + 0x480);
        }),
        &[],
    );
    assert_eq!(
        (found.len(), &found[0]["limits"]),
        (1, &json!(["scan-size"])),
        "{REQUIREMENT}: the packer's data past the scan-size limit: {found:?}"
    );

    let input = directory.join("input");
    let held = second_held_too();
    write_file(&input, &held).unwrap();
    let (room, second_bytes) = (0x3000, held.len() - HEADERS_BYTES);
    fits_exactly(
        REQUIREMENT,
        "alone",
        &compiled.image,
        &input,
        room + second_bytes,
    );
    let in_a_cabinet = cabinet(&[Folder::of(
        Compression::Mszip,
        vec![File::new("packed.exe", &held)],
    )])
    .unwrap();
    write_file(&input, &in_a_cabinet).unwrap();
    fits_exactly(
        REQUIREMENT,
        "in an MSZIP CAB folder",
        &compiled.image,
        &input,
        room + second_bytes + MSZIP_HISTORY_BYTES,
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
        "{REQUIREMENT}: decompressing past the scan time"
    );
}
