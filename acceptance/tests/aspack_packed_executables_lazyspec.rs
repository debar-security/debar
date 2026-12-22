#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::too_many_lines
)]

#[allow(dead_code)]
#[path = "builders/aspack_packed.rs"]
mod aspack_packed;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, native_verdict,
    release_binaries, run, scratch_directory, write_file,
};
use aspack_packed::{MARKER, every_case};

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage";
const WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage";
const REPORTED_IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage.UNOFFICIAL";
const REPORTED_WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage.UNOFFICIAL";
const ASPACK_UNPACKING_OFF: &[u8] = b"PE:0xF7FFF\n";
const SCAN_TIME_MILLISECONDS: &str = "100";
const QUADRATIC_BLOCK_BYTES: u32 = 4 << 20;
const QUADRATIC_BLOCKS: usize = 40;
const LONG_BLOCK_BYTES: u32 = 24 << 20;
const LONG_BLOCK_SCAN_TIME_MILLISECONDS: &str = "11";
const ENTRY_POINT_AT: usize = 0xf8;
const STANDARD_IMAGE_BYTES: usize = 0x7000;
const STANDARD_BLOCK_COPY_BYTES: usize = 0x1000 + 0x10e;
const RAW_IMAGE_PAST_A_GIBIBYTE: (usize, &str) = (
    100_679_680,
    "6c5f9187448e28201e378ffe99f1c1315170ffae01814e1d911bc1be6dc6c547",
);
const DECODER_ROOM_FOR_THE_RAW_IMAGE: &str = "--memory.decoder=128MiB";
const REFERENCE_CHILDREN: [(&str, usize, &str); 34] = [
    (
        "s-212",
        4608,
        "2f7bb0e529ac0df142500a199806c660d9fb7484c02a26bd86a4c743924f0500",
    ),
    (
        "s-other",
        4608,
        "2f7bb0e529ac0df142500a199806c660d9fb7484c02a26bd86a4c743924f0500",
    ),
    (
        "s-242",
        4608,
        "2f7bb0e529ac0df142500a199806c660d9fb7484c02a26bd86a4c743924f0500",
    ),
    (
        "s-multi",
        13_312,
        "4f31d19211fd7cdc5857ce4f6740bdbfba044acc7335f8d5230897d49dc0dccb",
    ),
    (
        "s-fixup-edges",
        4608,
        "5923374e816e3dc478bab85a15b9e35870202df6990f1fc6aab0b32145028f2d",
    ),
    (
        "s-fixup-marker",
        4608,
        "948b1e9aebbda5a5c454f0bfb4bb95674a96800b9cd4dec0f613dc10b07c87aa",
    ),
    (
        "s-rebuild-codes",
        4608,
        "2f7bb0e529ac0df142500a199806c660d9fb7484c02a26bd86a4c743924f0500",
    ),
    (
        "s-dict-off",
        4608,
        "2f7bb0e529ac0df142500a199806c660d9fb7484c02a26bd86a4c743924f0500",
    ),
    (
        "s-no-history",
        4608,
        "2f7bb0e529ac0df142500a199806c660d9fb7484c02a26bd86a4c743924f0500",
    ),
    (
        "s-history",
        4608,
        "cf0320e0fdf7805a21e7b9bfd29863915c137e1ffbecc987331588d0777dbd98",
    ),
    (
        "s-long",
        4608,
        "7120fee2edb60ed9b0e3d8109913917d619a89942ae4521e78d62425aa6c174d",
    ),
    (
        "s-length-wrap",
        4608,
        "85f389e1f8b6ea21098b6723c11f8dd97964a5c0f115a9eb23674abc3ea2650d",
    ),
    (
        "s-no-blocks",
        4608,
        "32a86f591693871305a211c035463b395fe68b29b3274597785adfe093b082e9",
    ),
    (
        "s-skip-desc-other",
        4608,
        "2f7bb0e529ac0df142500a199806c660d9fb7484c02a26bd86a4c743924f0500",
    ),
    (
        "s-skip-desc-242",
        4608,
        "2f7bb0e529ac0df142500a199806c660d9fb7484c02a26bd86a4c743924f0500",
    ),
    (
        "s-third-dword",
        4608,
        "2f7bb0e529ac0df142500a199806c660d9fb7484c02a26bd86a4c743924f0500",
    ),
    (
        "s-past-block",
        8704,
        "4d4cf733f41a9df58f7256104d1bffb6552a9039160a12133b41a2a1c8459c3f",
    ),
    (
        "s-oep-from-block",
        4608,
        "52fa1523c5fa8485d902133acdf6079caa438ecefa3d9d9ff8e954cdfcf57bfe",
    ),
    (
        "s-fixup-marker-rewritten",
        9216,
        "9e79e08f33b3387bae5597d3e5bc6a5405da7197249412ab4f3864132d4eaee4",
    ),
    (
        "s-keep-all",
        13_312,
        "ee5dfb9c4ff63f29dbe9c0e62cf877dafe3d9d6911795217565d1f634c6f875e",
    ),
    (
        "s-two-sections",
        9216,
        "b351413634fdcc41da630af4c3101c237707d4260b01947e842f207c96defd03",
    ),
    (
        "s-ep-inside",
        13_312,
        "a4ac3c939df6e15a3189a63b1daef01fc4ca9c13890b54ccb9045abb4eed9f5b",
    ),
    (
        "s-ghost",
        5120,
        "78cd75e799aa62e8696d5e19f58d54f20e58e5d37c722d2f3d9fd769471ec786",
    ),
    (
        "s-96",
        397_824,
        "3a0e7c1642cd3e9e19f9db93b22779b9f457a42f92a30c7d55d312eae376348a",
    ),
    (
        "s-97-raw-image",
        401_408,
        "3901e51e06d0c7af735c8b33594b6c9ba93f53f93d3deffa832f44c3b249873a",
    ),
    (
        "s-loaded-from-header",
        17_408,
        "12191cc96233aff28c3a92434ee721d66dc9ff25324bada31dfaa6898e0fd91d",
    ),
    (
        "s-raw-rounded",
        9216,
        "4277db02a6eeac5d50149ed52f438290eea95712a052e6796c7b1ab800b767b4",
    ),
    (
        "s-version-order",
        4608,
        "129ca3a2935fa3a45b815649c16b984bde108a4c2c52effe67079e76dd4c91f2",
    ),
    (
        "s-upx-first",
        13_312,
        "bb38d52e2f3606bc03287f051fce2ec30c677f1fd14b22edf9f167fdae5b4ddd",
    ),
    (
        "s-short-pass",
        4608,
        "2f7bb0e529ac0df142500a199806c660d9fb7484c02a26bd86a4c743924f0500",
    ),
    (
        "z-filesize-pass",
        4608,
        "2f7bb0e529ac0df142500a199806c660d9fb7484c02a26bd86a4c743924f0500",
    ),
    (
        "z-scansize-pass",
        4608,
        "2f7bb0e529ac0df142500a199806c660d9fb7484c02a26bd86a4c743924f0500",
    ),
    (
        "p-shift-init",
        4608,
        "1a31cdfe2f9759abb57707dd89186989f66247b7c1613c6d0b3fefe8bc1af69c",
    ),
    (
        "p-shift-wide",
        4608,
        "9d11d4f648620531713aca054ebff4f9032a73cb54f406ae3b025f9c0ea7a467",
    ),
];

const DAMAGED: [&str; 14] = [
    "f-first-size-zero",
    "f-block-outside",
    "f-second-block",
    "f-skip-first",
    "f-212-skip",
    "f-table-outside",
    "f-distance",
    "f-overlong",
    "f-incomplete",
    "f-header-past-block",
    "f-input-end",
    "x-stuff-overread",
    "n-damaged",
    "e-upx-mismatch",
];
const NOT_ASPACK: [&str; 3] = ["n-entry", "n-no-version", "n-short"];

fn cases() -> BTreeMap<&'static str, Vec<u8>> {
    every_case().into_iter().collect()
}

fn databases(test: &str, switches: Option<&[u8]>) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    let bodies = format!("{IN_THE_UNPACKED_IMAGE}:0:*:{}\n", lowercase_hex(MARKER));
    write_file(&databases.join("local.ndb"), bodies.as_bytes()).unwrap();
    let mut lines = String::new();
    let (raw_length, raw_sha256) = RAW_IMAGE_PAST_A_GIBIBYTE;
    for (_, length, sha256) in REFERENCE_CHILDREN
        .iter()
        .copied()
        .chain([("", raw_length, raw_sha256)])
    {
        writeln!(lines, "{sha256}:{length}:{WHOLE_UNPACKED_IMAGE}").unwrap();
    }
    write_file(&databases.join("local.hsb"), lines.as_bytes()).unwrap();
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

fn objects_kept(directory: &Path, image: &Path, contents: &[u8]) -> (Vec<Value>, PathBuf) {
    let kept = directory.join("objects");
    if kept.exists() {
        std::fs::remove_dir_all(&kept).unwrap();
    }
    std::fs::create_dir(&kept).unwrap();
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let found = comparison_report_objects(
        image,
        &["--objects", kept.to_str().unwrap(), "--every-match"],
        &input,
        directory,
    )
    .unwrap();
    (found, kept)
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

fn the_unpacked_image(requirement: &str, case: &str, objects: &[Value]) -> Value {
    let unpacked: Vec<&Value> = objects
        .iter()
        .filter(|object| object["depth"] == 1)
        .collect();
    assert_eq!(unpacked.len(), 1, "{requirement}: {case}: {objects:?}");
    unpacked[0].clone()
}

fn limits_of(object: &Value) -> Vec<&str> {
    let mut limits: Vec<&str> = object["limits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|limit| limit.as_str().unwrap())
        .collect();
    limits.sort_unstable();
    limits
}

fn holds_the_marker(contents: &[u8]) -> bool {
    contents
        .windows(MARKER.len())
        .any(|window| window == MARKER)
}

#[test]
fn an_aspack_packed_windows_executables_unpacked_image_is_scanned_as_one_object() {
    const REQUIREMENT: &str =
        "An ASPack-Packed Windows Executable's Unpacked Image Is Scanned As One Object";
    let (directory, compiled) = databases("aspack-scanned-as-one-object", None);
    let cases = cases();
    for case in [
        "s-212",
        "s-other",
        "s-242",
        "s-version-order",
        "s-short-pass",
        "s-upx-first",
        "s-ep-inside",
    ] {
        let contents = &cases[case];
        assert!(
            !holds_the_marker(contents),
            "{REQUIREMENT}: {case}: the marker is not in the packed file"
        );
        let found = objects(&directory, &compiled.image, contents, &[]);
        assert!(detections(&found[0]).is_empty(), "{REQUIREMENT}: {case}");
        let unpacked = the_unpacked_image(REQUIREMENT, case, &found);
        assert_eq!(unpacked["parent"], found[0]["id"], "{REQUIREMENT}: {case}");
        assert_eq!(unpacked["type"], "CL_TYPE_MSEXE", "{REQUIREMENT}: {case}");
        assert!(
            detections(&unpacked).contains(&REPORTED_IN_THE_UNPACKED_IMAGE.to_owned()),
            "{REQUIREMENT}: {case}: {unpacked}"
        );
        assert_eq!(
            (&found[0]["verdict"], limits_of(&found[0])),
            (&json!("strong_indicator"), vec![]),
            "{REQUIREMENT}: {case}"
        );
    }
    for case in NOT_ASPACK {
        let found = objects(&directory, &compiled.image, &cases[case], &[]);
        assert_eq!(
            (found.len(), limits_of(&found[0])),
            (1, vec![]),
            "{REQUIREMENT}: {case} is not ASPack-packed: {found:?}"
        );
    }
    let short = &cases["n-short"];
    let entry = aspack_packed::entry_offset(&cases["s-212"]);
    assert_eq!(
        (short.len() - entry, cases["s-short-pass"].len() - entry),
        (0x748, 0x749),
        "{REQUIREMENT}: rejected at 0x748 bytes from the entry point to the end, accepted at 0x749"
    );
}

#[test]
fn an_aspack_packed_windows_executable_unpacks_to_the_bytes_the_reference_scanner_scans() {
    const REQUIREMENT: &str =
        "An ASPack-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans";
    let (directory, compiled) = databases("aspack-unpacked-bytes", None);
    let cases = cases();
    let mut differing = Vec::new();
    for (case, length, sha256) in REFERENCE_CHILDREN {
        let found = objects(&directory, &compiled.image, &cases[case], &[]);
        let unpacked = the_unpacked_image(REQUIREMENT, case, &found);
        if (&unpacked["size"], &unpacked["sha256"]) != (&json!(length), &json!(sha256)) {
            differing.push(format!(
                "{case}: {} bytes {}",
                unpacked["size"], unpacked["sha256"]
            ));
            continue;
        }
        assert!(
            detections(&unpacked).contains(&REPORTED_WHOLE_UNPACKED_IMAGE.to_owned()),
            "{REQUIREMENT}: {case}: {unpacked}"
        );
    }
    assert!(
        differing.is_empty(),
        "{REQUIREMENT}: unpacked images differing from the reference scanner's: {differing:#?}"
    );

    let found = objects(&directory, &compiled.image, &cases["s-97-raw-image"], &[]);
    let raw = the_unpacked_image(REQUIREMENT, "s-97-raw-image", &found);
    assert_ne!(
        raw["type"], "CL_TYPE_MSEXE",
        "{REQUIREMENT}: the whole image, with no header, is typed from its bytes: {raw}"
    );
    let input = directory.join("input");
    write_file(&input, &cases["s-rebuild-over-1g"]).unwrap();
    let past_a_gibibyte =
        matched_content_ending(&compiled.image, &input, &[DECODER_ROOM_FOR_THE_RAW_IMAGE]);
    assert!(
        past_a_gibibyte["reported"]
            .as_array()
            .unwrap()
            .contains(&json!(REPORTED_WHOLE_UNPACKED_IMAGE)),
        "{REQUIREMENT}: sections over 1 GiB in all leave the whole image as the unpacked object: {past_a_gibibyte}"
    );

    let (found, kept) = objects_kept(&directory, &compiled.image, &cases["s-oep-from-block"]);
    let unpacked = the_unpacked_image(REQUIREMENT, "s-oep-from-block", &found);
    let image = std::fs::read(kept.join(unpacked["sha256"].as_str().unwrap())).unwrap();
    assert_eq!(
        image[ENTRY_POINT_AT..ENTRY_POINT_AT + 4],
        0x2468u32.to_le_bytes(),
        "{REQUIREMENT}: the original entry point read after the block decoded over it"
    );
}

#[test]
fn an_aspack_packed_executable_that_does_not_unpack_is_scanned_as_its_packed_bytes_alone() {
    const REQUIREMENT: &str =
        "An ASPack-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone";
    let (directory, compiled) = databases("aspack-not-unpacked", None);
    let input = directory.join("input");
    let cases = cases();
    for case in DAMAGED {
        let found = objects(&directory, &compiled.image, &cases[case], &[]);
        assert_eq!(
            (found.len(), limits_of(&found[0])),
            (1, vec!["damaged-structure"]),
            "{REQUIREMENT}: {case}: {found:?}"
        );
        assert_eq!(
            matched_content_ending(&compiled.image, &input, &[])["verdict"],
            "NotWhollyScanned",
            "{REQUIREMENT}: {case}"
        );
    }

    let (directory, compiled) = databases("aspack-switched-off", Some(ASPACK_UNPACKING_OFF));
    let input = directory.join("input");
    write_file(&input, &cases["n-switch-off"]).unwrap();
    let scanned = native_verdict(&compiled.image, &input).unwrap();
    assert_eq!(
        (scanned.verdict, scanned.not_scanned),
        (json!("incomplete"), vec![json!("aspack-packed-image")]),
        "{REQUIREMENT}: switched off"
    );
    let found = objects(&directory, &compiled.image, &cases["n-switch-off"], &[]);
    assert_eq!(
        found.len(),
        1,
        "{REQUIREMENT}: switched off, nothing is unpacked: {found:?}"
    );
}

#[test]
fn an_aspack_packed_executable_past_a_limit_is_not_unpacked_and_names_the_limit() {
    const REQUIREMENT: &str =
        "An ASPack-Packed Executable Past A Limit Is Not Unpacked And Names The Limit";
    let (directory, compiled) = databases("aspack-past-a-limit", None);
    let cases = cases();
    let file = &cases["z-filesize-refuse"];
    for (option, refused, admitted, limit) in [
        (
            "--max-file-size",
            STANDARD_IMAGE_BYTES - 1,
            STANDARD_IMAGE_BYTES,
            "file-size",
        ),
        (
            "--max-scan-size",
            file.len() + STANDARD_IMAGE_BYTES - 1,
            file.len() + STANDARD_IMAGE_BYTES,
            "scan-size",
        ),
    ] {
        let found = objects(
            &directory,
            &compiled.image,
            file,
            &[option, &refused.to_string()],
        );
        assert_eq!(
            (found.len(), limits_of(&found[0])),
            (1, vec![limit]),
            "{REQUIREMENT}: {option} {refused}: {found:?}"
        );
        let found = objects(
            &directory,
            &compiled.image,
            file,
            &[option, &admitted.to_string()],
        );
        assert_eq!(
            found.iter().filter(|object| object["depth"] == 1).count(),
            1,
            "{REQUIREMENT}: {option} {admitted}: {found:?}"
        );
    }
    let found = objects(
        &directory,
        &compiled.image,
        &aspack_packed::image_past_a_gibibyte(),
        &["--max-file-size", "0", "--max-scan-size", "0"],
    );
    assert_eq!(
        (found.len(), limits_of(&found[0])),
        (1, vec!["damaged-structure"]),
        "{REQUIREMENT}: an image past 1 GiB: {found:?}"
    );

    let input = directory.join("input");
    write_file(&input, file).unwrap();
    let needed = STANDARD_IMAGE_BYTES + STANDARD_BLOCK_COPY_BYTES;
    let short = matched_content_ending(
        &compiled.image,
        &input,
        &[&format!("--memory.decoder={}B", needed - 1)],
    );
    assert_eq!(
        (&short["limits"], &short["verdict"]),
        (
            &json!(["LargestDecoderHistory"]),
            &json!("NotWhollyScanned")
        ),
        "{REQUIREMENT}: the image and the block's copy do not fit what remains of the decoder memory"
    );
    let exact = matched_content_ending(
        &compiled.image,
        &input,
        &[&format!("--memory.decoder={needed}B")],
    );
    assert_eq!(
        (&exact["limits"], &exact["verdict"]),
        (&json!([]), &json!("StrongIndicator")),
        "{REQUIREMENT}: the image and the block's copy fit, the unpacked image scanned"
    );

    let quadratic =
        aspack_packed::blocks_over_the_same_bytes(QUADRATIC_BLOCK_BYTES, QUADRATIC_BLOCKS);
    let found = objects(
        &directory,
        &compiled.image,
        &quadratic,
        &["--max-scan-time", SCAN_TIME_MILLISECONDS],
    );
    assert_eq!(
        found[0]["limits"],
        json!(["scan-time"]),
        "{REQUIREMENT}: blocks decoding the same bytes again past the scan time"
    );
    let (directory, compiled) = databases(
        "aspack-past-a-limit-switched-off",
        Some(ASPACK_UNPACKING_OFF),
    );
    let found = objects(
        &directory,
        &compiled.image,
        &quadratic,
        &["--max-scan-time", SCAN_TIME_MILLISECONDS],
    );
    assert_eq!(
        found[0]["limits"],
        json!([]),
        "{REQUIREMENT}: without unpacking the same file is scanned within the scan time"
    );
}

#[test]
fn copying_decoding_fixing_up_and_handing_out_a_long_block_stops_at_the_scan_time_limit() {
    let (directory, compiled) = databases("aspack-long-block-scan-time", None);
    let contents = aspack_packed::one_long_block(LONG_BLOCK_BYTES);
    let found = objects(&directory, &compiled.image, &contents, &[]);
    the_unpacked_image("within the scan time", "long block", &found);
    let found = objects(
        &directory,
        &compiled.image,
        &contents,
        &["--max-scan-time", LONG_BLOCK_SCAN_TIME_MILLISECONDS],
    );
    assert!(
        found.iter().all(|object| object["depth"] != 1),
        "no unpacked image past the scan time: {found:?}"
    );
    assert_eq!(found[0]["limits"], json!(["scan-time"]), "{found:?}");
}
