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
#[path = "builders/upx_packed.rs"]
mod upx_packed;
#[allow(dead_code)]
#[path = "builders/wwpack_packed.rs"]
mod wwpack_packed;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, native_verdict,
    release_binaries, run, scratch_directory, write_file,
};
use upx_packed::{LATER_LZMA_DECOMPRESSOR, lzma_compressed};
use wwpack_packed::{
    ENTRY_AT_68, ENTRY_HEAD, Layout, MARKER, every_case, holds_the_marker, laid_out, plain_text,
    section, without_data,
};

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage";
const WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage";
const REPORTED_IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage.UNOFFICIAL";
const REPORTED_WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage.UNOFFICIAL";
const WWPACK_UNPACKING_OFF: &[u8] = b"PE:0xFF77F\n";
const SCAN_TIME_MILLISECONDS: &str = "100";
const QUADRATIC_BLOCK_BYTES: u32 = 4 << 20;
const QUADRATIC_BLOCKS: usize = 40;
const LONG_REGION_BYTES: u32 = 24 << 20;
const LONG_REGION_SCAN_TIME_MILLISECONDS: &str = "8";
const STANDARD_IMAGE_BYTES: usize = 0x6000;
const STANDARD_PACKER_BYTES: usize = 0x400;
const PATCHED_HEADER_AT: usize = 0x80;
const REFERENCE_CHILDREN: [(&str, usize, &str); 26] = [
    (
        "s-basic",
        24576,
        "660460f29798f303fe4e21addcd330f4d6c444aaa7f277f0fdc5bafd10945a5a",
    ),
    (
        "s-unaligned-va",
        24576,
        "660460f29798f303fe4e21addcd330f4d6c444aaa7f277f0fdc5bafd10945a5a",
    ),
    (
        "s-raw-rounded",
        24576,
        "660460f29798f303fe4e21addcd330f4d6c444aaa7f277f0fdc5bafd10945a5a",
    ),
    (
        "z-filesize-pass",
        24576,
        "660460f29798f303fe4e21addcd330f4d6c444aaa7f277f0fdc5bafd10945a5a",
    ),
    (
        "z-scansize-pass",
        24576,
        "660460f29798f303fe4e21addcd330f4d6c444aaa7f277f0fdc5bafd10945a5a",
    ),
    (
        "s-every-form",
        135_168,
        "a041d4cac157ba125fcb361c34433ba5acacf9072da9ac121ba5c7a104fc40f0",
    ),
    (
        "s-two-records",
        24576,
        "2f5b32575cc14bb0ef545ef3bcadd631242dca7ea4d4142e9a27eef2b86cccdc",
    ),
    (
        "s-flag-stops",
        24576,
        "757d6872d615b5d9cf03f86ec98131fb69da19f9985ac072824a96b385e1698a",
    ),
    (
        "s-second-reads-first",
        24576,
        "d332f1faeef09e787142cb2ba11855a9360f07f4920326f89447873621812cb3",
    ),
    (
        "s-ff-tail",
        24576,
        "208a7277927895e1f8c9232b8d754edfda243b0e0b8822c9bfcf3e0e53422668",
    ),
    (
        "s-over-next",
        24576,
        "c8c7c8a2711d29daa431c08488390048366d15d95af00cc6482143e5bba14a53",
    ),
    (
        "s-back-into-text",
        16384,
        "c7cb635cb8ce5c9e34c261cbf871a596df78666544295f2468e9a0ddd5a42c0b",
    ),
    (
        "s-end-at-word",
        24576,
        "5a3e9ef5c8d027bbe0927fe45699a9e31cf7b96625920723ba2fded99b87ecb5",
    ),
    (
        "s-no-records",
        24576,
        "0672fc9db57caee0894e6b716062e04fee03a777aaaaf672c865b1c5b8ab116a",
    ),
    (
        "s-0x299",
        24576,
        "0672fc9db57caee0894e6b716062e04fee03a777aaaaf672c865b1c5b8ab116a",
    ),
    (
        "p-unpd-wrap",
        24576,
        "0672fc9db57caee0894e6b716062e04fee03a777aaaaf672c865b1c5b8ab116a",
    ),
    (
        "s-record-outside",
        24576,
        "7473b7cfabdd4e659ee15e8f4af29a1766faa1c71d8e3af086c4921f6c08a294",
    ),
    (
        "s-szd-zero",
        24576,
        "7473b7cfabdd4e659ee15e8f4af29a1766faa1c71d8e3af086c4921f6c08a294",
    ),
    (
        "s-szd-wrap",
        24576,
        "7473b7cfabdd4e659ee15e8f4af29a1766faa1c71d8e3af086c4921f6c08a294",
    ),
    (
        "s-removed-first",
        24576,
        "d05849342336121f69621352b7f53438b72e55283e514379a65714ecca8e32a6",
    ),
    (
        "s-sizeofimage-wrap",
        24576,
        "9781dfe3f012754ea839101ebd3993422b33ace598443be9fe0c58b8e43a7a95",
    ),
    (
        "s-header-from-block",
        24576,
        "23fe338f9229442056e589f53b6a3bd4a12dae9ba752bc5f2178679a1354deb3",
    ),
    (
        "s-head-gap",
        24576,
        "9734a23e0041ce18815de22a4e8ae5cd176e5141f6d3d6b48220cce9195e0ff5",
    ),
    (
        "s-section-over-headers",
        24576,
        "96e61a4df901b7055e182470ad85b81fcca459c2b6f4b616c1187a6b441688df",
    ),
    (
        "s-entry-in-headers",
        24576,
        "6df6abab9bde47fa39049c2cd0f33082cdc91538127f9bd2aaebecedc936f49a",
    ),
    (
        "s-upx-first",
        28672,
        "b26521d6e6cdfb46b42d60045aee973a3abc35f2ad4114b574eb27794ee0a612",
    ),
];
const DAMAGED: [&str; 17] = [
    "f-end-at-word",
    "f-packer-short",
    "f-out-of-bits",
    "f-literal-past",
    "f-before-image",
    "f-past-image",
    "f-length-zero",
    "f-second-record",
    "f-pe-past-image",
    "f-table-past-image",
    "n-head-zero",
    "n-image-empty",
    "n-head-over-image",
    "n-damaged",
    "e-upx-mismatch",
    "e-entry-in-headers-199",
    "e-earlier-199",
];
const NOT_WWPACK: [&str; 4] = [
    "n-entry-head",
    "n-entry-68",
    "n-entry-not-at-start",
    "n-one-section",
];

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
    for (_, length, sha256) in REFERENCE_CHILDREN {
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

fn behind_a_stream_only_debar_unpacks_as_upx() -> Vec<u8> {
    let plain = plain_text(0x1000, 1, true);
    let mut data = lzma_compressed(&plain, 3, 2);
    assert!(data.len() <= 0x1000);
    data.resize(0x1200, 0);
    let entry = &mut data[0x1000..];
    entry[..ENTRY_HEAD.len()].copy_from_slice(&ENTRY_HEAD);
    entry[0x21..0x25].copy_from_slice(&u32::try_from(plain.len()).unwrap().to_le_bytes());
    entry[0x2f..0x2f + LATER_LZMA_DECOMPRESSOR.len()].copy_from_slice(&LATER_LZMA_DECOMPRESSOR);
    entry[0x68..0x68 + ENTRY_AT_68.len()].copy_from_slice(&ENTRY_AT_68);
    laid_out(
        &[
            without_data(b".bss", 0x1000, 0x4000, 0x400, 0),
            section(b".upx", 0x5000, 0x2000, data),
            without_data(b".WWP32", 0x6000, 0x1000, 0x400, 0),
        ],
        &Layout::default(),
    )
}

fn word_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

#[test]
fn a_wwpack32_packed_windows_executables_unpacked_image_is_scanned_as_one_object() {
    const REQUIREMENT: &str =
        "A WWPack32-Packed Windows Executable's Unpacked Image Is Scanned As One Object";
    let (directory, compiled) = databases("wwpack-scanned-as-one-object", None);
    let cases = cases();
    for case in [
        "s-basic",
        "s-unaligned-va",
        "s-entry-in-headers",
        "s-upx-first",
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
    for case in NOT_WWPACK {
        let found = objects(&directory, &compiled.image, &cases[case], &[]);
        assert_eq!(
            (found.len(), limits_of(&found[0])),
            (1, vec![]),
            "{REQUIREMENT}: {case} is not WWPack32-packed: {found:?}"
        );
    }
}

#[test]
fn a_wwpack32_packed_windows_executable_unpacks_to_the_bytes_the_reference_scanner_scans() {
    const REQUIREMENT: &str =
        "A WWPack32-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans";
    let (directory, compiled) = databases("wwpack-unpacked-bytes", None);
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

    let (found, kept) = objects_kept(&directory, &compiled.image, &cases["s-sizeofimage-wrap"]);
    let unpacked = the_unpacked_image(REQUIREMENT, "s-sizeofimage-wrap", &found);
    let image = std::fs::read(kept.join(unpacked["sha256"].as_str().unwrap())).unwrap();
    let header = PATCHED_HEADER_AT;
    assert_eq!(
        (
            u16::from_le_bytes([image[header + 6], image[header + 7]]),
            word_at(&image, header + 0x28),
            word_at(&image, header + 0x50),
        ),
        (2, 0x1010, 0x100u32.wrapping_sub(0x1000)),
        "{REQUIREMENT}: the section count one less, the stored entry point, the image size less the last section's size in memory, wrapping"
    );
}

#[test]
fn a_wwpack32_packed_executable_that_does_not_unpack_is_scanned_as_its_packed_bytes_alone() {
    const REQUIREMENT: &str =
        "A WWPack32-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone";
    let (directory, compiled) = databases("wwpack-not-unpacked", None);
    let input = directory.join("input");
    let cases = cases();
    for case in DAMAGED.iter().chain(&["e-packer-empty"]) {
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
    let contents = behind_a_stream_only_debar_unpacks_as_upx();
    assert!(!holds_the_marker(&contents), "{REQUIREMENT}");
    let found = objects(&directory, &compiled.image, &contents, &[]);
    let unpacked = the_unpacked_image(REQUIREMENT, "UPX unpacks a stream only Debar finds", &found);
    assert!(
        detections(&unpacked).contains(&REPORTED_IN_THE_UNPACKED_IMAGE.to_owned()),
        "{REQUIREMENT}: the image UPX gave beyond the reference is scanned: {found:?}"
    );
    assert_eq!(
        limits_of(&found[0]),
        Vec::<&str>::new(),
        "{REQUIREMENT}: a last section with no raw bytes ends the chain, and with UPX's image scanned nothing is named: {found:?}"
    );
    let entry = cases["s-entry-in-headers"].len() - 200;
    assert_eq!(
        cases["e-entry-in-headers-199"].len() - entry,
        199,
        "{REQUIREMENT}: 199 bytes after the entry point stop, 200 unpack"
    );

    let (directory, compiled) = databases("wwpack-switched-off", Some(WWPACK_UNPACKING_OFF));
    let input = directory.join("input");
    write_file(&input, &cases["n-switch-off"]).unwrap();
    let scanned = native_verdict(&compiled.image, &input).unwrap();
    assert_eq!(
        (scanned.verdict, scanned.not_scanned),
        (json!("incomplete"), vec![json!("wwpack-packed-image")]),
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
fn a_wwpack32_packed_executable_past_a_limit_is_not_unpacked_and_names_the_limit() {
    const REQUIREMENT: &str =
        "A WWPack32-Packed Executable Past A Limit Is Not Unpacked And Names The Limit";
    let (directory, compiled) = databases("wwpack-past-a-limit", None);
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
        &wwpack_packed::image_past_a_gibibyte(),
        &["--max-file-size", "0", "--max-scan-size", "0"],
    );
    assert_eq!(
        (found.len(), limits_of(&found[0])),
        (1, vec!["damaged-structure"]),
        "{REQUIREMENT}: an image past 1 GiB: {found:?}"
    );

    let input = directory.join("input");
    write_file(&input, file).unwrap();
    let needed =
        STANDARD_IMAGE_BYTES + STANDARD_PACKER_BYTES + wwpack_packed::standard_block_bytes();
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
        "{REQUIREMENT}: the image, the packer's bytes and the block's copy do not fit what remains of the decoder memory"
    );
    let exact = matched_content_ending(
        &compiled.image,
        &input,
        &[&format!("--memory.decoder={needed}B")],
    );
    assert_eq!(
        (&exact["limits"], &exact["verdict"]),
        (&json!([]), &json!("StrongIndicator")),
        "{REQUIREMENT}: they fit, and the unpacked image is scanned"
    );

    let quadratic =
        wwpack_packed::blocks_over_the_same_bytes(QUADRATIC_BLOCK_BYTES, QUADRATIC_BLOCKS);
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
        "wwpack-past-a-limit-switched-off",
        Some(WWPACK_UNPACKING_OFF),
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
fn copying_overwriting_and_handing_out_a_long_block_region_stops_at_the_scan_time_limit() {
    let (directory, compiled) = databases("wwpack-long-region-scan-time", None);
    let contents = wwpack_packed::one_block_read_from_a_long_region(LONG_REGION_BYTES);
    let found = objects(&directory, &compiled.image, &contents, &[]);
    the_unpacked_image("within the scan time", "long region", &found);
    let found = objects(
        &directory,
        &compiled.image,
        &contents,
        &["--max-scan-time", LONG_REGION_SCAN_TIME_MILLISECONDS],
    );
    assert!(
        found.iter().all(|object| object["depth"] != 1),
        "no unpacked image past the scan time: {found:?}"
    );
    assert_eq!(found[0]["limits"], json!(["scan-time"]), "{found:?}");
}
