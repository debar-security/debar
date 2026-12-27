#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines
)]

#[allow(dead_code)]
#[path = "builders/marked_executables.rs"]
mod marked_executables;
#[allow(dead_code)]
#[path = "builders/yc_packed.rs"]
mod yc_packed;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, native_verdict,
    release_binaries, run, scratch_directory, write_file,
};
use marked_executables::with_a_packing_section_placed_at;
use yc_packed::{
    Form, MARKER, behind_an_empty_section, every_case, first_decryptor, no_operations,
};

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage";
const WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage";
const REPORTED_IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage.UNOFFICIAL";
const REPORTED_WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage.UNOFFICIAL";
const YC_UNPACKING_OFF: &[u8] = b"PE:0xFFB7F\n";
const SCAN_TIME_MILLISECONDS: &str = "100";
const QUADRATIC_SECTION_BYTES: usize = 2 << 20;
const QUADRATIC_SECTIONS: u32 = 95;
const ENTRY_POINT_AT: usize = 0x80 + 0x28;
const ONE_GIBIBYTE: u64 = 1 << 30;

const REFERENCE_CHILDREN: [(&str, usize, &str); 19] = [
    (
        "s-v1",
        2048,
        "63040f7a1cdd17c684b736df512f4e564c4cc82a66eb6303f99653353b9da6aa",
    ),
    (
        "s-v2",
        2048,
        "63040f7a1cdd17c684b736df512f4e564c4cc82a66eb6303f99653353b9da6aa",
    ),
    (
        "s-v3",
        2048,
        "63040f7a1cdd17c684b736df512f4e564c4cc82a66eb6303f99653353b9da6aa",
    ),
    (
        "s-ops",
        2048,
        "63040f7a1cdd17c684b736df512f4e564c4cc82a66eb6303f99653353b9da6aa",
    ),
    (
        "s-ecx-min",
        2048,
        "63040f7a1cdd17c684b736df512f4e564c4cc82a66eb6303f99653353b9da6aa",
    ),
    (
        "z-filesize-tight",
        2048,
        "63040f7a1cdd17c684b736df512f4e564c4cc82a66eb6303f99653353b9da6aa",
    ),
    (
        "z-scansize-tight",
        2048,
        "63040f7a1cdd17c684b736df512f4e564c4cc82a66eb6303f99653353b9da6aa",
    ),
    (
        "s-ecx-max",
        2048,
        "da59e26c9ce9af0b1e147e58641ef6b58b5546f678473bb1b37b9beb950f8055",
    ),
    (
        "s-arith-wrap",
        1536,
        "ddcfe26ed464a9ba7812523f1c778876c359d719f9c31f32d8f006bcf72b417c",
    ),
    (
        "s-unaligned-va",
        2048,
        "ede2216ceb8952750ba397e0453ed0744a5f39ba7cd9b6a3df992b23fd1a95a4",
    ),
    (
        "s-fsize-exact",
        2048,
        "4590410b22aaf7cf0b2f50fa5efa6b445b1c62c8e40296842e9fd6500a7521f0",
    ),
    (
        "s-names",
        6144,
        "cbb27b93a399fb595ae958757c63cbc2e58db438b1cb911eee7cf6f6a3ccd613",
    ),
    (
        "s-skip-raw0",
        1536,
        "725d93751a528fb5e1625c3d3a659a04afadec2a71faf81db8daeb9d77e54a7b",
    ),
    (
        "s-ndirs0",
        2048,
        "49c53927e257d03908ea7301832da890c7036669bcd040015fefb31561bc7ea0",
    ),
    (
        "s-removed",
        2048,
        "d7798b776211cf5905d2de3e244bbadd18bb1c0ee67524a919dc635cc4e997ea",
    ),
    (
        "s-max-emu",
        1536,
        "9ac4d543c849ec99460760f53c291a7fc19e6d3816f5f99151cbf8d6f2334ce9",
    ),
    (
        "s-self-modify",
        4608,
        "34e99336625c632a2247513e0e90743038b5482747519b066afc01446c5446e8",
    ),
    (
        "z-jumps-pass",
        4_348_928,
        "1cdb03e05b9d04aae3102ab539aa887118203b40e5198809264ff30eb01b5732",
    ),
    (
        "x-oep-overread",
        2048,
        "bd50e1134c038060ec4241e94890eb798fcc384a9ad0d471076cdde57588e734",
    ),
];

const DAMAGED: [&str; 6] = [
    "f-unhandled-1",
    "f-unhandled-2",
    "f-emu-limit",
    "p-jmp-back",
    "x-wrap",
    "z-jumps-fail",
];
const NOT_YC: [&str; 7] = [
    "n-ep",
    "n-one-section",
    "n-ecx-800",
    "n-ecx-2000",
    "n-aa",
    "n-arith",
    "n-fsize-short",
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

fn holds_the_marker(contents: &[u8]) -> bool {
    contents
        .windows(MARKER.len())
        .any(|window| window == MARKER)
}

#[test]
fn a_yc_packed_windows_executables_unpacked_image_is_scanned_as_one_object() {
    const REQUIREMENT: &str =
        "A yC-Packed Windows Executable's Unpacked Image Is Scanned As One Object";
    let (directory, compiled) = databases("yc-scanned-as-one-object", None);
    let cases = cases();
    let behind_upx = behind_an_empty_section(0xc00, 0x2000);
    for (case, contents) in [
        ("s-v1", &cases["s-v1"]),
        ("s-v2", &cases["s-v2"]),
        ("s-v3", &cases["s-v3"]),
        ("s-arith-wrap", &cases["s-arith-wrap"]),
        ("s-unaligned-va", &cases["s-unaligned-va"]),
        ("s-fsize-exact", &cases["s-fsize-exact"]),
        ("s-ecx-min", &cases["s-ecx-min"]),
        ("s-ecx-max", &cases["s-ecx-max"]),
        ("behind UPX", &behind_upx),
    ] {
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
    for case in NOT_YC {
        let found = objects(&directory, &compiled.image, &cases[case], &[]);
        assert_eq!(
            (found.len(), limits_of(&found[0])),
            (1, vec![]),
            "{REQUIREMENT}: {case} is not yC-packed: {found:?}"
        );
    }
    let found = objects(
        &directory,
        &compiled.image,
        &yc_packed::entry_in_an_earlier_section(200),
        &[],
    );
    assert_eq!(
        found.iter().filter(|object| object["depth"] == 1).count(),
        1,
        "{REQUIREMENT}: accepted: 200 bytes after the entry point, in an earlier section: {found:?}"
    );
}

#[test]
fn a_yc_packed_windows_executable_unpacks_to_the_bytes_the_reference_scanner_scans() {
    const REQUIREMENT: &str =
        "A yC-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans";
    let (directory, compiled) = databases("yc-unpacked-bytes", None);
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

    let found = objects(&directory, &compiled.image, &cases["s-empty-child"], &[]);
    assert_eq!(
        (found.len(), limits_of(&found[0])),
        (1, vec![]),
        "{REQUIREMENT}: an unpacked image of no bytes is not made: {found:?}"
    );

    let (found, kept) = objects_kept(&directory, &compiled.image, &cases["x-oep-overread"]);
    let unpacked = the_unpacked_image(REQUIREMENT, "x-oep-overread", &found);
    let image = std::fs::read(kept.join(unpacked["sha256"].as_str().unwrap())).unwrap();
    assert_eq!(
        image[ENTRY_POINT_AT..ENTRY_POINT_AT + 4],
        [0; 4],
        "{REQUIREMENT}: the entry point read past the end of the file is 0"
    );
    let (found, kept) = objects_kept(&directory, &compiled.image, &cases["s-self-modify"]);
    let unpacked = the_unpacked_image(REQUIREMENT, "s-self-modify", &found);
    let image = std::fs::read(kept.join(unpacked["sha256"].as_str().unwrap())).unwrap();
    assert_eq!(
        image[ENTRY_POINT_AT..ENTRY_POINT_AT + 4],
        0x1234u32.to_le_bytes(),
        "{REQUIREMENT}: the entry point decrypted by the section over it"
    );
}

#[test]
fn a_yc_packed_executable_that_does_not_unpack_is_scanned_as_its_packed_bytes_alone() {
    const REQUIREMENT: &str =
        "A yC-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone";
    let (directory, compiled) = databases("yc-not-unpacked", None);
    let input = directory.join("input");
    let cases = cases();
    let refused_by_upx = behind_an_empty_section(0x3000, 0x1000);
    let mut damaged: Vec<(&str, &[u8])> = DAMAGED
        .iter()
        .map(|case| (*case, cases[case].as_slice()))
        .collect();
    damaged.push(("UPX's sizes end the scan", &refused_by_upx));
    let short_after_the_entry = yc_packed::entry_in_an_earlier_section(199);
    damaged.push((
        "199 bytes after the entry point, which the reference scanner stops before",
        &short_after_the_entry,
    ));
    let stub = yc_packed::stub(Form::One, 0xb97, &first_decryptor(), 0x40_218c);
    let starting_at_four_gibibytes =
        with_a_packing_section_placed_at(0_u32.wrapping_sub(0xc6), 0, &stub).bytes();
    damaged.push(("a layer starting at 4 GiB", &starting_at_four_gibibytes));
    for (case, contents) in damaged {
        let found = objects(&directory, &compiled.image, contents, &[]);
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

    let (directory, compiled) = databases("yc-switched-off", Some(YC_UNPACKING_OFF));
    let input = directory.join("input");
    write_file(&input, &cases["n-switch-off"]).unwrap();
    let scanned = native_verdict(&compiled.image, &input).unwrap();
    assert_eq!(
        (scanned.verdict, scanned.not_scanned),
        (json!("incomplete"), vec![json!("yc-packed-image")]),
        "{REQUIREMENT}: switched off"
    );
    let found = objects(&directory, &compiled.image, &cases["n-switch-off"], &[]);
    assert_eq!(
        found.len(),
        1,
        "{REQUIREMENT}: switched off, nothing is unpacked: {found:?}"
    );
}

fn sparse_objects(directory: &Path, image: &Path, head: &[u8], length: u64) -> Vec<Value> {
    let input = directory.join("sparse-input");
    let mut file = std::fs::File::create(&input).unwrap();
    file.write_all(head).unwrap();
    file.set_len(length).unwrap();
    drop(file);
    comparison_report_objects(
        image,
        &[
            "--every-match",
            "--max-file-size",
            "0",
            "--max-scan-size",
            "0",
        ],
        &input,
        directory,
    )
    .unwrap()
}

#[test]
fn a_yc_packed_executable_past_a_limit_is_not_unpacked_and_names_the_limit() {
    const REQUIREMENT: &str =
        "A yC-Packed Executable Past A Limit Is Not Unpacked And Names The Limit";
    let (directory, compiled) = databases("yc-past-a-limit", None);
    let cases = cases();
    let file = &cases["z-filesize-tight"];
    let (_, image_length, image_sha256) = REFERENCE_CHILDREN[0];
    for (option, limit) in [
        ("--max-file-size", file.len()),
        ("--max-scan-size", file.len() + image_length),
    ] {
        let found = objects(
            &directory,
            &compiled.image,
            file,
            &[option, &limit.to_string()],
        );
        let unpacked = the_unpacked_image(REQUIREMENT, option, &found);
        assert_eq!(
            (&unpacked["sha256"], limits_of(&found[0])),
            (&json!(image_sha256), vec![]),
            "{REQUIREMENT}: {option} {limit}, no room for a second copy of the file: {found:?}"
        );
    }
    let found = objects(
        &directory,
        &compiled.image,
        file,
        &["--max-scan-size", &file.len().to_string()],
    );
    assert_eq!(
        (found.len(), limits_of(&found[0])),
        (1, vec!["scan-size"]),
        "{REQUIREMENT}: unpacked, its image past what remains of the scan size: {found:?}"
    );

    let input = directory.join("input");
    write_file(&input, file).unwrap();
    let short = matched_content_ending(
        &compiled.image,
        &input,
        &[&format!("--memory.decoder={}B", file.len() - 1)],
    );
    assert_eq!(
        (&short["limits"], &short["verdict"]),
        (
            &json!(["LargestDecoderHistory"]),
            &json!("NotWhollyScanned")
        ),
        "{REQUIREMENT}: the copy of the file does not fit what remains of the decoder memory"
    );
    let exact = matched_content_ending(
        &compiled.image,
        &input,
        &[&format!("--memory.decoder={}B", file.len())],
    );
    assert_eq!(
        (&exact["limits"], &exact["verdict"]),
        (&json!([]), &json!("StrongIndicator")),
        "{REQUIREMENT}: the copy of the file fits, the unpacked image scanned"
    );
    for (length, limit) in [
        (ONE_GIBIBYTE, "decoder"),
        (ONE_GIBIBYTE + 1, "damaged-structure"),
    ] {
        let found = sparse_objects(&directory, &compiled.image, file, length);
        assert_eq!(
            (found.len(), limits_of(&found[0])),
            (1, vec![limit]),
            "{REQUIREMENT}: a file of {length} bytes, the size limits off: {found:?}"
        );
    }

    let quadratic = yc_packed::sections_over_the_same_bytes(
        QUADRATIC_SECTION_BYTES,
        QUADRATIC_SECTIONS,
        no_operations(),
    );
    let found = objects(
        &directory,
        &compiled.image,
        &quadratic,
        &["--max-scan-time", SCAN_TIME_MILLISECONDS],
    );
    assert_eq!(
        found[0]["limits"],
        json!(["scan-time"]),
        "{REQUIREMENT}: sections over the same bytes past the scan time"
    );
    let (directory, compiled) = databases("yc-past-a-limit-switched-off", Some(YC_UNPACKING_OFF));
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
