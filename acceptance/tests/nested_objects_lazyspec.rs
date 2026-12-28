#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

#[allow(dead_code)]
#[path = "builders/embedded_executables.rs"]
mod embedded_executables;

use acceptance::ole2_document::{Node, ole2_document_in_sectors_of};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, release_binaries,
    scratch_directory, write_file,
};
use embedded_executables::{Case, cases};
use md5::Md5;
use serde_json::Value;
use sha2::Digest as _;
use sha2::Sha256;

const ARCHIVE_MARK: &[u8] = b"ARCHIVEMARK";
const SHORT_ARCHIVE_MARK: &[u8] = b"Q@Q@";
const EMBEDDED_BODY: &[u8] = b"EMBEDDEDBODY";
const RESCAN_BODY: &[u8] = b"RESCANBODY";
const INSIDE_BODY: &[u8] = b"INSIDEBINARYBODY";

const FILE_TYPES: &str = "\
0:0:4d5a:DOS/W32 executable:CL_TYPE_ANY:CL_TYPE_MSEXE
0:0:52617221:RAR:CL_TYPE_ANY:CL_TYPE_RAR
1:*:415243484956454d41524b:RAR-SFX:CL_TYPE_ANY:CL_TYPE_RARSFX
1:*:51405140:RAR-SFX short:CL_TYPE_ANY:CL_TYPE_RARSFX
";
const ZIP_TYPES: &str = "\
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX
";
const BODIES: &str = "Test.Embedded:0:*:454d424544444544424f4459\n";
const LOGICAL: &str = "\
Test.Rescanned;Engine:51-255,Target:0,HandlerType:CL_TYPE_PDF;0;52455343414e424f4459
Test.InsideBinary;Engine:51-255,Target:0,Container:CL_TYPE_BINARY_DATA;0;494e5349444542494e415259424f4459
";

fn databases(
    test: &str,
    extra: &[(&str, String)],
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let mut files = vec![
        ("types.ftm", FILE_TYPES.to_owned()),
        ("local.ndb", BODIES.to_owned()),
        ("local.ldb", LOGICAL.to_owned()),
    ];
    files.extend(extra.iter().cloned());
    for (name, contents) in files {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn binary_with(parts: &[&[u8]]) -> Vec<u8> {
    holding(b"\x00\x00\x00\x00binary", parts)
}

fn text_with(parts: &[&[u8]]) -> Vec<u8> {
    holding(b"plain text", parts)
}

fn holding(start: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut contents = start.to_vec();
    for part in parts {
        contents.extend_from_slice(b" .... ");
        contents.extend_from_slice(part);
    }
    contents.extend_from_slice(b" ....\n");
    contents
}

fn objects(directory: &Path, image: &Path, contents: &[u8]) -> Vec<Value> {
    objects_with(directory, image, &["--every-match"], contents)
}

fn objects_with(directory: &Path, image: &Path, options: &[&str], contents: &[u8]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    comparison_report_objects(image, options, &input, directory).unwrap()
}

fn offset_of(contents: &[u8], mark: &[u8], from: usize) -> usize {
    from + contents[from..]
        .windows(mark.len())
        .position(|window| window == mark)
        .unwrap()
}

fn false_positive(contents: &[u8]) -> String {
    format!(
        "{}:{}:Test.Trusted\n",
        lowercase_hex(&Md5::digest(contents)),
        contents.len()
    )
}

#[test]
fn an_archive_found_inside_another_file_is_scanned_as_an_object_of_its_own() {
    const REQUIREMENT: &str =
        "An Archive Found Inside Another File Is Scanned As An Object Of Its Own";
    let (directory, compiled) = databases("embedded-archive", &[]);
    let contents = binary_with(&[ARCHIVE_MARK, EMBEDDED_BODY]);
    let start = offset_of(&contents, ARCHIVE_MARK, 0);

    let found = objects(&directory, &compiled.image, &contents);

    assert_eq!(found.len(), 2, "{REQUIREMENT}");
    let child = &found[1];
    assert_eq!(child["parent"], found[0]["id"], "{REQUIREMENT}");
    assert_eq!(child["depth"], 1, "{REQUIREMENT}");
    assert_eq!(child["type"], "CL_TYPE_RAR", "{REQUIREMENT}");
    assert_eq!(child["size"], contents.len() - start, "{REQUIREMENT}");
    assert_eq!(
        detections(child),
        ["Test.Embedded.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    let at_the_start = [ARCHIVE_MARK, binary_with(&[]).as_slice()].concat();
    assert_eq!(
        objects(&directory, &compiled.image, &at_the_start).len(),
        1,
        "{REQUIREMENT}: at the start"
    );
    let in_an_archive = [b"Rar!".as_slice(), binary_with(&[ARCHIVE_MARK]).as_slice()].concat();
    let archive = objects(&directory, &compiled.image, &in_an_archive);
    assert_eq!(archive.len(), 1, "{REQUIREMENT}: in an archive");
    assert_eq!(archive[0]["type"], "CL_TYPE_RAR", "{REQUIREMENT}");
    let five = [binary_with(&[]).as_slice(), SHORT_ARCHIVE_MARK, b"."].concat();
    let six = [five.as_slice(), b"."].concat();
    assert_eq!(
        objects(&directory, &compiled.image, &five).len(),
        1,
        "{REQUIREMENT}: five bytes"
    );
    assert_eq!(
        objects(&directory, &compiled.image, &six).len(),
        2,
        "{REQUIREMENT}: six bytes"
    );

    let (directory, compiled) = databases("embedded-zip", &[("zip.ftm", ZIP_TYPES.to_owned())]);
    let local_record = [
        b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x21\x00".as_slice(),
        &[0u8; 4],
        &u32::try_from(EMBEDDED_BODY.len()).unwrap().to_le_bytes(),
        &u32::try_from(EMBEDDED_BODY.len()).unwrap().to_le_bytes(),
        &1u16.to_le_bytes(),
        &0u16.to_le_bytes(),
        b"m",
        EMBEDDED_BODY,
    ]
    .concat();
    let contents = binary_with(&[&local_record, b"bytes after the record"]);
    let start = offset_of(&contents, b"PK\x03\x04", 0);
    let found = objects(&directory, &compiled.image, &contents);
    let zip = &found[1];
    assert_eq!(zip["type"], "CL_TYPE_ZIP", "{REQUIREMENT}: a ZIP");
    assert_eq!(zip["size"], local_record.len(), "{REQUIREMENT}: a ZIP");
    assert!(start + local_record.len() < contents.len(), "{REQUIREMENT}");
}

#[test]
fn an_object_found_inside_another_is_not_searched_for_objects_of_its_own() {
    const REQUIREMENT: &str =
        "An Object Found Inside Another Is Not Searched For Objects Of Its Own";
    let (directory, compiled) = databases("embedded-not-searched", &[]);
    let contents = binary_with(&[ARCHIVE_MARK, ARCHIVE_MARK]);
    let first = offset_of(&contents, ARCHIVE_MARK, 0);
    let second = offset_of(&contents, ARCHIVE_MARK, first + 1);

    let found = objects(&directory, &compiled.image, &contents);

    let children: Vec<(&Value, &Value, &Value)> = found[1..]
        .iter()
        .map(|object| (&object["parent"], &object["depth"], &object["size"]))
        .collect();
    assert_eq!(
        children,
        [
            (
                &found[0]["id"],
                &Value::from(1),
                &Value::from(contents.len() - first)
            ),
            (
                &found[0]["id"],
                &Value::from(1),
                &Value::from(contents.len() - second)
            ),
        ],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_handler_type_scans_the_file_again_as_that_kind() {
    const REQUIREMENT: &str = "A Handler Type Scans The File Again As That Kind";
    let (directory, compiled) = databases("handler-type", &[]);
    let contents = text_with(&[RESCAN_BODY]);

    let found = objects(&directory, &compiled.image, &contents);

    assert_eq!(found.len(), 2, "{REQUIREMENT}");
    let again = &found[1];
    assert_eq!(again["parent"], found[0]["id"], "{REQUIREMENT}");
    assert_eq!(again["depth"], 1, "{REQUIREMENT}");
    assert_eq!(again["type"], "CL_TYPE_PDF", "{REQUIREMENT}");
    assert_eq!(again["sha256"], found[0]["sha256"], "{REQUIREMENT}");
    assert!(detections(&found[0]).is_empty(), "{REQUIREMENT}");
    assert_eq!(
        detections(again),
        ["Test.Rescanned.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    the_handler_type_for_any_kind_has_the_kind_worked_out_again(REQUIREMENT);
}

fn the_handler_type_for_any_kind_has_the_kind_worked_out_again(requirement: &str) {
    const OF_ANY_KIND: &str = "\
Test.Again;Engine:51-255,Target:0,HandlerType:CL_TYPE_ANY;0;52455343414e424f4459
Test.InZipInZip;Engine:51-255,Target:0,Intermediates:CL_TYPE_ZIP>CL_TYPE_ZIP;0;454d424544444544424f4459
";
    let (directory, compiled) = databases(
        "handler-type-any",
        &[
            ("types.ftm", ZIP_TYPES.to_owned()),
            ("local.ldb", OF_ANY_KIND.to_owned()),
        ],
    );
    let archive = zip_archive(&[Member::stored("RESCANBODY", EMBEDDED_BODY)]);

    let found = objects(&directory, &compiled.image, &archive);

    let again = found
        .iter()
        .find(|object| object["depth"] == 1 && object["sha256"] == found[0]["sha256"])
        .unwrap();
    assert_eq!(again["type"], "CL_TYPE_ZIP", "{requirement}: {found:?}");
    assert_eq!(
        detections(again),
        ["Test.Embedded.UNOFFICIAL", "Test.Again.UNOFFICIAL"],
        "{requirement}"
    );
    let member = found
        .iter()
        .find(|object| object["parent"] == again["id"])
        .unwrap();
    assert!(
        detections(member)
            .iter()
            .any(|name| *name == "Test.InZipInZip.UNOFFICIAL"),
        "{requirement}: {found:?}"
    );
}

#[test]
fn a_raw_only_scan_finds_no_object_inside_another_yet_a_handler_type_still_scans_the_file_again() {
    const REQUIREMENT: &str = "A Raw-Only Scan Finds No Object Inside Another, Yet A Handler Type Still Scans The File Again";
    let pdf_only = format!("Test.PdfOnly:10:*:{}\n", lowercase_hex(RESCAN_BODY));
    let (directory, compiled) = databases("raw-only-objects", &[("pdf.ndb", pdf_only)]);
    let raw_only = ["--every-match", "--raw-only"];
    let embedded = binary_with(&[ARCHIVE_MARK, EMBEDDED_BODY]);
    let rescanned = text_with(&[RESCAN_BODY]);

    let found = objects_with(&directory, &compiled.image, &raw_only, &embedded);
    let again = objects_with(&directory, &compiled.image, &raw_only, &rescanned);
    let again_in_full = objects(&directory, &compiled.image, &rescanned);

    assert_eq!(found.len(), 1, "{REQUIREMENT}");
    assert_eq!(
        detections(&found[0]),
        ["Test.Embedded.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(again.len(), 2, "{REQUIREMENT}: handler type");
    assert_eq!(again[1]["type"], "CL_TYPE_PDF", "{REQUIREMENT}");
    assert_eq!(
        detections(&again[1]),
        ["Test.Rescanned.UNOFFICIAL"],
        "{REQUIREMENT}: raw-only again"
    );
    assert_eq!(
        detections(&again_in_full[1]),
        ["Test.PdfOnly.UNOFFICIAL", "Test.Rescanned.UNOFFICIAL"],
        "{REQUIREMENT}: in a full scan"
    );
}

#[test]
fn a_container_condition_is_tested_against_the_object_holding_it() {
    const REQUIREMENT: &str = "A Container Condition Is Tested Against The Object Holding It";
    let (directory, compiled) = databases("container-condition", &[]);
    let contents = binary_with(&[ARCHIVE_MARK, INSIDE_BODY]);

    let found = objects(&directory, &compiled.image, &contents);

    assert!(detections(&found[0]).is_empty(), "{REQUIREMENT}");
    assert_eq!(
        detections(&found[1]),
        ["Test.InsideBinary.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn an_intermediates_condition_is_tested_against_the_kinds_holding_the_object() {
    const REQUIREMENT: &str =
        "An Intermediates Condition Is Tested Against The Kinds Holding The Object";
    const PAGE: &[u8] = b"<html><body>some InnerText here</body></html>";
    const INTERMEDIATES: [&str; 8] = [
        "ANY",
        "ZIP",
        "HTML",
        "ZIP>ANY",
        "ANY>ZIP",
        "ZIP>ZIP",
        "ANY>ANY",
        "ANY>ANY>ZIP",
    ];
    let conditions = INTERMEDIATES
        .map(|kinds| {
            let kinds = kinds.split('>').map(|kind| format!("CL_TYPE_{kind}"));
            let listed = kinds.collect::<Vec<_>>().join(">");
            format!(
                "{listed};Engine:51-255,Intermediates:{listed},Target:0;0;{}::i\n",
                lowercase_hex(b"innertext")
            )
        })
        .concat();
    let types = format!(
        "{ZIP_TYPES}0:0:{}:HTML data:CL_TYPE_ANY:CL_TYPE_HTML\n",
        lowercase_hex(b"<html>")
    );
    let (directory, compiled) = databases(
        "intermediates-condition",
        &[("local.ldb", conditions), ("types.ftm", types)],
    );
    let binary = binary_with(&[b"InnerText"]);
    let text = text_with(&[b"InnerText"]);
    let deflated = |contents: &[u8]| zip_archive(&[Member::deflated("inside", contents)]);
    let reported = |contents: &[u8]| {
        let found = objects(&directory, &compiled.image, contents);
        let mut kinds = found
            .iter()
            .flat_map(detections)
            .map(|name| name.trim_end_matches(".UNOFFICIAL").replace("CL_TYPE_", ""))
            .collect::<Vec<_>>();
        kinds.sort_unstable();
        kinds.dedup();
        kinds
    };

    assert!(reported(&binary).is_empty(), "{REQUIREMENT}: a file");
    assert_eq!(reported(PAGE), ["ANY"], "{REQUIREMENT}: a page's views");
    assert_eq!(reported(&text), ["ANY"], "{REQUIREMENT}: normalised text");
    assert_eq!(
        reported(&deflated(&binary)),
        ["ANY", "ZIP"],
        "{REQUIREMENT}: a file in a ZIP"
    );
    assert_eq!(
        reported(&deflated(PAGE)),
        ["ANY", "ANY>ANY", "ANY>ZIP", "ZIP", "ZIP>ANY"],
        "{REQUIREMENT}: the views of a page in a ZIP"
    );
}

#[test]
fn a_false_positive_hash_of_an_object_inside_another_trusts_only_that_object() {
    const REQUIREMENT: &str =
        "A False-Positive Hash Of An Object Inside Another Trusts Only That Object";
    let contents = text_with(&[ARCHIVE_MARK, EMBEDDED_BODY]);
    let start = offset_of(&contents, ARCHIVE_MARK, 0);
    let (inner_directory, inner) = databases(
        "false-positive-inner",
        &[("local.fp", false_positive(&contents[start..]))],
    );
    let (outer_directory, outer) = databases(
        "false-positive-outer",
        &[("local.fp", false_positive(&contents))],
    );

    let inner_trusted = objects(&inner_directory, &inner.image, &contents);
    let outer_trusted = objects(&outer_directory, &outer.image, &contents);

    assert_eq!(
        detections(&inner_trusted[0]),
        ["Test.Embedded.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert!(detections(&inner_trusted[1]).is_empty(), "{REQUIREMENT}");
    assert_eq!(
        inner_trusted[0]["verdict"], "strong_indicator",
        "{REQUIREMENT}"
    );
    assert!(
        outer_trusted
            .iter()
            .all(|object| detections(object).is_empty()),
        "{REQUIREMENT}"
    );
    assert_eq!(outer_trusted[0]["verdict"], "trusted", "{REQUIREMENT}");
}

const EXECUTABLE_TYPES: &str = "\
0:0:4d5a:MS-EXE/DLL:CL_TYPE_ANY:CL_TYPE_MSEXE
0:0:d0cf11e0a1b11ae1:OLE2 container:CL_TYPE_ANY:CL_TYPE_MSOLE2
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
1:*:4d5a{60-300}50450000:PE:CL_TYPE_ANY:CL_TYPE_MSEXE
1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX
";

struct FoundExecutable {
    parent_type: String,
    parent_depth: u64,
    offset: u64,
    size: u64,
    detections: Vec<String>,
}

fn generated(name: &str) -> Case {
    cases().into_iter().find(|case| case.name == name).unwrap()
}

fn executable_databases(test: &str, case: &Case) -> (acceptance::ScratchDirectory, CompiledImage) {
    let mut extra = vec![("types.ftm", EXECUTABLE_TYPES.to_owned())];
    extra.extend(case.databases.iter().cloned());
    databases(test, &extra)
}

fn executables_found(case: &Case) -> Vec<FoundExecutable> {
    let (directory, compiled) = executable_databases(&format!("executables-{}", case.name), case);
    let input = directory.join("input");
    write_file(&input, &case.sample).unwrap();
    let found =
        comparison_report_objects(&compiled.image, case.options, &input, &directory).unwrap();
    let inner: Vec<String> = case
        .inner
        .iter()
        .map(|bytes| lowercase_hex(&Sha256::digest(bytes)))
        .collect();
    found
        .iter()
        .filter(|object| object["type"] == "CL_TYPE_MSEXE" && !object["parent"].is_null())
        .filter(|object| !inner.contains(&object["sha256"].as_str().unwrap().to_owned()))
        .map(|object| {
            let parent = found
                .iter()
                .find(|candidate| candidate["id"] == object["parent"])
                .unwrap();
            let parent_size = parent["size"].as_u64().unwrap();
            let size = object["size"].as_u64().unwrap();
            assert_eq!(object["depth"], parent["depth"].as_u64().unwrap() + 1);
            FoundExecutable {
                parent_type: parent["type"].as_str().unwrap().to_owned(),
                parent_depth: parent["depth"].as_u64().unwrap(),
                offset: parent_size - size,
                size,
                detections: detections(object),
            }
        })
        .collect()
}

fn offsets_found(name: &str) -> Vec<u64> {
    executables_found(&generated(name))
        .iter()
        .map(|found| found.offset)
        .collect()
}

fn candidates_are_counted_with_every_recorded_find(requirement: &str) {
    assert_eq!(
        offsets_found("e11_max_files_two"),
        [1024],
        "{requirement}: at most limits.objects candidates in an executable"
    );
    assert_eq!(
        offsets_found("x01_zip_mark_then_pe"),
        [1280],
        "{requirement}: a recorded find of another kind counts too"
    );
    assert!(
        offsets_found("x02_zip_marks_two_then_pe").is_empty(),
        "{requirement}: recorded finds of any kind fill limits.objects"
    );
    let mixed_in_ole2: Vec<u64> = executables_found(&generated("x03_ole2_zips_then_pes"))
        .iter()
        .filter(|found| found.parent_type == "CL_TYPE_MSOLE2")
        .map(|found| found.offset)
        .collect();
    assert_eq!(
        mixed_in_ole2,
        [1024, 3584],
        "{requirement}: recorded ZIP marks fill the 10 of an OLE2 file"
    );
    let in_ole2: Vec<u64> = executables_found(&generated("e08b_ole2_eleven"))
        .iter()
        .filter(|found| found.parent_type == "CL_TYPE_MSOLE2")
        .map(|found| found.offset)
        .collect();
    assert_eq!(
        in_ole2,
        (2..=12)
            .filter(|index| *index != 3)
            .map(|index| index * 512)
            .collect::<Vec<u64>>(),
        "{requirement}: at most 10 candidates in an OLE2 file"
    );
}

#[test]
fn a_windows_executable_found_inside_another_file_is_scanned_as_an_object_of_its_own() {
    const REQUIREMENT: &str =
        "A Windows Executable Found Inside Another File Is Scanned As An Object Of Its Own";

    let after_an_executable = executables_found(&generated("e01_pe_after_pe"));
    assert_eq!(after_an_executable.len(), 1, "{REQUIREMENT}");
    let child = &after_an_executable[0];
    assert_eq!(
        (child.parent_depth, child.offset, child.size),
        (0, 1024, 1024),
        "{REQUIREMENT}: from its start to the end of the file holding it"
    );
    assert_eq!(
        offsets_found("e15_mz_only_host"),
        [1024],
        "{REQUIREMENT}: in a file that only starts MZ"
    );
    assert_eq!(
        offsets_found("e05_overlapping"),
        [1024, 1040],
        "{REQUIREMENT}: every MZ start the mark holds"
    );
    assert_eq!(
        offsets_found("e06a_ring_eight"),
        [1024, 1216],
        "{REQUIREMENT}: up to nine, in the order held"
    );
    assert_eq!(
        offsets_found("e06b_ring_wrapped"),
        [1024],
        "{REQUIREMENT}: taken only after every candidate before it"
    );
    for name in [
        "e03_lfanew_zero",
        "e03b_no_sections",
        "e04_truncated_ep_in_section",
    ] {
        assert!(
            offsets_found(name).is_empty(),
            "{REQUIREMENT}: {name} has no executable's headers"
        );
    }
    assert_eq!(
        offsets_found("e05b_stray_mz_before"),
        [1024],
        "{REQUIREMENT}: the candidates after one that fails still are objects"
    );
    candidates_are_counted_with_every_recorded_find(REQUIREMENT);
    assert!(
        offsets_found("e14_binary_host").is_empty(),
        "{REQUIREMENT}: binary data is not searched"
    );
    let in_a_zip = executables_found(&generated("e07_zip_member"));
    assert!(
        in_a_zip
            .iter()
            .all(|found| found.parent_type == "CL_TYPE_MSEXE" && found.parent_depth == 1),
        "{REQUIREMENT}: a ZIP is not searched, its member is"
    );
    assert_eq!(in_a_zip.len(), 1, "{REQUIREMENT}");
    let two = executables_found(&generated("e02_two_pes"));
    assert!(
        two.iter().all(|found| found.parent_depth == 0),
        "{REQUIREMENT}: an object found this way is not searched"
    );
    assert_eq!(two.len(), 2, "{REQUIREMENT}");
    let section_hashed = executables_found(&generated("m13c"));
    assert_eq!(
        section_hashed
            .iter()
            .map(|found| found.detections.clone())
            .collect::<Vec<_>>(),
        [vec!["M13_S0.UNOFFICIAL".to_owned()]],
        "{REQUIREMENT}: its section hashes are reported on it"
    );
}

fn native_scan(image: &Path, settings: &[&str], input: &Path) -> String {
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .args(settings)
        .arg(input)
        .output()
        .unwrap();
    String::from_utf8(output.stdout).unwrap()
}

fn scanned_under_half_a_kibibyte(name: &str) -> String {
    let case = generated(name);
    let window = &case.sample[1024..];
    let hashed = format!(
        "{}:{}:Test.Window\n",
        lowercase_hex(&Sha256::digest(window)),
        window.len()
    );
    let (directory, compiled) = databases(
        &format!("largest-executable-{name}"),
        &[
            ("types.ftm", EXECUTABLE_TYPES.to_owned()),
            ("windows.hsb", hashed),
        ],
    );
    let input = directory.join("input");
    write_file(&input, &case.sample).unwrap();
    native_scan(
        &compiled.image,
        &[
            "--matching.every-match=true",
            "--limits.embedded-executable-size=512B",
        ],
        &input,
    )
}

fn with_a_section_of(executable: &[u8], raw_bytes: u32) -> Vec<u8> {
    const LAST_FIELD_OF_THE_DOS_HEADER: usize = 0x3c;
    const OPTIONAL_HEADER_BYTES_AT: usize = 20;
    const OPTIONAL_HEADER_AT: usize = 24;
    const RAW_BYTES_AT: usize = 16;
    let mut executable = executable.to_vec();
    let number = |at: usize, bytes: usize| {
        executable[at..at + bytes]
            .iter()
            .rev()
            .fold(0, |number, byte| (number << 8) | usize::from(*byte))
    };
    let new_header = number(LAST_FIELD_OF_THE_DOS_HEADER, 4);
    let section =
        new_header + OPTIONAL_HEADER_AT + number(new_header + OPTIONAL_HEADER_BYTES_AT, 2);
    executable[section + RAW_BYTES_AT..section + RAW_BYTES_AT + 4]
        .copy_from_slice(&raw_bytes.to_le_bytes());
    executable
}

fn an_installer_names_the_limit(before: &[u8], executable: &[u8]) -> bool {
    let (directory, compiled) = databases(
        "largest-executable-in-an-installer",
        &[("types.ftm", EXECUTABLE_TYPES.to_owned())],
    );
    let mut stream = [before, executable].concat();
    stream.resize(8 << 10, 0);
    let (document, _) = ole2_document_in_sectors_of(
        512,
        &[
            Node::stream("first.exe", &stream),
            Node::stream("second.exe", &stream),
        ],
    );
    let input = directory.join("installer");
    write_file(&input, &document).unwrap();
    native_scan(
        &compiled.image,
        &["--limits.embedded-executable-size=10KiB"],
        &input,
    )
    .contains("embedded-executable-size")
}

#[test]
fn limits_embedded_executable_size_bounds_the_executables_found_inside_another_file() {
    const REQUIREMENT: &str =
        "limits.embedded-executable-size Bounds The Executables Found Inside Another File";
    let case = generated("e02_two_pes");
    let windows = [1024usize, 2048]
        .iter()
        .fold(String::new(), |mut lines, offset| {
            let window = &case.sample[*offset..];
            let _ = writeln!(
                lines,
                "{}:{}:Test.Window{offset}",
                lowercase_hex(&Sha256::digest(window)),
                window.len()
            );
            lines
        });
    let (directory, compiled) = databases(
        "largest-executable-inside",
        &[
            ("types.ftm", EXECUTABLE_TYPES.to_owned()),
            ("windows.hsb", windows),
        ],
    );
    let input = directory.join("input");
    write_file(&input, &case.sample).unwrap();
    let every = "--matching.every-match=true";

    let by_default = native_scan(&compiled.image, &[every], &input);
    let at_one_kibibyte = native_scan(
        &compiled.image,
        &[every, "--limits.embedded-executable-size=1KiB"],
        &input,
    );

    assert!(
        by_default.contains("Test.Window1024") && by_default.contains("Test.Window2048"),
        "{REQUIREMENT}: by default both are objects: {by_default}"
    );
    assert!(
        !by_default.contains("embedded-executable-size"),
        "{REQUIREMENT}: {by_default}"
    );
    assert!(
        !at_one_kibibyte.contains("Test.Window1024"),
        "{REQUIREMENT}: more bytes to the end than the setting allows: {at_one_kibibyte}"
    );
    assert!(
        at_one_kibibyte.contains("Test.Window2048"),
        "{REQUIREMENT}: exactly as many is an object: {at_one_kibibyte}"
    );
    assert!(
        at_one_kibibyte.contains("embedded-executable-size"),
        "{REQUIREMENT}: the limit is named: {at_one_kibibyte}"
    );
    let executable = &case.sample[1024..2048];
    assert!(
        !an_installer_names_the_limit(b"", executable),
        "{REQUIREMENT}: each stream was scanned as the executable it is"
    );
    assert!(
        an_installer_names_the_limit(b"other bytes", executable),
        "{REQUIREMENT}: no stream begins where the executable does"
    );
    assert!(
        an_installer_names_the_limit(b"", &with_a_section_of(executable, 9 << 10)),
        "{REQUIREMENT}: the executable goes on past the end of its stream"
    );
    let invalid_headers = scanned_under_half_a_kibibyte("e03_lfanew_zero");
    assert!(
        !invalid_headers.contains("Test.Window")
            && !invalid_headers.contains("embedded-executable-size"),
        "{REQUIREMENT}: a candidate whose headers do not give the offset facts of a Windows executable names no limit, whatever its size: {invalid_headers}"
    );
    let valid_headers = scanned_under_half_a_kibibyte("e01_pe_after_pe");
    assert!(
        !valid_headers.contains("Test.Window")
            && valid_headers.contains("embedded-executable-size"),
        "{REQUIREMENT}: a Windows executable with more bytes than the setting is not an object, and the limit is named: {valid_headers}"
    );
    assert_eq!(
        debar::settings_table()
            .iter()
            .find(|setting| setting.setting == "embedded-executable-size")
            .map(|setting| format!("{:?}", setting.kind)),
        Some(format!(
            "{:?}",
            debar::Kind::Size {
                default: debar::Amount::Bounded(40 << 20)
            }
        )),
        "{REQUIREMENT}: the default is 40 MiB"
    );
}

#[test]
fn two_letters_with_no_program_where_they_point_are_no_object_past_the_recorded_count() {
    const REQUIREMENT: &str =
        "Two Letters With No Program Where They Point Are No Object Past The Recorded Count";
    const STREAM_BYTES: usize = 8 << 10;
    let (directory, compiled) = databases(
        "letters-before-programs-in-an-installer",
        &[("types.ftm", EXECUTABLE_TYPES.to_owned())],
    );
    let case = generated("e02_two_pes");
    let mut stream = case.sample[1024..2048].to_vec();
    stream.resize(STREAM_BYTES, 0);
    stream[STREAM_BYTES - 40..STREAM_BYTES - 38].copy_from_slice(b"MZ");
    let names: Vec<String> = (0..12).map(|number| format!("{number}.exe")).collect();
    let nodes: Vec<Node> = names
        .iter()
        .map(|name| Node::stream(name, &stream))
        .collect();
    let (document, _) = ole2_document_in_sectors_of(512, &nodes);
    let input = directory.join("installer");
    for (behind_the_streams, is_named) in [(&[][..], false), (&stream, true)] {
        write_file(&input, &[&document, behind_the_streams].concat()).unwrap();
        assert_eq!(
            native_scan(&compiled.image, &[], &input)
                .contains("object-found-past-the-recorded-count"),
            is_named,
            "{REQUIREMENT}: {} bytes behind the streams",
            behind_the_streams.len()
        );
    }
}
