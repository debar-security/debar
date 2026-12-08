#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use acceptance::ole2_document::{Node, ole2_document};
use acceptance::vba_project::{
    CHUNK_BYTES, Module, compressed_of_repeated_chunks, dir_stream, minimal_vba_project_stream,
};
use acceptance::{
    CompiledImage, compile, lowercase_hex, release_binaries, scan_holding_produced_bytes,
    scratch_directory, write_file,
};
use serde_json::Value;

const MEBIBYTE: usize = 1024 * 1024;
const PRODUCED_BYTES: &str = "16MiB";
const PRODUCED_BYTES_HELD: u64 = 16 * 1024 * 1024;
const WORKING_MEMORY_BEYOND_THE_PRODUCED_BYTES: u64 = 4 * 1024 * 1024;
const FIRST_MODULE_BYTES: usize = 7 * MEBIBYTE;
const SECOND_MODULE_BYTES: usize = 9 * MEBIBYTE;
const LINE: &[u8; 64] = b"MsgBox \"Hello World\" ' a line of a module, sixty-four bytes...\r\n";
const LINES_IN_A_CHUNK: usize = 64;
const NORMALISED_LINE: &[u8] = b"msgbox \"hello world\"";
const FILE_TYPES: &str = "\
0:0:d0cf11e0a1b11ae1:OLE2 container:CL_TYPE_ANY:CL_TYPE_MSOLE2
0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ
";
const FILLER_BYTES: usize = 1_200_000;
const MODULE_PAST_THE_FILE_SIZE_BYTES: usize = 3 * MEBIBYTE;
const PRODUCED_BYTES_BESIDE_THE_DOCUMENT: &str = "2MiB";
const FILE_SIZE_UNDER_THE_MODULE: &str = "2MiB";
const SIGNATURE: &str = "Test.ProjectText";

#[test]
fn project_text_from_two_modules_holds_no_more_than_the_produced_bytes() {
    let directory = scratch_directory("vba-project-memory").unwrap();
    let compiled = databases(&directory);
    let project = project_of_two_modules(&directory);
    let unscanned = directory.join("unscanned");
    write_file(&unscanned, b"MARK").unwrap();

    let scanned =
        scan_holding_produced_bytes(&compiled.image, PRODUCED_BYTES, &project, &directory).unwrap();
    let nothing_scanned =
        scan_holding_produced_bytes(&compiled.image, PRODUCED_BYTES, &unscanned, &directory)
            .unwrap();
    let held_for_the_project = scanned
        .peak_heap_bytes
        .saturating_sub(nothing_scanned.peak_heap_bytes);
    println!("peak heap bytes held for the project's text: {held_for_the_project}");

    let report = scanned
        .seen
        .iter()
        .find(|line| line.get("verdict").is_some())
        .unwrap();
    assert!(
        report["reported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|name| *name == format!("{SIGNATURE}.UNOFFICIAL")),
        "the project's text is matched: {report}"
    );
    assert!(
        held_for_the_project <= PRODUCED_BYTES_HELD + WORKING_MEMORY_BEYOND_THE_PRODUCED_BYTES,
        "{held_for_the_project} bytes held, past {PRODUCED_BYTES} of produced bytes and the working memory beside them"
    );
}

#[test]
fn project_text_that_cannot_be_spilled_beside_kept_bytes_is_never_a_clean_result() {
    let directory = scratch_directory("vba-project-cache-without-a-spill").unwrap();
    let compiled = databases(&directory);
    let packed = directory.join("document.gz");
    write_file(&packed, &gzip_of(&document_beside_a_filler(&directory))).unwrap();

    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(&compiled.image)
        .arg(format!(
            "--memory.produced-bytes={PRODUCED_BYTES_BESIDE_THE_DOCUMENT}"
        ))
        .arg(format!("--limits.file-size={FILE_SIZE_UNDER_THE_MODULE}"))
        .arg(format!(
            "--spill.directory={}",
            directory.join("no-such-directory").display()
        ))
        .arg(&packed)
        .output()
        .unwrap();
    let record: Value =
        serde_json::from_slice(output.stdout.split(|byte| *byte == b'\n').next().unwrap()).unwrap();

    let named_a_limit = record["findings"]
        .as_array()
        .is_some_and(|findings| !findings.is_empty());
    assert!(
        record["error"]["kind"] == "spill-write-failed" || named_a_limit,
        "the scan names a limit or says its produced bytes could not be spilled: {record}"
    );
    assert_ne!(record["verdict"], "clean", "{record}");
}

fn gzip_of(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn document_beside_a_filler(directory: &Path) -> Vec<u8> {
    let modules = [Module {
        name: "Module1".to_owned(),
        source: Vec::new(),
    }];
    let document = ole2_document(&[
        Node::stream("Filler", &vec![0u8; FILLER_BYTES]),
        Node::storage(
            "VBA",
            vec![
                Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
                Node::stream(
                    "dir",
                    &acceptance::vba_project::compressed(&dir_stream("VBAProject", &modules)),
                ),
                Node::stream("Module1", &module_of(MODULE_PAST_THE_FILE_SIZE_BYTES)),
            ],
        ),
    ]);
    write_file(&directory.join("document.doc"), &document).unwrap();
    document
}

fn databases(directory: &Path) -> CompiledImage {
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(
        &databases.join("local.ndb"),
        format!("{SIGNATURE}:0:*:{}\n", lowercase_hex(NORMALISED_LINE)).as_bytes(),
    )
    .unwrap();
    compile(&databases, directory, "vba-project-memory").unwrap()
}

fn project_of_two_modules(directory: &Path) -> PathBuf {
    let modules = ["First", "Second"].map(|name| Module {
        name: name.to_owned(),
        source: Vec::new(),
    });
    let document = ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream(
                "dir",
                &acceptance::vba_project::compressed(&dir_stream("VBAProject", &modules)),
            ),
            Node::stream("First", &module_of(FIRST_MODULE_BYTES)),
            Node::stream("Second", &module_of(SECOND_MODULE_BYTES)),
        ],
    )]);
    let path = directory.join("project.doc");
    write_file(&path, &document).unwrap();
    path
}

fn module_of(bytes: usize) -> Vec<u8> {
    compressed_of_repeated_chunks(&LINE.repeat(LINES_IN_A_CHUNK), bytes / CHUNK_BYTES, LINE)
}
