#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};

use acceptance::ole2_document::{Node, ole2_document};
use acceptance::vba_project::{
    CHUNK_BYTES, Module, compressed_of_repeated_chunks, dir_stream, minimal_vba_project_stream,
};
use acceptance::{
    CompiledImage, compile, lowercase_hex, scan_holding_produced_bytes, scratch_directory,
    write_file,
};

const MEBIBYTE: usize = 1024 * 1024;
const PRODUCED_BYTES: &str = "16MiB";
const PRODUCED_BYTES_HELD: u64 = 16 * 1024 * 1024;
const WORKING_MEMORY_BEYOND_THE_PRODUCED_BYTES: u64 = 4 * 1024 * 1024;
const CACHED_MODULE_BYTES: usize = 7 * MEBIBYTE;
const UNCACHED_MODULE_BYTES: usize = 9 * MEBIBYTE;
const LINE: &[u8; 64] = b"MsgBox \"Hello World\" ' a line of a module, sixty-four bytes...\r\n";
const LINES_IN_A_CHUNK: usize = 64;
const NORMALISED_LINE: &[u8] = b"msgbox \"hello world\"";
const FILE_TYPES: &str = "0:0:d0cf11e0a1b11ae1:OLE2 container:CL_TYPE_ANY:CL_TYPE_MSOLE2\n";
const SIGNATURE: &str = "Test.ProjectText";

#[test]
fn project_text_from_a_cached_and_an_uncached_module_holds_the_cache_among_the_produced_bytes() {
    let directory = scratch_directory("vba-project-memory").unwrap();
    let compiled = databases(&directory);
    let project = project_of_a_cached_and_an_uncached_module(&directory);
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

fn project_of_a_cached_and_an_uncached_module(directory: &Path) -> PathBuf {
    let modules = ["Cached", "Uncached"].map(|name| Module {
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
            Node::stream("Cached", &module_of(CACHED_MODULE_BYTES)),
            Node::stream("Uncached", &module_of(UNCACHED_MODULE_BYTES)),
        ],
    )]);
    let path = directory.join("project.doc");
    write_file(&path, &document).unwrap();
    path
}

fn module_of(bytes: usize) -> Vec<u8> {
    compressed_of_repeated_chunks(&LINE.repeat(LINES_IN_A_CHUNK), bytes / CHUNK_BYTES, LINE)
}
