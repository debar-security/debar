#![forbid(unsafe_code)]

use acceptance::seven_zip_archive::{Archive, Entry, Folder, Method, seven_zip_archive};
use acceptance::{Outcome, comparison_report_objects, compile, scratch_directory, write_file};
use serde_json::json;

const FILE_TYPES: &str = "0:0:377abcaf271c:7zip:CL_TYPE_ANY:CL_TYPE_7Z\n";
const BODIES: &str = "Test.Member:0:*:4d454d424552424f4459\n";
const EMPTY_LZMA_FOLDERS: usize = 5_000;
const TWENTY_MILLISECONDS_OF_WORK: &str = "20";

#[test]
fn a_seven_zip_archive_of_many_empty_lzma_folders_stops_at_the_scan_time_limit() -> Outcome<()> {
    let directory = scratch_directory("seven-zip-empty-lzma-folders")?;
    let databases = directory.join("databases");
    std::fs::create_dir(&databases)?;
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes())?;
    write_file(&databases.join("local.ndb"), BODIES.as_bytes())?;
    let compiled = compile(&databases, &directory, "loose")?;
    let folders = vec![Folder::of(Method::Lzma); EMPTY_LZMA_FOLDERS];
    let entries = (0..EMPTY_LZMA_FOLDERS)
        .map(|folder| Entry::file(&format!("empty {folder}"), b"", folder))
        .collect();
    let archive = seven_zip_archive(&Archive::new(&folders, entries))?;
    let input = directory.join("input");
    write_file(&input, &archive.bytes)?;

    let objects = comparison_report_objects(
        &compiled.image,
        &["--max-scan-time", TWENTY_MILLISECONDS_OF_WORK],
        &input,
        &directory,
    )?;

    assert_eq!(
        objects.first().map(|object| &object["limits"]),
        Some(&json!(["scan-time"])),
        "{EMPTY_LZMA_FOLDERS} empty LZMA folders within twenty milliseconds of work"
    );
    Ok(())
}
