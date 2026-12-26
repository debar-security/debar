#![forbid(unsafe_code)]

use acceptance::seven_zip_archive::{Archive, Entry, Folder, Method, seven_zip_archive};
use acceptance::{Outcome, comparison_report_objects, compile, scratch_directory, write_file};
use serde_json::{Value, json};

const FILE_TYPES: &str = "0:0:377abcaf271c:7zip:CL_TYPE_ANY:CL_TYPE_7Z\n";
const BODIES: &str = "Test.Member:0:*:4d454d424552424f4459\n";
const EMPTY_LZMA_FOLDERS: usize = 5_000;
const FILES_NAMED_BY_A_FLAG_ALONE: usize = 1 << 20;
const TWENTY_MILLISECONDS_OF_WORK: &str = "20";

fn limits_within_twenty_milliseconds_of_work(name: &str, archive: &Archive) -> Outcome<Value> {
    let directory = scratch_directory(name)?;
    let databases = directory.join("databases");
    std::fs::create_dir(&databases)?;
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes())?;
    write_file(&databases.join("local.ndb"), BODIES.as_bytes())?;
    let compiled = compile(&databases, &directory, "loose")?;
    let input = directory.join("input");
    write_file(&input, &seven_zip_archive(archive)?.bytes)?;
    let objects = comparison_report_objects(
        &compiled.image,
        &["--max-scan-time", TWENTY_MILLISECONDS_OF_WORK],
        &input,
        &directory,
    )?;
    Ok(objects
        .first()
        .and_then(|object| object.get("limits"))
        .cloned()
        .unwrap_or_default())
}

#[test]
fn a_seven_zip_archive_of_many_empty_lzma_folders_stops_at_the_scan_work_limit() -> Outcome<()> {
    let folders = vec![Folder::of(Method::Lzma); EMPTY_LZMA_FOLDERS];
    let entries = (0..EMPTY_LZMA_FOLDERS)
        .map(|folder| Entry::file(&format!("empty {folder}"), b"", folder))
        .collect();
    let limits = limits_within_twenty_milliseconds_of_work(
        "seven-zip-empty-lzma-folders",
        &Archive::new(&folders, entries),
    )?;

    assert_eq!(
        limits,
        json!(["scan-time"]),
        "{EMPTY_LZMA_FOLDERS} empty LZMA folders within twenty milliseconds of work"
    );
    Ok(())
}

#[test]
fn a_seven_zip_header_of_more_files_than_the_work_allows_stops_at_the_scan_work_limit()
-> Outcome<()> {
    let entries = vec![Entry::directory(""); FILES_NAMED_BY_A_FLAG_ALONE];
    let archive = Archive::new(&[], entries)
        .without_names()
        .with_an_encoded_header(Method::Lzma);

    let limits =
        limits_within_twenty_milliseconds_of_work("seven-zip-files-named-by-a-flag", &archive)?;

    assert_eq!(
        limits,
        json!(["scan-time"]),
        "{FILES_NAMED_BY_A_FLAG_ALONE} folders within twenty milliseconds of work"
    );
    Ok(())
}
