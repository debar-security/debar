#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use acceptance::bzip2_files::bzip2_file;
use acceptance::largest_file::EXPRESSIONS_TO_THE_END;
use acceptance::scan_speed::BZIP2_SLICE_DECODED_PAST_THE_HELD_ROOM;
use acceptance::tar_archive::{Entry, tar_archive};
use acceptance::{
    comparison_report_objects, compile, lowercase_hex, peak_heap_bytes_to_scan, release_binaries,
    scratch_directory, write_file,
};
use sha2::{Digest as _, Sha256};
use std::process::Command;

const FILE_TYPES: &str = "0:0:425a68:BZip:CL_TYPE_ANY:CL_TYPE_BZ\n";
const BODIES: &str = "Test.Unused:0:*:4e45564552464f554e44\n";
const ARCHIVE_FILE_TYPES: &str = "\
0:0:425a68:BZip:CL_TYPE_ANY:CL_TYPE_BZ
0:257:7573746172:TAR-POSIX:CL_TYPE_ANY:CL_TYPE_POSIX_TAR
";
const MIB: usize = 1 << 20;
const SCAN_MEMORY_BUDGET_BYTES: u64 = 32 * 1024 * 1024;
const HELD_ROOM_SETTING: &str = "memory.produced-bytes = ";
const SIZE_UNITS: [(&str, usize); 5] = [
    ("TiB", 1 << 40),
    ("GiB", 1 << 30),
    ("MiB", 1 << 20),
    ("KiB", 1 << 10),
    ("B", 1),
];

fn contents_of_several_blocks() -> Vec<u8> {
    let mut contents = Vec::new();
    for line in 0..20_000u32 {
        contents.extend_from_slice(format!("line {line} of plain words\n").as_bytes());
        contents.extend(std::iter::repeat_n(
            b' ',
            usize::try_from(line % 300).unwrap(),
        ));
        contents.push(u8::try_from(line % 256).unwrap());
    }
    contents
}

#[test]
fn a_written_bzip2_file_decodes_to_the_contents_it_was_written_from() {
    let directory = scratch_directory("bzip2-files").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), BODIES.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    let contents = contents_of_several_blocks();
    let input = directory.join("input");
    write_file(&input, &bzip2_file(&contents)).unwrap();

    let found = comparison_report_objects(&compiled.image, &[], &input, &directory).unwrap();

    assert_eq!(found[0]["type"], "CL_TYPE_BZ");
    let child = found
        .iter()
        .find(|object| object["parent"] == found[0]["id"])
        .unwrap();
    assert_eq!(child["size"], contents.len());
    assert_eq!(
        child["sha256"],
        lowercase_hex(&Sha256::digest(&contents)).as_str()
    );
}

fn most_produced_bytes_held() -> usize {
    let listed = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("settings")
        .output()
        .unwrap();
    assert!(listed.status.success());
    let listing = String::from_utf8(listed.stdout).unwrap();
    let held_room = listing
        .lines()
        .find_map(|line| line.strip_prefix(HELD_ROOM_SETTING))
        .and_then(|rest| rest.split('"').nth(1))
        .unwrap();
    let (unit, size_of_unit) = SIZE_UNITS
        .into_iter()
        .find(|(unit, _)| held_room.ends_with(unit))
        .unwrap();
    held_room
        .strip_suffix(unit)
        .unwrap()
        .parse::<usize>()
        .unwrap()
        * size_of_unit
}

#[test]
fn the_scan_speed_bzip2_slice_holds_a_file_decoding_past_the_room_a_scan_holds_for_produced_bytes()
{
    let held_room = most_produced_bytes_held();

    assert!(
        BZIP2_SLICE_DECODED_PAST_THE_HELD_ROOM > held_room,
        "{BZIP2_SLICE_DECODED_PAST_THE_HELD_ROOM} decoded bytes against a held room of {held_room}"
    );
}

fn marked_text(length: usize, line: &[u8]) -> Vec<u8> {
    let mut text = b"MARK ".to_vec();
    let body_end = length - 12;
    let mut number = 0u32;
    while text.len() < body_end {
        text.extend_from_slice(format!("{number} ").as_bytes());
        text.extend_from_slice(line);
        number += 1;
    }
    text.truncate(body_end);
    text.extend_from_slice(b"LAST1234BYTE");
    text
}

#[test]
fn scanning_a_bzip2_archive_decoding_past_the_held_room_with_a_member_nearly_filling_it_holds_at_most_32_mib()
 {
    let directory = scratch_directory("bzip2-held-member-memory").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), ARCHIVE_FILE_TYPES.as_bytes()).unwrap();
    write_file(
        &databases.join("local.ldb"),
        EXPRESSIONS_TO_THE_END.as_bytes(),
    )
    .unwrap();
    let compiled = compile(&databases, &directory, "expressions-to-the-end").unwrap();
    let archive = tar_archive(&[
        Entry::file(
            "nearly-the-held-room",
            &marked_text(15 * MIB, b"a member line, var abc=abc; words\n"),
        ),
        Entry::file(
            "past-the-held-room",
            &marked_text(2 * MIB, b"filler words\n"),
        ),
    ]);
    let input = directory.join("archive.tar.bz2");
    write_file(&input, &bzip2_file(&archive)).unwrap();
    let unscanned = directory.join("unscanned");
    write_file(&unscanned, b"MARK").unwrap();

    let scanning = peak_heap_bytes_to_scan(&compiled.image, &input, &directory).unwrap();
    let not_scanning = peak_heap_bytes_to_scan(&compiled.image, &unscanned, &directory).unwrap();
    let held_for_the_scan = scanning.saturating_sub(not_scanning);

    println!("peak heap bytes held for the scan: {held_for_the_scan}");
    assert!(
        held_for_the_scan <= SCAN_MEMORY_BUDGET_BYTES,
        "{held_for_the_scan} bytes"
    );
}
