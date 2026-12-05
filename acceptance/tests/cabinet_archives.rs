#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic)]

use acceptance::cabinet::{BLOCK_BYTES, Compression, File, Folder, cabinet};
use acceptance::produced_bytes::{NONE_HELD, UNBOUNDED, first_difference, seen_by_signatures};
use acceptance::{comparison_report_objects, compile, scratch_directory, write_file};
use serde_json::Value;

const FILE_TYPES: &str = "\
0:0:4d53434600000000:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB
";
const NO_MATCH: &str = "Test.Absent:0:*:6e6f2066696c6520686f6c647320746869732074657874\n";
const FILES_IN_THE_CABINET: usize = 4;
const FILE_TYPES_WITH_EMBEDDED_CABINETS: &str = "\
0:0:4d53434600000000:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB
1:*:4d53434600000000:CAB-SFX:CL_TYPE_ANY:CL_TYPE_CABSFX
";

fn text(tag: &str, lines: usize) -> Vec<u8> {
    (0..lines)
        .flat_map(|line| format!("line {line} of {tag}, words and words\n").into_bytes())
        .collect()
}

#[test]
fn cabinet_files_read_again_from_their_folders_are_seen_as_when_held() {
    let directory = scratch_directory("cab-read-again").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), NO_MATCH.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    let stored = text("a stored file over several blocks", 3_000);
    let compressed = text("a compressed file over several blocks", 3_000);
    let after = text("a compressed file after another", 3_000);
    assert!(stored.len() > 2 * BLOCK_BYTES && compressed.len() > 2 * BLOCK_BYTES);
    let archive = cabinet(&[
        Folder::of(
            Compression::Stored,
            vec![
                File::new("lead.txt", &text("a stored file before it", 10)),
                File::new("stored.txt", &stored),
            ],
        ),
        Folder::of(
            Compression::Mszip,
            vec![
                File::new("compressed.txt", &compressed),
                File::new("after.txt", &after),
            ],
        ),
    ])
    .unwrap();
    let input = directory.join("input.cab");
    write_file(&input, &archive).unwrap();

    let unbounded = seen_by_signatures(&compiled.image, &input, UNBOUNDED).unwrap();
    let none_held = seen_by_signatures(&compiled.image, &input, NONE_HELD).unwrap();

    let files_matched: std::collections::BTreeSet<String> = none_held
        .iter()
        .filter(|line| line["sight"] == "matched" && line["depth"] == 1)
        .map(|line| line["object"].to_string())
        .collect();
    assert_eq!(
        files_matched.len(),
        FILES_IN_THE_CABINET,
        "each of the cabinet's four files reaches matching: {none_held:?}"
    );
    if let Some(difference) = first_difference(&unbounded, &none_held) {
        panic!("{difference}");
    }
}

fn host_bytes(length: u32) -> Vec<u8> {
    (0..length)
        .map(|at| u8::try_from(at.wrapping_mul(7).wrapping_add(3) % 251).unwrap())
        .collect()
}

fn children<'f>(found: &'f [Value], parent: &Value) -> Vec<&'f Value> {
    found
        .iter()
        .filter(|object| object["parent"] == parent["id"])
        .collect()
}

#[test]
fn a_cabinet_found_after_a_host_counts_as_one_file_against_the_file_limit() {
    let directory = scratch_directory("cab-embedded-file-count").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(
        &databases.join("types.ftm"),
        FILE_TYPES_WITH_EMBEDDED_CABINETS.as_bytes(),
    )
    .unwrap();
    write_file(&databases.join("local.ndb"), NO_MATCH.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    let archive = cabinet(&[Folder::of(
        Compression::Stored,
        vec![File::new(
            "a.txt",
            &text("a file of an embedded cabinet", 20),
        )],
    )])
    .unwrap();
    let input = directory.join("input");
    write_file(
        &input,
        &[host_bytes(4096), archive.clone(), host_bytes(3000)].concat(),
    )
    .unwrap();

    for (most_files, cabinets, their_files) in [("1", 0, 0), ("2", 1, 0), ("3", 1, 1)] {
        let found = comparison_report_objects(
            &compiled.image,
            &["--every-match", "--max-files", most_files],
            &input,
            &directory,
        )
        .unwrap();
        let embedded = children(&found, &found[0]);
        assert_eq!(
            embedded.len(),
            cabinets,
            "with {most_files} files allowed, the cabinet after the host: {found:?}"
        );
        assert!(
            embedded
                .iter()
                .all(|object| object["type"] == "CL_TYPE_MSCAB" && object["size"] == archive.len()),
            "{found:?}"
        );
        let files: usize = embedded
            .iter()
            .map(|cabinet| children(&found, cabinet).len())
            .sum();
        assert_eq!(
            files, their_files,
            "with {most_files} files allowed, the cabinet's file: {found:?}"
        );
    }
}
