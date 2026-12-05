#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic)]

use acceptance::cabinet::{BLOCK_BYTES, Compression, File, Folder, cabinet};
use acceptance::produced_bytes::{NONE_HELD, UNBOUNDED, first_difference, seen_by_signatures};
use acceptance::{compile, scratch_directory, write_file};

const FILE_TYPES: &str = "\
0:0:4d53434600000000:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB
";
const NO_MATCH: &str = "Test.Absent:0:*:6e6f2066696c6520686f6c647320746869732074657874\n";
const FILES_IN_THE_CABINET: usize = 4;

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
