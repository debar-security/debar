#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic)]

use acceptance::cabinet::{BLOCK_BYTES, Compression, File, Folder, cabinet};
use acceptance::lzx_compression::{LzxBlocks, LzxSettings, lzx_coded};
use acceptance::produced_bytes::{
    NONE_HELD, UNBOUNDED, first_difference, seen_by_signatures, seen_by_signatures_with,
};
use acceptance::{comparison_report_objects, compile, scratch_directory, write_file};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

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

fn lzx_databases(test: &str) -> (std::path::PathBuf, acceptance::CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), NO_MATCH.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn files_of(
    directory: &std::path::Path,
    compiled: &acceptance::CompiledImage,
    archive: &[u8],
    options: &[&str],
) -> Vec<Value> {
    let input = directory.join("input.cab");
    write_file(&input, archive).unwrap();
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(&compiled.image, &all, &input, directory).unwrap()
}

fn sha256(bytes: &[u8]) -> String {
    acceptance::lowercase_hex(&Sha256::digest(bytes))
}

fn member_hashes(found: &[Value]) -> Vec<String> {
    found
        .iter()
        .filter(|object| object["depth"] == 1)
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect()
}

fn records_and_phrases(length: usize) -> Vec<u8> {
    const PHRASES: [&[u8]; 3] = [
        b"the first phrase of the records",
        b"a second, different phrase",
        b"and a third that comes back",
    ];
    let mut contents = Vec::with_capacity(length);
    let mut state = 17u32;
    let mut record = 0u32;
    while contents.len() < length {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let chosen = usize::try_from(state >> 16)
            .unwrap()
            .checked_rem(PHRASES.len())
            .unwrap();
        contents.extend_from_slice(PHRASES.get(chosen).unwrap());
        contents.extend_from_slice(&record.to_le_bytes());
        contents.extend_from_slice(&[0x55, 0x8b, 0xec, 0x83, 0xe4, 0xf8]);
        contents.push(u8::try_from(state >> 24).unwrap());
        record = record.wrapping_add(1);
    }
    contents.truncate(length);
    contents
}

#[test]
fn lzx_repeated_offsets_tree_runs_and_an_uneven_aligned_tree_decode_to_their_file() {
    let (directory, compiled) = lzx_databases("cab-lzx-coding");
    let contents = records_and_phrases(150_000);
    let settings = LzxSettings {
        window_bits: 17,
        blocks: LzxBlocks::Aligned,
        translation_size: None,
    };
    let used = lzx_coded(&contents, settings).used;
    for (slot, count) in used.repeated_offset_slots.iter().enumerate() {
        assert!(
            *count > 0,
            "the encoder sends repeated-offset slot {slot}: {used:?}"
        );
    }
    assert!(
        used.zero_runs_up_to_19 > 0,
        "pretree code 17 is sent: {used:?}"
    );
    assert!(
        used.zero_runs_up_to_51 > 0,
        "pretree code 18 is sent: {used:?}"
    );
    assert!(
        used.runs_of_one_length > 0,
        "pretree code 19 is sent: {used:?}"
    );
    assert!(
        used.uneven_aligned_trees > 0,
        "an uneven aligned tree is sent: {used:?}"
    );
    let archive = cabinet(&[Folder::of(
        Compression::Lzx(settings),
        vec![File::new("records.bin", &contents)],
    )])
    .unwrap();

    let found = files_of(&directory, &compiled, &archive, &[]);

    assert_eq!(member_hashes(&found), [sha256(&contents)]);
    assert_eq!(found[0]["limits"], serde_json::json!([]));
}

#[test]
fn an_lzx_reference_beyond_the_decoder_history_ends_the_folder_naming_decoder() {
    let (directory, compiled) = lzx_databases("cab-lzx-history");
    let repeated: Vec<u8> = (0..64 * 1024u32)
        .map(|at| u8::try_from(at.wrapping_mul(2_654_435_761) >> 24).unwrap())
        .collect();
    let mut state = 99u32;
    let between: Vec<u8> = (0..100 * 1024u32)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            state.to_be_bytes()[0]
        })
        .collect();
    let contents = [repeated.as_slice(), &between, &repeated].concat();
    let archive = cabinet(&[Folder::of(
        Compression::lzx(21, LzxBlocks::Verbatim),
        vec![File::new("far.bin", &contents)],
    )])
    .unwrap();

    let whole = files_of(&directory, &compiled, &archive, &[]);
    let input = directory.join("far.cab");
    write_file(&input, &archive).unwrap();
    let bounded =
        seen_by_signatures_with(&compiled.image, &input, &["--memory.decoder=128KiB"]).unwrap();

    assert_eq!(member_hashes(&whole), [sha256(&contents)]);
    let frames_before_the_reference = (repeated.len() + between.len()) / BLOCK_BYTES * BLOCK_BYTES;
    let file_lengths: Vec<&Value> = bounded
        .iter()
        .filter(|line| line["sight"] == "matched" && line["depth"] == 1)
        .map(|line| &line["length"])
        .collect();
    assert_eq!(
        file_lengths,
        [&serde_json::json!(frames_before_the_reference)]
    );
    let [.., report, _ending] = bounded.as_slice() else {
        panic!("the scan printed no report");
    };
    assert_eq!(
        (&report["verdict"], &report["limits"]),
        (
            &serde_json::json!("NotWhollyScanned"),
            &serde_json::json!(["LargestDecoderHistory"])
        )
    );
}
