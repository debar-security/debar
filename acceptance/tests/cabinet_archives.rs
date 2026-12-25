#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use acceptance::cabinet::{BLOCK_BYTES, Compression, File, Folder, cabinet, data_block};
use acceptance::lzx_compression::{
    LzxBlocks, LzxSettings, lzx_coded, lzx_copying_from_a_loaded_offset,
};
use acceptance::produced_bytes::{NONE_HELD, UNBOUNDED, first_difference, seen_by_signatures};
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

fn lzx_databases(test: &str) -> (acceptance::ScratchDirectory, acceptance::CompiledImage) {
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
    let used = lzx_coded(&contents, settings).unwrap().used;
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
fn an_lzx_match_at_offset_zero_copies_what_the_window_already_held() {
    let (directory, compiled) = lzx_databases("cab-lzx-offset-zero");
    let raw = records_and_phrases(1_000);
    let copied = 100;
    let decoded = [raw.as_slice(), &vec![0; copied]].concat();
    let archive = cabinet(&[Folder::of(
        Compression::lzx(15, LzxBlocks::Verbatim),
        vec![File::new("zero.bin", &decoded)],
    )
    .with_packed_frames(vec![
        lzx_copying_from_a_loaded_offset(15, &raw, 0, copied).unwrap(),
    ])])
    .unwrap();

    let found = files_of(&directory, &compiled, &archive, &[]);

    assert_eq!(member_hashes(&found), [sha256(&decoded)]);
    assert_eq!(found[0]["limits"], serde_json::json!([]));
}

#[test]
fn the_cabinet_builder_refuses_an_lzx_window_lzx_does_not_have() {
    let file = || vec![File::new("a.bin", b"a short file")];

    let refused = cabinet(&[Folder::of(
        Compression::lzx(271, LzxBlocks::Uncompressed),
        file(),
    )]);
    let accepted = cabinet(&[Folder::of(
        Compression::lzx(15, LzxBlocks::Uncompressed),
        file(),
    )]);

    assert!(refused.is_err());
    assert!(accepted.is_ok());
}

#[test]
fn the_cabinet_builder_refuses_block_lengths_that_do_not_split_the_packed_stream_exactly() {
    let contents = vec![b'x'; 100];
    let folder = || {
        Folder::of(
            Compression::lzx(15, LzxBlocks::Uncompressed),
            vec![File::new("a.bin", &contents)],
        )
    };
    let packed = acceptance::lzx_compression::lzx_frames(
        &contents,
        LzxSettings {
            window_bits: 15,
            blocks: LzxBlocks::Uncompressed,
            translation_size: None,
        },
    )
    .unwrap()
    .concat()
    .len();

    let short = cabinet(&[folder().with_packed_blocks_of(vec![80])]);
    let over = cabinet(&[folder().with_packed_blocks_of(vec![80, packed])]);
    let exact = cabinet(&[folder().with_packed_blocks_of(vec![80, packed - 80])]).unwrap();
    let whole = cabinet(&[folder()]).unwrap();

    assert!(short.is_err());
    assert!(over.is_err());
    assert_eq!(
        exact.len(),
        whole.len() + acceptance::cabinet::DATA_HEADER_BYTES
    );
    let payloads_of = |built: &[u8]| -> Vec<u8> {
        let mut at = built.len()
            - packed
            - (built.len() - whole.len())
            - acceptance::cabinet::DATA_HEADER_BYTES;
        let mut payloads = Vec::new();
        while at < built.len() {
            let length = usize::from(u16::from_le_bytes([built[at + 4], built[at + 5]]));
            at += acceptance::cabinet::DATA_HEADER_BYTES;
            payloads.extend_from_slice(&built[at..at + length]);
            at += length;
        }
        payloads
    };
    assert_eq!(payloads_of(&exact), payloads_of(&whole));
}

#[test]
fn the_lzx_test_encoder_refuses_a_loaded_offset_copy_that_crosses_a_frame_end() {
    assert!(lzx_copying_from_a_loaded_offset(16, &vec![0; 32_767], 1, 100).is_none());
    assert!(lzx_copying_from_a_loaded_offset(16, &vec![0; 1_000], 1, 100).is_some());
}

#[test]
fn the_lzx_test_encoder_refuses_a_copy_longer_than_one_match_or_a_raw_run_past_its_length_field() {
    let (directory, compiled) = lzx_databases("cab-lzx-longest-copy");
    let raw = records_and_phrases(1_000);
    let longest = 257;

    let too_long = lzx_copying_from_a_loaded_offset(15, &raw, 1, longest + 1);
    let too_much_raw = lzx_copying_from_a_loaded_offset(15, &vec![0; 0x100_0000], 1, 100);
    let stream = lzx_copying_from_a_loaded_offset(15, &raw, 1, longest).unwrap();
    let mut expected = raw.clone();
    expected.extend(std::iter::repeat_n(*raw.last().unwrap(), longest));
    let archive = cabinet(&[Folder::of(
        Compression::lzx(15, LzxBlocks::Verbatim),
        vec![File::new("longest.bin", &expected)],
    )
    .with_packed_frames(vec![stream])])
    .unwrap();
    let found = files_of(&directory, &compiled, &archive, &[]);

    assert!(too_long.is_none());
    assert!(too_much_raw.is_none());
    assert_eq!(member_hashes(&found), [sha256(&expected)]);
}

#[test]
fn the_cabinet_builder_refuses_a_layout_whose_block_holds_more_than_a_cab_data_block() {
    let contents = records_and_phrases(40_000);
    let (folder, stream) = uncompressed_lzx_folder(&contents);
    let with_blocks = |lengths: Vec<usize>| {
        cabinet(&[folder
            .clone()
            .with_packed_frames(vec![stream.clone()])
            .with_packed_blocks_of(lengths)])
    };

    let one_block_decoding_past_32_kib = with_blocks(vec![stream.len()]);
    let packed_past_the_largest_block = with_blocks(vec![8, stream.len() - 8]);
    let within_both = with_blocks(vec![BLOCK_BYTES + 16, stream.len() - BLOCK_BYTES - 16]);

    assert!(one_block_decoding_past_32_kib.is_err());
    assert!(packed_past_the_largest_block.is_err());
    assert!(within_both.is_ok());
}

fn uncompressed_lzx_folder(contents: &[u8]) -> (Folder, Vec<u8>) {
    let stream = acceptance::lzx_compression::lzx_frames(
        contents,
        LzxSettings {
            window_bits: 15,
            blocks: LzxBlocks::Uncompressed,
            translation_size: None,
        },
    )
    .unwrap()
    .concat();
    let folder = Folder::of(
        Compression::lzx(15, LzxBlocks::Uncompressed),
        vec![File::new("raw.bin", contents)],
    );
    (folder, stream)
}

#[test]
fn an_lzx_uncompressed_run_continues_across_cfdata_block_boundaries() {
    let (directory, compiled) = lzx_databases("cab-lzx-run-across-blocks");
    let contents = records_and_phrases(70_000);
    for split_at in [8, 5_000] {
        let (folder, stream) = uncompressed_lzx_folder(&contents);
        let archive = cabinet(&[folder
            .with_packed_frames(vec![stream.clone()])
            .with_packed_blocks_of(vec![split_at, 35_000, stream.len() - split_at - 35_000])])
        .unwrap();

        let found = files_of(&directory, &compiled, &archive, &[]);

        assert_eq!(
            member_hashes(&found),
            [sha256(&contents)],
            "a block boundary {split_at} bytes into the stream"
        );
        assert_eq!(found[0]["limits"], serde_json::json!([]));
    }
}

#[test]
fn an_lzx_uncompressed_run_cut_short_keeps_its_whole_frames_and_names_the_damage() {
    let (directory, compiled) = lzx_databases("cab-lzx-run-cut-short");
    let contents = records_and_phrases(70_000);
    let (folder, stream) = uncompressed_lzx_folder(&contents);
    let cut = stream[..50_000].to_vec();
    let archive = cabinet(&[folder
        .with_packed_frames(vec![cut])
        .with_packed_blocks_of(vec![5_000, 25_000, 20_000])])
    .unwrap();

    let found = files_of(&directory, &compiled, &archive, &[]);
    let input = directory.join("cut-short.cab");
    write_file(&input, &archive).unwrap();
    let seen = seen_by_signatures(&compiled.image, &input, "16MiB").unwrap();

    assert_eq!(member_hashes(&found), [sha256(&contents[..BLOCK_BYTES])]);
    assert_eq!(found[0]["limits"], serde_json::json!(["damaged-structure"]));
    let [.., report, _ending] = seen.as_slice() else {
        panic!("the scan printed no report");
    };
    assert_eq!(
        (&report["verdict"], &report["limits"]),
        (
            &serde_json::json!("NotWhollyScanned"),
            &serde_json::json!(["DamagedStructure"])
        )
    );
}

#[test]
fn an_lzx_folder_whose_input_ends_inside_a_block_header_or_a_tree_names_the_damage() {
    let (directory, compiled) = lzx_databases("cab-lzx-cut-in-trees");
    let contents = records_and_phrases(20_000);
    for (blocks, cut, inside) in [
        (LzxBlocks::Verbatim, 2, "the block header"),
        (LzxBlocks::Verbatim, 30, "the main tree"),
        (LzxBlocks::Aligned, 6, "the aligned tree"),
        (LzxBlocks::Aligned, 300, "the aligned block's codes"),
    ] {
        let settings = LzxSettings {
            window_bits: 15,
            blocks,
            translation_size: None,
        };
        let stream = acceptance::lzx_compression::lzx_frames(&contents, settings)
            .unwrap()
            .concat();
        let archive = cabinet(&[Folder::of(
            Compression::Lzx(settings),
            vec![File::new("cut.bin", &contents)],
        )
        .with_packed_frames(vec![stream[..cut].to_vec()])])
        .unwrap();

        let found = files_of(&directory, &compiled, &archive, &[]);

        assert!(
            member_hashes(&found).is_empty(),
            "input ending inside {inside}"
        );
        assert_eq!(
            found[0]["limits"],
            serde_json::json!(["damaged-structure"]),
            "input ending inside {inside}"
        );
    }
}

const ONE_BYTE_BLOCKS: u16 = 16_384;
const FILES_WHOSE_RECORDS_FIT: [u16; 2] = [1, 2];
const FILES_PAST_WHAT_THE_RECORDS_FIT: [u16; 2] = [60, 61];
const MOST_UNITS_LOST_COMPARING_WHOLE_UNITS: u64 = 1;
const CABINET_HEADER_BYTES: usize = 36;
const FOLDER_ENTRY_BYTES: usize = 8;
const FILE_ENTRY_FIXED_BYTES: usize = 16;
const ARCHIVE_ATTRIBUTE: u16 = 0x20;

fn cabinet_of_one_byte_blocks(contents: &[u8], files: u16) -> Vec<u8> {
    let name = b"whole.bin\0";
    let files_start = CABINET_HEADER_BYTES + FOLDER_ENTRY_BYTES;
    let data_start = files_start + usize::from(files) * (FILE_ENTRY_FIXED_BYTES + name.len());
    let blocks: Vec<u8> = contents
        .iter()
        .flat_map(|byte| data_block(&[*byte], 1).unwrap())
        .collect();
    let length = |value: usize| u32::try_from(value).unwrap().to_le_bytes();
    let mut cabinet = b"MSCF".to_vec();
    cabinet.extend_from_slice(&0u32.to_le_bytes());
    cabinet.extend_from_slice(&length(data_start + blocks.len()));
    cabinet.extend_from_slice(&0u32.to_le_bytes());
    cabinet.extend_from_slice(&length(files_start));
    cabinet.extend_from_slice(&0u32.to_le_bytes());
    cabinet.extend_from_slice(&[3, 1]);
    cabinet.extend_from_slice(&1u16.to_le_bytes());
    cabinet.extend_from_slice(&files.to_le_bytes());
    cabinet.extend_from_slice(&[0; 6]);
    cabinet.extend_from_slice(&length(data_start));
    cabinet.extend_from_slice(&u16::try_from(contents.len()).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&0u16.to_le_bytes());
    for _ in 0..files {
        cabinet.extend_from_slice(&length(contents.len()));
        cabinet.extend_from_slice(&0u32.to_le_bytes());
        cabinet.extend_from_slice(&[0; 6]);
        cabinet.extend_from_slice(&ARCHIVE_ATTRIBUTE.to_le_bytes());
        cabinet.extend_from_slice(name);
    }
    cabinet.extend(blocks);
    cabinet
}

fn work_units_to_scan(image: &std::path::Path, input: &std::path::Path) -> u64 {
    let measured = acceptance::run(
        std::process::Command::new(&acceptance::release_binaries().unwrap().debar)
            .arg("measure-scan")
            .arg("--image")
            .arg(image)
            .arg(input),
    )
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    measured["work_units"].as_u64().unwrap()
}

#[test]
fn the_record_of_the_bytes_stored_files_carry_is_charged_as_work() {
    let directory = scratch_directory("cab-many-stored-pieces").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), NO_MATCH.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    let contents: Vec<u8> = (0..ONE_BYTE_BLOCKS)
        .map(|at| u8::try_from(at % 251).unwrap())
        .collect();
    let work_for = |files: u16| {
        let input = directory.join(format!("{files}-files.cab"));
        write_file(&input, &cabinet_of_one_byte_blocks(&contents, files)).unwrap();
        work_units_to_scan(&compiled.image, &input)
    };
    let added_by_one_more = |[fewer, more]: [u16; 2]| work_for(more) - work_for(fewer);

    let recorded = added_by_one_more(FILES_WHOSE_RECORDS_FIT);
    let unrecorded = added_by_one_more(FILES_PAST_WHAT_THE_RECORDS_FIT);

    assert!(
        recorded + MOST_UNITS_LOST_COMPARING_WHOLE_UNITS >= unrecorded + u64::from(ONE_BYTE_BLOCKS),
        "a file recorded added {recorded} work units, one past the room {unrecorded}"
    );
}

#[test]
fn mszip_folders_whose_matches_share_one_distance_scan_to_their_files() {
    let (directory, compiled) = lzx_databases("cab-mszip-one-distance");
    let identical = vec![File::new("same.txt", b"0123456789"); 50];
    let one_letter = vec![File::new("a.txt", &[b'a'; 300])];

    for files in [identical, one_letter] {
        let archive = cabinet(&[Folder::of(Compression::Mszip, files.clone())]).unwrap();
        let found = files_of(&directory, &compiled, &archive, &[]);

        assert_eq!(found[0]["limits"], serde_json::json!([]), "{found:?}");
        assert_eq!(
            member_hashes(&found),
            files
                .iter()
                .map(|file| sha256(&file.contents))
                .collect::<Vec<_>>(),
            "{found:?}"
        );
    }
}

#[test]
fn the_cabinet_builder_writes_mszip_frames_the_reference_decodes_as_deflate_wrote_them() {
    let contents = text("a file whose matches use many distances", 200);
    let mut deflated =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut deflated, &contents).unwrap();
    let frame = [b"CK".as_slice(), &deflated.finish().unwrap()].concat();

    let archive = cabinet(&[Folder::of(
        Compression::Mszip,
        vec![File::new("a.txt", &contents)],
    )])
    .unwrap();

    assert!(archive.ends_with(&frame));
}
