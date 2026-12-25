#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/hfs_plus_records.rs"]
#[allow(dead_code)]
mod hfs_plus_records;
#[path = "../../../acceptance/src/hfs_plus_volume.rs"]
#[allow(dead_code)]
mod hfs_plus_volume;
#[path = "modules/one_format_scans.rs"]
#[allow(dead_code)]
mod one_format_scans;

use std::io::Write as _;

use debar_formats::HFS_PLUS_VOLUMES;
use debar_scan::Limits;
use hfs_plus_records::{
    BLOCKS_IN_A_FORK_AT, CATALOG_FORK_AT, DATA_FORK_IN_A_RECORD_AT, RECORDS_OF_ALL_LEAVES_AT,
    extent_of_a_data_fork, file_record, half, offset_at, put, put_half, put_word,
    records_of_the_leaves, word,
};
use hfs_plus_volume::{
    BLOCK, CHUNK, File, HEADER_AT, HfsPlusVolume, NODE, Packed, Value, Written,
    chunks_between_offsets, chunks_in_a_resource, hfs_plus_volume,
};
use one_format_scans::{OneFormat, Scanned};

const MARK: [u8; 1] = *b"H";
const VOLUMES: OneFormat = OneFormat {
    modules: &[&HFS_PLUS_VOLUMES],
    for_any_kind: &[],
    typed_by: (1024, &MARK),
};
const DAMAGED: &str = "DamagedStructure";
const COMPRESSION: &str = "com.apple.decmpfs";

fn text(of: &str, bytes: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of {of}\n").into_bytes())
        .take(bytes)
        .collect()
}

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn written(files: Vec<File>) -> Written {
    let mut volume = HfsPlusVolume::of(files);
    volume.boot_blocks = vec![0; HEADER_AT];
    hfs_plus_volume(&volume)
}

fn one_file_with_further_extents() -> (Written, Vec<u8>) {
    let kept = text("long", 8 * BLOCK);
    let mut data = kept.clone();
    data.resize(9 * BLOCK, 0);
    let mut volume = written(vec![File::holding("long", &data).in_pieces(9)]);
    let record = file_record(&volume.bytes, &volume.catalog, "long");
    let length = u64::try_from(kept.len()).unwrap().to_be_bytes();
    put(
        &mut volume.bytes,
        record.body + DATA_FORK_IN_A_RECORD_AT,
        &length,
    );
    (volume, kept)
}

fn assert_named(seen: &Scanned, named: &[&str], case: &str) {
    assert_eq!(seen.named(), named, "{case}");
}

#[test]
fn a_record_of_the_extents_tree_that_is_not_one_is_named_though_no_fork_needs_it() {
    let (whole, kept) = one_file_with_further_extents();
    let seen = VOLUMES.scanned(&whole.bytes);
    assert_eq!(seen.times_holding(&kept), 1);
    assert_named(&seen, &[], "unchanged");
    let record = records_of_the_leaves(&whole.bytes, &whole.extents)[0];

    let mut of_no_kind_of_fork = whole.bytes.clone();
    of_no_kind_of_fork[record.at + 2] = 7;
    let mut too_short = whole.bytes.clone();
    put_half(
        &mut too_short,
        offset_at(record.node, record.index + 1),
        record.end - 4 - record.node,
    );
    for (case, bytes) in [
        ("no kind of fork", of_no_kind_of_fork),
        ("short", too_short),
    ] {
        let seen = VOLUMES.scanned(&bytes);
        assert_eq!(seen.times_holding(&kept), 1, "{case}");
        assert_named(&seen, &[DAMAGED], case);
    }
}

#[test]
fn a_leaf_of_the_attributes_that_is_not_one_is_named() {
    let value = text("value", 40);
    let mut volume = written(vec![
        File::holding("one", &text("one", 50)).with_an_attribute("kind", Value::InTheRecord(value)),
    ]);
    let tree = volume.attributes.start;
    volume.bytes[tree + NODE + 8] = 0;
    put_word(&mut volume.bytes, tree + RECORDS_OF_ALL_LEAVES_AT, 0);
    assert!(
        VOLUMES
            .scanned(&volume.bytes)
            .named()
            .contains(&DAMAGED.to_owned())
    );
}

#[test]
fn a_record_that_cannot_be_what_it_says_is_named() {
    let user = || {
        written(vec![
            File::holding("one", &text("one", 50))
                .with_an_attribute("kind", Value::InTheRecord(text("value", 40))),
        ])
    };
    let change = |mut volume: Written, at: fn(&Written) -> usize, bytes: &[u8]| {
        let at = at(&volume);
        put(&mut volume.bytes, at, bytes);
        volume.bytes
    };
    let cases = [
        (
            "an attribute of no kind",
            change(
                user(),
                |volume| records_of_the_leaves(&volume.bytes, &volume.attributes)[0].body,
                &0x40u32.to_be_bytes(),
            ),
        ),
        (
            "a name that runs into the body",
            change(
                user(),
                |volume| records_of_the_leaves(&volume.bytes, &volume.attributes)[0].at + 12,
                &5u16.to_be_bytes(),
            ),
        ),
        (
            "a file record that is a thread's length",
            change(user(), last_thread, &2u16.to_be_bytes()),
        ),
        (
            "a record of no kind of the catalog",
            change(user(), last_thread, &9u16.to_be_bytes()),
        ),
        (
            "a compression attribute held in a fork",
            written(vec![
                File::holding("one", &text("one", 50))
                    .with_an_attribute(COMPRESSION, Value::InAFork(text("value", 40))),
            ])
            .bytes,
        ),
    ];
    for (case, bytes) in cases {
        let seen = VOLUMES.scanned(&bytes);
        assert_named(&seen, &[DAMAGED], case);
        assert_eq!(seen.times_holding(&text("one", 50)), 1, "{case}");
    }
}

fn last_thread(volume: &Written) -> usize {
    records_of_the_leaves(&volume.bytes, &volume.catalog)
        .into_iter()
        .rfind(|record| half(&volume.bytes, record.body) == 4)
        .unwrap()
        .body
}

#[test]
fn a_catalog_of_no_length_is_named() {
    let mut volume = written(vec![File::holding("one", &text("one", 50))]);
    let spare_at = volume.bytes.len() - 1024;
    for header in [HEADER_AT, spare_at] {
        put(&mut volume.bytes, header + CATALOG_FORK_AT, &[0; 8]);
    }
    assert_named(&VOLUMES.scanned(&volume.bytes), &[DAMAGED], "no length");
}

#[test]
fn a_compression_attribute_of_no_file_is_named() {
    let mut volume = written(vec![
        File::holding("one", &text("one", 50)).with_an_attribute(
            COMPRESSION,
            Value::InTheRecord(b"fpmc\x03\0\0\0\x05\0\0\0\0\0\0\0".to_vec()),
        ),
    ]);
    let record = records_of_the_leaves(&volume.bytes, &volume.attributes)[0];
    put_word(&mut volume.bytes, record.at + 4, 999);
    assert_named(&VOLUMES.scanned(&volume.bytes), &[DAMAGED], "of no file");
}

#[test]
fn an_attribute_of_nothing_is_no_object() {
    let seen = VOLUMES.scanned(
        &written(vec![
            File::holding("one", &text("one", 50))
                .with_an_attribute("empty", Value::InTheRecord(Vec::new())),
        ])
        .bytes,
    );
    assert_eq!(seen.times_holding(b""), 0);
    assert_named(&seen, &[], "empty attribute");
}

#[test]
fn what_goes_on_in_further_extents_is_put_together_whatever_holds_it() {
    let attribute = text("attribute", 30 * BLOCK);
    let data = text("data", 30 * BLOCK + 9);
    let seen = VOLUMES.scanned(
        &written(vec![
            File::holding("first", b"")
                .with_an_attribute("large", Value::InAFork(attribute.clone()))
                .in_pieces(30),
            File::holding("second", &data).in_pieces(30),
        ])
        .bytes,
    );
    assert_eq!(seen.times_holding(&attribute), 1);
    assert_eq!(seen.times_holding(&data), 1);
    assert_named(&seen, &[], "further extents of two kinds");
}

#[test]
fn a_fork_ends_at_its_first_empty_extent() {
    let data = text("data", 2 * BLOCK);
    let mut volume = written(vec![File::holding("one", &data).in_pieces(2)]);
    let record = file_record(&volume.bytes, &volume.catalog, "one");
    let second = extent_of_a_data_fork(record, 1);
    let extent = volume.bytes[second..second + 8].to_vec();
    put(&mut volume.bytes, second + 4, &[0; 4]);
    put(&mut volume.bytes, second + 8, &extent);
    let seen = VOLUMES.scanned(&volume.bytes);
    assert!(seen.times_holding(&data[..BLOCK]) > 0);
    assert_eq!(seen.times_holding(&data), 0);
    assert!(seen.named().contains(&DAMAGED.to_owned()));
}

#[test]
fn a_fork_of_which_nothing_can_be_read_is_named_as_damaged_alone() {
    let mut volume = written(vec![File::holding("one", &text("one", 900))]);
    let record = file_record(&volume.bytes, &volume.catalog, "one");
    let extent = extent_of_a_data_fork(record, 0);
    put_word(&mut volume.bytes, extent + 4, 0);
    let fork = record.body + DATA_FORK_IN_A_RECORD_AT;
    put_word(&mut volume.bytes, fork + BLOCKS_IN_A_FORK_AT, 0);
    let named = VOLUMES.scanned(&volume.bytes).named();
    assert_eq!(named, [DAMAGED]);
}

fn packed(method: u32, size: usize, fork: Vec<u8>) -> File {
    File::compressed("packed", method, size, Packed::InTheResourceFork(fork))
}

#[test]
fn a_list_of_more_or_fewer_chunks_than_the_size_takes_is_named() {
    let contents = text("chunks", 2 * CHUNK);
    let stored: Vec<Vec<u8>> = contents
        .chunks(CHUNK)
        .map(|chunk| [&[0x06], chunk].concat())
        .collect();
    let fewer = vec![stored[0].clone()];
    let more = [stored.clone(), vec![vec![0x06, 1]]].concat();
    for (case, chunks, held) in [
        ("fewer", fewer, &contents[..CHUNK]),
        ("more", more, &contents[..]),
    ] {
        let file = packed(8, contents.len(), chunks_between_offsets(&chunks));
        let seen = VOLUMES.scanned(&written(vec![file]).bytes);
        assert_eq!(seen.times_holding(held), 1, "{case}");
        assert_named(&seen, &[DAMAGED], case);
    }
}

#[test]
fn a_chunk_whose_stream_fails_at_its_end_is_named() {
    let contents = text("checked", 5_000);
    let mut chunk = zlib(&contents);
    let last = chunk.len() - 1;
    chunk[last] ^= 1;
    let file = packed(4, contents.len(), chunks_in_a_resource(&[chunk]));
    let seen = VOLUMES.scanned(&written(vec![file]).bytes);
    assert_eq!(seen.times_holding(&contents), 1);
    assert_named(&seen, &[DAMAGED], "the checksum");
}

#[test]
fn nothing_is_unpacked_for_a_file_declared_larger_than_the_largest_file() {
    let contents = text("small", 5_000);
    let chunks = [[&[0x06], &contents[..]].concat()];
    let file = packed(8, 2_000_000, chunks_between_offsets(&chunks));
    let limits = Limits {
        largest_file: Some(1_000_000),
        ..Limits::default()
    };
    let seen = VOLUMES.scanned_within(&written(vec![file]).bytes, &limits);
    assert_eq!(seen.times_holding(&contents), 0);
    assert_named(&seen, &["LargestFile"], "declared too large");
}

#[test]
fn leaves_linked_out_of_their_order_hand_each_fork_on_once() {
    let contents: Vec<Vec<u8>> = (0..60)
        .map(|number| format!("contents of {number:03}").into_bytes())
        .collect();
    let mut volume = written(
        contents
            .iter()
            .enumerate()
            .map(|(number, contents)| File::holding(&format!("file {number:03}"), contents))
            .collect(),
    );
    let catalog = volume.catalog.start;
    let first = word(&volume.bytes, catalog + 24);
    let first_at = catalog + NODE * usize::try_from(first).unwrap();
    let second = word(&volume.bytes, first_at);
    let second_at = catalog + NODE * usize::try_from(second).unwrap();
    let one = volume.bytes[first_at..first_at + NODE].to_vec();
    let other = volume.bytes[second_at..second_at + NODE].to_vec();
    put(&mut volume.bytes, first_at, &other);
    put(&mut volume.bytes, second_at, &one);
    put_word(&mut volume.bytes, catalog + 24, second);
    put_word(&mut volume.bytes, second_at, first);
    let seen = VOLUMES.scanned(&volume.bytes);
    for contents in &contents {
        assert_eq!(
            seen.times_holding(contents),
            1,
            "{}",
            String::from_utf8_lossy(contents)
        );
    }
}
