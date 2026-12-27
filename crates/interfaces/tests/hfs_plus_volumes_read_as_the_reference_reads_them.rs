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
    BLOCKS_IN_A_FORK_AT, CATALOG_FORK_AT, COUNT_OF_BLOCKS_AT, DATA_FORK_IN_A_RECORD_AT,
    extent_of_a_data_fork, file_record, half, offset_at, put, put_half, put_word,
    records_of_the_leaves,
};
use hfs_plus_volume::{
    BLOCK, File, HEADER_AT, HfsPlusVolume, NODE, Packed, Written, chunks_in_a_resource,
    hfs_plus_volume,
};
use one_format_scans::{MARK, OneFormat};

const VOLUMES: OneFormat = OneFormat {
    modules: &[&HFS_PLUS_VOLUMES],
    for_any_kind: &[],
    typed_by: (0, &MARK),
};

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn text(of: &str, bytes: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of {of}\n").into_bytes())
        .take(bytes)
        .collect()
}

fn noise(bytes: usize) -> Vec<u8> {
    let mut state = 1u32;
    (0..bytes)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            state.to_be_bytes()[0]
        })
        .collect()
}

fn a() -> Vec<u8> {
    text("a", 700)
}

fn b() -> Vec<u8> {
    text("b", 800)
}

fn c() -> Vec<u8> {
    text("c", 900)
}

fn around(second: File) -> Written {
    hfs_plus_volume(&HfsPlusVolume::of(vec![
        File::holding("a", &a()),
        second,
        File::holding("c", &c()),
    ]))
}

fn plain() -> Written {
    around(File::holding("b", &b()))
}

fn packed_in_the_attribute(name: &str, contents: &[u8], packed: Vec<u8>) -> File {
    File::compressed(name, 3, contents.len(), Packed::InTheAttribute(packed))
}

fn zlib_in_the_attribute(name: &str, contents: &[u8]) -> File {
    packed_in_the_attribute(name, contents, zlib(contents))
}

fn assert_compared(bytes: &[u8], expected: &[Vec<u8>], case: &str) {
    let mut file = bytes.to_vec();
    file[..MARK.len()].copy_from_slice(&MARK);
    let seen = VOLUMES.compared_within(&file, &Limits::default()).objects;
    let expected = expected.to_vec();
    let lengths = |objects: &[Vec<u8>]| objects.iter().map(Vec::len).collect::<Vec<_>>();
    assert_eq!(lengths(&seen), lengths(&expected), "{case}");
    assert!(seen == expected, "{case}");
}

fn with(mut volume: Written, change: impl Fn(&mut Written)) -> Vec<u8> {
    change(&mut volume);
    volume.bytes
}

#[test]
fn a_file_the_reference_cannot_take_a_block_of_is_left_out() {
    assert_compared(&plain().bytes, &[a(), b(), c()], "unchanged");

    let without_a_block_count = with(plain(), |volume| {
        let record = file_record(&volume.bytes, &volume.catalog, "b");
        let at = record.body + DATA_FORK_IN_A_RECORD_AT + BLOCKS_IN_A_FORK_AT;
        put_word(&mut volume.bytes, at, 0);
    });
    assert_compared(&without_a_block_count, &[a(), c()], "no block count");

    let at_block_nought = with(plain(), |volume| {
        let record = file_record(&volume.bytes, &volume.catalog, "b");
        put_word(&mut volume.bytes, extent_of_a_data_fork(record, 0), 0);
    });
    assert_compared(&at_block_nought, &[a(), c()], "an extent at block 0");
}

#[test]
fn the_walk_ends_at_an_extent_the_reference_refuses() {
    let beyond_the_volume = with(plain(), |volume| {
        let blocks = u32::try_from(volume.bytes.len() / BLOCK).unwrap();
        volume.bytes.extend(noise(3 * BLOCK));
        let record = file_record(&volume.bytes, &volume.catalog, "b");
        put_word(
            &mut volume.bytes,
            extent_of_a_data_fork(record, 0),
            blocks + 1,
        );
    });
    assert_compared(&beyond_the_volume, &[a()], "an extent past the last block");

    let marked_twice = with(plain(), |volume| {
        put_word(
            &mut volume.bytes,
            HEADER_AT + COUNT_OF_BLOCKS_AT,
            0x4000_0000,
        );
        let record = file_record(&volume.bytes, &volume.catalog, "b");
        let at = extent_of_a_data_fork(record, 0);
        let first = hfs_plus_records::word(&volume.bytes, at);
        put_word(&mut volume.bytes, at, 0x1000_0000 | first);
        put_word(&mut volume.bytes, at + 4, 0x1000_0001);
    });
    assert_compared(&marked_twice, &[a()], "the mark no extent has twice");
}

#[test]
fn a_catalog_the_reference_refuses_is_not_walked() {
    let shorter_than_its_nodes = with(plain(), |volume| {
        let length = u64::try_from(volume.catalog.len()).unwrap() - 1;
        put(
            &mut volume.bytes,
            HEADER_AT + CATALOG_FORK_AT,
            &length.to_be_bytes(),
        );
    });
    assert_compared(&shorter_than_its_nodes, &[], "shorter than its nodes");

    let outside_the_volume = with(plain(), |volume| {
        let blocks = u32::try_from(volume.catalog.start / BLOCK).unwrap();
        put_word(&mut volume.bytes, HEADER_AT + COUNT_OF_BLOCKS_AT, blocks);
    });
    assert_compared(&outside_the_volume, &[], "behind the last block");
}

#[test]
fn a_leaf_is_read_as_far_as_its_records_are_in_order() {
    let out_of_order = with(plain(), |volume| {
        let first = file_record(&volume.bytes, &volume.catalog, "a");
        let second = file_record(&volume.bytes, &volume.catalog, "b");
        let one = offset_at(first.node, first.index);
        let other = offset_at(second.node, second.index);
        let (at_one, at_other) = (half(&volume.bytes, one), half(&volume.bytes, other));
        put_half(&mut volume.bytes, one, at_other);
        put_half(&mut volume.bytes, other, at_one);
    });
    assert_compared(&out_of_order, &[b()], "two records swapped");

    let onto_itself = with(plain(), |volume| {
        let leaf = records_of_the_leaves(&volume.bytes, &volume.catalog)[0].node;
        let number = u32::try_from((leaf - volume.catalog.start) / NODE).unwrap();
        put_word(&mut volume.bytes, leaf, number);
    });
    assert_compared(
        &onto_itself,
        &[a(), b(), c()],
        "a leaf that links to itself",
    );
}

#[test]
fn no_more_than_1001_leaves_are_walked() {
    let name = |number: usize| format!("{number:05}{}", "n".repeat(245));
    let files = (0..5_500)
        .map(|number| {
            let contents = match number {
                0 => a(),
                5_499 => c(),
                _ => Vec::new(),
            };
            File::holding(&name(number), &contents)
        })
        .collect();
    let volume = hfs_plus_volume(&HfsPlusVolume::of(files));
    let last = file_record(&volume.bytes, &volume.catalog, &name(5_499));
    assert!((last.node - volume.catalog.start) / NODE > 1_001);
    assert_compared(&volume.bytes, &[a()], "a file behind the leaves walked");
}

#[test]
fn a_fork_past_the_largest_file_ends_the_walk() {
    let ten = noise(10 * BLOCK);
    let repeated = with(around(File::holding("b", &ten)), |volume| {
        let record = file_record(&volume.bytes, &volume.catalog, "b");
        let fork = record.body + DATA_FORK_IN_A_RECORD_AT;
        put(&mut volume.bytes, fork, &(80 * 4096u64).to_be_bytes());
        put_word(&mut volume.bytes, fork + BLOCKS_IN_A_FORK_AT, 80);
        let extent = extent_of_a_data_fork(record, 0);
        let one = volume.bytes[extent..extent + 8].to_vec();
        for piece in 1..8 {
            put(
                &mut volume.bytes,
                extent_of_a_data_fork(record, piece),
                &one,
            );
        }
    });
    let limits = Limits {
        largest_file: Some(200_000),
        ..Limits::default()
    };
    let mut file = repeated.clone();
    file[..MARK.len()].copy_from_slice(&MARK);
    let seen = VOLUMES.compared_within(&file, &limits);
    assert_eq!(seen.objects, [a()]);
    assert_eq!(seen.named(), ["LargestFile"]);
}

#[test]
fn a_compression_attribute_the_reference_does_not_take_is_passed_over() {
    let whole = || around(zlib_in_the_attribute("b", &b()));
    assert_compared(&whole().bytes, &[a(), b(), c()], "unchanged");

    let said_to_be_held_in_a_fork = with(whole(), |volume| {
        let record = records_of_the_leaves(&volume.bytes, &volume.attributes)[0];
        put_word(&mut volume.bytes, record.body, 0x20);
    });
    assert_compared(
        &said_to_be_held_in_a_fork,
        &[a(), c()],
        "not said to be in the record",
    );

    let longer_than_is_taken = with(whole(), |volume| {
        let record = records_of_the_leaves(&volume.bytes, &volume.attributes)[0];
        put_word(&mut volume.bytes, record.body + 12, 9_000);
    });
    assert_compared(&longer_than_is_taken, &[a(), c()], "longer than 8192 bytes");
}

#[test]
fn a_stored_file_is_passed_over_until_one_has_been_decompressed() {
    let stored = |name: &str, contents: &[u8]| {
        packed_in_the_attribute(name, contents, [&[0xff], contents].concat())
    };
    let volume = hfs_plus_volume(&HfsPlusVolume::of(vec![
        stored("a", &a()),
        zlib_in_the_attribute("b", &b()),
        stored("c", &c()),
    ]));
    assert_compared(&volume.bytes, &[b(), c()], "stored, zlib, stored");
}

#[test]
fn a_size_past_65536_in_the_attribute_ends_the_walk() {
    for (size, expected) in [
        (65_536, vec![a(), vec![7; 65_536], c()]),
        (65_537, vec![a()]),
    ] {
        let volume = around(zlib_in_the_attribute("b", &vec![7; size]));
        assert_compared(&volume.bytes, &expected, &size.to_string());
    }
}

#[test]
fn a_resource_fork_with_two_tables_of_blocks_holds_nothing_for_the_reference() {
    let contents = noise(6_000);
    let packed = chunks_in_a_resource(&[zlib(&contents)]);
    let in_a_fork = |fork: Vec<u8>| {
        around(File::compressed(
            "b",
            4,
            contents.len(),
            Packed::InTheResourceFork(fork),
        ))
    };
    assert_compared(
        &in_a_fork(packed.clone()).bytes,
        &[a(), contents.clone(), packed.clone(), c()],
        "one table",
    );

    let mut twice = packed.clone();
    let types_at = packed.len() - 22;
    let entry = packed[types_at + 2..types_at + 10].to_vec();
    let reference = packed[types_at + 10..].to_vec();
    twice.truncate(types_at);
    twice.extend([0, 1]);
    twice.extend([entry.clone(), entry].concat());
    twice.extend([reference.clone(), reference].concat());
    assert_compared(
        &in_a_fork(twice.clone()).bytes,
        &[a(), twice, c()],
        "two tables",
    );
}
