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
use debar_image::ObjectKind;
use hfs_plus_records::{half, offset_at, put, put_half, put_word, word};
use hfs_plus_volume::{
    BLOCK, File, HEADER_AT, HfsPlusVolume, NODE, Packed, Value, Written, chunks_between_offsets,
    chunks_in_a_resource, hfs_plus_volume,
};
use one_format_scans::{OneFormat, Scanned};

const MARK: [u8; 1] = *b"H";
const VOLUMES: OneFormat = OneFormat {
    modules: &[&HFS_PLUS_VOLUMES],
    for_any_kind: &[],
    typed_by: (1024, &MARK),
};
const VOLUMES_WITHOUT_THE_FIRST_HEADER: OneFormat = OneFormat {
    typed_by: (1024, &[0; 2]),
    ..VOLUMES
};
const DAMAGED: &str = "DamagedStructure";
const HEADER_BYTES: usize = 512;
const SPARE_FROM_THE_END: usize = 1024;
const MAP_OF_A_HEADER_AT: usize = 248;

fn text(of: &str, bytes: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of {of}\n").into_bytes())
        .take(bytes)
        .collect()
}

fn noise(bytes: usize) -> Vec<u8> {
    let mut state = 7u32;
    (0..bytes)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            state.to_be_bytes()[0]
        })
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

fn assert_named(seen: &Scanned, named: &[&str], case: &str) {
    assert_eq!(seen.named(), named, "{case}");
}

fn packed(method: u32, size: usize, packed: Packed) -> File {
    File::compressed("packed", method, size, packed)
}

fn with_its_header_only_at_the_end_of_a_longer_partition(files: Vec<File>) -> Vec<u8> {
    let mut bytes = written(files).bytes;
    let header = bytes[HEADER_AT..HEADER_AT + HEADER_BYTES].to_vec();
    let spare_at = bytes.len() - SPARE_FROM_THE_END;
    put(&mut bytes, HEADER_AT, &[0; HEADER_BYTES]);
    put(&mut bytes, spare_at, &[0; HEADER_BYTES]);
    bytes.resize(bytes.len() + 3 * BLOCK, 0);
    let last = bytes.len() - SPARE_FROM_THE_END;
    put(&mut bytes, last, &header);
    bytes
}

#[test]
fn a_volume_shorter_than_its_partition_is_read_from_a_header_at_the_partition_s_end() {
    let contents = text("found", 900);
    let bytes =
        with_its_header_only_at_the_end_of_a_longer_partition(vec![File::holding("f", &contents)]);
    let seen = VOLUMES_WITHOUT_THE_FIRST_HEADER.scanned(&bytes);
    assert_eq!(seen.times_holding(&contents), 1);
    assert_named(&seen, &[DAMAGED], "the first header is gone");
}

#[test]
fn a_volume_whose_first_header_states_another_size_of_a_block_is_read_from_its_spare_header() {
    let contents = text("found", 900);
    let whole = written(vec![File::holding("f", &contents)]).bytes;
    for size in [256u32, 1_025, 2_048, 4_097, 8_192] {
        let mut bytes = whole.clone();
        put(&mut bytes, HEADER_AT + 40, &size.to_be_bytes());
        let seen = VOLUMES.scanned(&bytes);
        assert_eq!(seen.times_holding(&contents), 1, "{size}");
        assert_named(&seen, &[DAMAGED], &size.to_string());
    }
}

#[test]
fn a_header_at_the_end_of_an_object_the_volume_does_not_start_is_not_followed() {
    let contents = text("elsewhere", 900);
    let volume =
        with_its_header_only_at_the_end_of_a_longer_partition(vec![File::holding("f", &contents)]);
    let disk = [vec![MARK[0]; 5 * BLOCK], volume].concat();
    let seen = VOLUMES.scanned(&disk);
    assert_eq!(seen.objects, Vec::<Vec<u8>>::new());
}

#[test]
fn a_volume_of_a_version_nobody_wrote_is_read_where_its_catalog_is() {
    let contents = text("of another version", 900);
    let changed = |change: &dyn Fn(&mut [u8], usize)| {
        let mut volume = written(vec![File::holding("f", &contents)]).bytes;
        let spare_at = volume.len() - SPARE_FROM_THE_END;
        for header in [HEADER_AT, spare_at] {
            put_half(&mut volume, header + 2, 6);
            change(&mut volume, header);
        }
        VOLUMES.scanned(&volume)
    };
    assert_eq!(changed(&|_, _| {}).times_holding(&contents), 1);
    let catalog = written(vec![File::holding("f", &contents)]).catalog.start;
    let seen = changed(&|volume, _| volume[catalog + 8] = 0);
    assert_named(&seen, &[DAMAGED], "a catalog that starts with another node");
}

#[test]
fn a_volume_is_read_by_its_mark_whatever_else_its_header_says() {
    let contents = text("behind a mark", 900);
    let changes: [(&str, usize, u32); 4] = [
        ("more blocks than there are", 44, u32::MAX),
        ("a first extent past the volume", 272 + 20, u32::MAX),
        (
            "a catalog of more blocks than its extents hold",
            272 + 12,
            0,
        ),
        ("an extents file nowhere", 192 + 16, u32::MAX),
    ];
    for version in [0, 4, 6] {
        for (case, at, word) in changes {
            let mut volume = written(vec![File::holding("f", &contents)]).bytes;
            let spare_at = volume.len() - SPARE_FROM_THE_END;
            put(&mut volume, spare_at, &[0; HEADER_BYTES]);
            put_half(&mut volume, HEADER_AT + 2, version);
            put_word(&mut volume, HEADER_AT + at, word);
            let seen = VOLUMES.scanned(&volume);
            assert_eq!(seen.times_holding(&contents), 1, "{case} {version}");
        }
    }
}

#[test]
fn a_mark_over_blocks_of_any_size_is_followed_or_named() {
    for block_size in [0, 1, 256, 1000, 4097, u32::MAX] {
        for version in [4, 6] {
            let mut volume = written(vec![File::holding("f", b"contents")]).bytes;
            let spare_at = volume.len() - SPARE_FROM_THE_END;
            put(&mut volume, spare_at, &[0; HEADER_BYTES]);
            put_half(&mut volume, HEADER_AT + 2, version);
            put_word(&mut volume, HEADER_AT + 40, block_size);
            let seen = VOLUMES.scanned(&volume);
            assert!(
                seen.named().contains(&DAMAGED.to_owned()),
                "{block_size} {version}"
            );
        }
    }
}

#[test]
fn a_header_that_leads_nowhere_gives_way_to_the_spare_one() {
    let contents = text("found by the spare", 900);
    let mut volume = written(vec![File::holding("f", &contents)]).bytes;
    for fork in [192, 272] {
        put(&mut volume, HEADER_AT + fork + 16, &[0xff; 64]);
    }
    let seen = VOLUMES.scanned(&volume);
    assert_eq!(seen.times_holding(&contents), 1);
    assert!(seen.named().contains(&DAMAGED.to_owned()));
}

#[test]
fn a_volume_that_is_another_one_too_is_typed_again_as_a_whole() {
    let contents = text("in two volumes", 900);
    let marks: [(&str, usize, &[u8]); 3] = [
        ("apfs", 32, b"NXSB\0\x10\0\0"),
        ("a disc", 32_769, b"CD001"),
        ("btrfs", 65_600, b"_BHRfS_M"),
    ];
    let mut files = vec![File::holding("f", &contents)];
    files.push(File::holding("room", &vec![0; 80_000]));
    let plain = written(files).bytes;
    assert_eq!(VOLUMES.scanned(&plain).times_holding(&plain), 0);
    for (case, at, mark) in marks {
        let mut volume = plain.clone();
        put(&mut volume, at, mark);
        let seen = VOLUMES.scanned_typed_as(ObjectKind::HfsPlusPartition, &volume);
        assert_eq!(seen.times_holding(&volume), 1, "{case}");
        assert_eq!(seen.times_holding(&contents), 1, "{case}");
    }
}

#[test]
fn a_volume_whose_blocks_are_of_whole_sectors_is_read() {
    let contents = text("in blocks of three sectors", 900);
    let mut volume = written(vec![File::holding("f", &contents)]);
    let blocks = u32::try_from(volume.bytes.len() / 1536).unwrap();
    put_word(&mut volume.bytes, HEADER_AT + 40, 1536);
    put_word(&mut volume.bytes, HEADER_AT + 44, blocks);
    let seen = VOLUMES.scanned(&volume.bytes);
    assert_named(&seen, &[DAMAGED], "its files lie elsewhere");
    assert_ne!(seen.objects.len(), 0);
}

#[test]
fn a_boot_record_beside_a_volume_is_named() {
    let mut volume = HfsPlusVolume::of(vec![File::holding("f", b"contents")]);
    volume.boot_blocks = vec![0; HEADER_AT];
    volume.boot_blocks[446 + 4] = 0x83;
    volume.boot_blocks[446 + 8] = 9;
    volume.boot_blocks[446 + 12] = 2;
    volume.boot_blocks[510..512].copy_from_slice(&[0x55, 0xaa]);
    let seen = VOLUMES.scanned(&hfs_plus_volume(&volume).bytes);
    let named = format!("{:?}", seen.report.not_scanned);
    assert!(named.contains("mbr-partition-table"), "{named}");
}

#[test]
fn a_size_of_nothing_over_packed_content_is_named() {
    let contents = text("not nothing", 900);
    let table = chunks_in_a_resource(&[zlib(&contents)]);
    let stored = [&[0x06], &contents[..]].concat();
    let offsets = chunks_between_offsets(&[stored]);
    for (case, method, held) in [
        ("zlib in a fork", 4, Packed::InTheResourceFork(table)),
        (
            "between offsets",
            8,
            Packed::InTheResourceFork(offsets.clone()),
        ),
        ("stored in a fork", 10, Packed::InTheResourceFork(offsets)),
        (
            "in the attribute",
            3,
            Packed::InTheAttribute(zlib(&contents)),
        ),
    ] {
        let seen = VOLUMES.scanned(&written(vec![packed(method, 0, held)]).bytes);
        assert_named(&seen, &[DAMAGED], case);
    }
}

#[test]
fn a_size_of_nothing_over_nothing_is_an_empty_file() {
    for (case, method, held) in [
        ("no fork", 4, Packed::InTheResourceFork(Vec::new())),
        (
            "no block",
            4,
            Packed::InTheResourceFork(chunks_in_a_resource(&[])),
        ),
        (
            "no chunk",
            8,
            Packed::InTheResourceFork(chunks_between_offsets(&[])),
        ),
        ("no bytes", 3, Packed::InTheAttribute(Vec::new())),
        ("a mark alone", 3, Packed::InTheAttribute(vec![0xff])),
        ("an empty stream", 3, Packed::InTheAttribute(zlib(b""))),
        (
            "a block of nothing",
            4,
            Packed::InTheResourceFork(chunks_in_a_resource(&[zlib(b"")])),
        ),
    ] {
        let seen = VOLUMES.scanned(&written(vec![packed(method, 0, held)]).bytes);
        assert_named(&seen, &[], case);
    }
}

fn fork_whose_map_names_the_second_of_two(first: &[u8], second: &[u8]) -> Vec<u8> {
    const DATA_AT: usize = 256;
    let of_the_first = chunks_in_a_resource(&[zlib(first)]);
    let of_the_second = chunks_in_a_resource(&[zlib(second)]);
    let data_of = |fork: &[u8]| {
        let map_at = usize::try_from(word(fork, 4)).unwrap();
        (fork[DATA_AT..map_at].to_vec(), fork[map_at..].to_vec())
    };
    let (before, _) = data_of(&of_the_first);
    let (named, mut map) = data_of(&of_the_second);
    let reference = map.len() - 12;
    put_word(
        &mut map,
        reference + 4,
        u32::try_from(before.len()).unwrap(),
    );
    let mut fork = of_the_second[..DATA_AT].to_vec();
    let data_bytes = u32::try_from(before.len() + named.len()).unwrap();
    put_word(&mut fork, 4, data_bytes + 256);
    put_word(&mut fork, 8, data_bytes);
    [fork, before, named, map].concat()
}

#[test]
fn a_table_of_blocks_before_the_one_the_map_names_is_a_contradiction() {
    let second = text("second", 900);
    for (case, first) in [
        ("the reference unpacks none", text("first", 900)),
        ("the reference unpacks it", noise(8000)),
    ] {
        let fork = fork_whose_map_names_the_second_of_two(&first, &second);
        let file = packed(4, second.len(), Packed::InTheResourceFork(fork));
        let seen = VOLUMES.scanned(&written(vec![file]).bytes);
        assert_eq!(seen.times_holding(&second), 1, "{case}");
        assert_named(&seen, &[DAMAGED], case);
    }
}

#[test]
fn bytes_behind_the_end_of_a_block_are_named_whoever_unpacked_it() {
    for (case, bytes) in [("our own reading", 900), ("the reference", 8000)] {
        let contents = noise(bytes);
        for (behind, named) in [(&b"kept behind"[..], &[DAMAGED][..]), (&[0; 9], &[])] {
            let block = [&zlib(&contents), behind].concat();
            let fork = Packed::InTheResourceFork(chunks_in_a_resource(&[block]));
            let seen = VOLUMES.scanned(&written(vec![packed(4, bytes, fork)]).bytes);
            assert_ne!(seen.times_holding(&contents), 0, "{case}");
            assert_named(&seen, named, case);
        }
    }
}

#[test]
fn a_block_its_list_does_not_count_is_named_whoever_unpacked_the_others() {
    for bytes in [900, 8000] {
        let contents = noise(bytes);
        let blocks = [zlib(&contents), zlib(b"not counted")];
        let mut fork = chunks_in_a_resource(&blocks);
        put(&mut fork, 256 + 4, &1u32.to_le_bytes());
        let file = packed(4, bytes, Packed::InTheResourceFork(fork));
        let seen = VOLUMES.scanned(&written(vec![file]).bytes);
        assert_eq!(seen.times_holding(&contents), 1, "{bytes}");
        assert_named(&seen, &[DAMAGED], "one block too many");
    }
}

#[test]
fn a_stored_byte_more_than_declared_is_read_as_a_mark_and_as_content() {
    let contents = text("stored", 900);
    let marked = [&[0xcc], &contents[..]].concat();
    for (method, held) in [
        (1, Packed::InTheAttribute(marked.clone())),
        (9, Packed::InTheAttribute(marked.clone())),
        (
            10,
            Packed::InTheResourceFork(chunks_between_offsets(std::slice::from_ref(&marked))),
        ),
    ] {
        let seen = VOLUMES.scanned(&written(vec![packed(method, 900, held)]).bytes);
        assert_eq!(seen.times_holding(&contents), 1, "{method}");
        assert_eq!(seen.times_holding(&marked[..900]), 1, "{method}");
        assert_named(&seen, &[], "either way is read");
    }
}

#[test]
fn what_an_attribute_keeps_beside_content_packed_elsewhere_is_scanned() {
    let kept = text("beside", 60);
    let contents = text("packed", 900);
    let chunk = [&[0x06], &contents[..]].concat();
    let mut elsewhere = packed(8, 900, Packed::InTheAttribute(kept.clone()));
    elsewhere.resource = chunks_between_offsets(&[chunk]);
    let of_no_size = packed(3, 0, Packed::InTheAttribute(kept.clone()));
    for (case, file, named) in [
        ("in the resource fork", elsewhere, &[][..]),
        ("of no size", of_no_size, &[DAMAGED]),
    ] {
        let seen = VOLUMES.scanned(&written(vec![file]).bytes);
        assert_eq!(seen.times_holding(&kept), 1, "{case}");
        assert_named(&seen, named, case);
    }
}

#[test]
fn every_byte_of_a_header_node_nothing_reads_is_scanned() {
    let kept = text("in a header node", 60);
    let map_offset = offset_at(0, 2);
    let end_offset = offset_at(0, 3);
    for (case, at, offset, moved, named) in [
        ("reserved", 56, map_offset, MAP_OF_A_HEADER_AT, &[][..]),
        ("the user's", 130, map_offset, MAP_OF_A_HEADER_AT, &[]),
        ("before the map", 300, map_offset, 400, &[DAMAGED]),
        ("behind the map", 700, end_offset, 600, &[DAMAGED]),
    ] {
        let mut volume = written(vec![File::holding("f", b"contents")]);
        let node = volume.catalog.start;
        put(&mut volume.bytes, node + at, &kept);
        if offset == map_offset {
            let map = volume.bytes[node + MAP_OF_A_HEADER_AT];
            volume.bytes[node + MAP_OF_A_HEADER_AT] = 0;
            volume.bytes[node + moved] = map;
        }
        put_half(&mut volume.bytes, node + offset, moved);
        let seen = VOLUMES.scanned(&volume.bytes);
        let is_held = |object: &Vec<u8>| {
            object.len() < NODE && object.windows(kept.len()).any(|bytes| bytes == kept)
        };
        assert!(seen.objects.iter().any(is_held), "{case}");
        assert_named(&seen, named, case);
    }
}

#[test]
fn two_records_for_one_place_of_a_fork_are_named() {
    let data = text("in pieces", 30 * BLOCK);
    let mut volume = written(vec![File::holding("f", &data).in_pieces(30)]);
    let leaf = volume.extents.start + NODE;
    assert!(half(&volume.bytes, leaf + 10) > 1);
    let first = half(&volume.bytes, leaf + offset_at(0, 0));
    let second = half(&volume.bytes, leaf + offset_at(0, 1));
    let place = word(&volume.bytes, leaf + first + 8);
    put_word(&mut volume.bytes, leaf + second + 8, place);
    let seen = VOLUMES.scanned(&volume.bytes);
    assert!(seen.named().contains(&DAMAGED.to_owned()));
    let whole = File::holding("f", &text("whole", 30 * BLOCK)).in_pieces(30);
    assert_named(
        &VOLUMES.scanned(&written(vec![whole]).bytes),
        &[],
        "once each",
    );
}

#[test]
fn a_second_table_of_blocks_behind_the_first_is_a_contradiction() {
    let contents = text("first", 900);
    let mut fork = chunks_in_a_resource(&[zlib(&contents)]);
    let references = fork.len() - 12;
    let reference = fork[references..].to_vec();
    fork[references - 4..references - 2].copy_from_slice(&[0, 1]);
    fork.extend(reference);
    let file = packed(4, contents.len(), Packed::InTheResourceFork(fork));
    let seen = VOLUMES.scanned(&written(vec![file]).bytes);
    assert_eq!(seen.times_holding(&contents), 1);
    assert_named(&seen, &[DAMAGED], "two tables of blocks");
}

#[test]
fn only_sixteen_zeros_or_more_are_passed_over_before_content() {
    let kept = text("behind", 90);
    for (value, count, is_an_object) in [(0, 16, true), (0, 15, false), (7, 40, false)] {
        let mut volume = HfsPlusVolume::of(vec![File::holding("f", b"contents")]);
        volume.boot_blocks = vec![0; HEADER_AT];
        volume.behind_the_volume = [vec![value; count], kept.clone()].concat();
        let seen = VOLUMES.scanned(&hfs_plus_volume(&volume).bytes);
        assert_eq!(
            seen.times_holding(&kept) == 1,
            is_an_object,
            "{value} {count}"
        );
    }
}

#[test]
fn what_stands_behind_zeros_beside_the_volume_is_an_object_of_its_own() {
    let kept = text("behind zeros", 90);
    let mut volume = HfsPlusVolume::of(vec![File::holding("f", b"contents")]);
    volume.boot_blocks = vec![0; HEADER_AT];
    volume.behind_the_volume = [vec![0; 300], kept.clone()].concat();
    let mut bytes = hfs_plus_volume(&volume).bytes;
    put(&mut bytes, HEADER_AT + HEADER_BYTES + 700, &kept);
    let seen = VOLUMES.scanned(&bytes);
    assert_eq!(seen.times_holding(&kept), 1, "behind the volume");
    let is_behind_the_header = |object: &Vec<u8>| object.starts_with(&kept) && *object != kept;
    assert!(seen.objects.iter().any(is_behind_the_header));
}

#[test]
fn a_node_of_no_leaf_is_scanned_and_a_leaf_only_the_index_reaches_is_named() {
    let files = || {
        (0..60)
            .map(|number| File::holding(&format!("file {number:03}"), b"contents"))
            .collect()
    };
    let mut volume = written(files());
    let node_at = |tree: usize, node: u32| tree + NODE * usize::try_from(node).unwrap();
    let catalog = volume.catalog.start;
    let first = node_at(catalog, word(&volume.bytes, catalog + 24));
    let left_out = word(&volume.bytes, first);
    let next = word(&volume.bytes, node_at(catalog, left_out));
    let of_it = u32::try_from(half(&volume.bytes, node_at(catalog, left_out) + 10)).unwrap();
    put_word(&mut volume.bytes, first, next);
    let records = word(&volume.bytes, catalog + 20);
    put_word(&mut volume.bytes, catalog + 20, records - of_it);
    let place = node_at(catalog, left_out);
    let bytes = volume.bytes[place..place + NODE].to_vec();
    let seen = VOLUMES.scanned(&volume.bytes);
    assert_eq!(seen.times_holding(&bytes), 1);
    assert_named(&seen, &[DAMAGED], "a leaf only the index reaches");
}

#[test]
fn an_attribute_named_as_the_compression_of_a_plain_file_is_handed_on_once() {
    let kept = text("an attribute", 80);
    let file = File::holding("f", b"contents")
        .with_an_attribute("another", Value::InTheRecord(kept.clone()));
    let seen = VOLUMES.scanned(&written(vec![file]).bytes);
    assert_eq!(seen.times_holding(&kept), 1);
}
