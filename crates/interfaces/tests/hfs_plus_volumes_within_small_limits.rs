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

use debar_formats::HFS_PLUS_VOLUMES;
use debar_scan::{ExtraContentLimits, Limits, ScanTime};
use hfs_plus_records::{COUNT_OF_BLOCKS_AT, put, put_half, put_word};
use hfs_plus_volume::{
    BLOCK, File, HEADER_AT, HfsPlusVolume, NODE, Packed, Value, hfs_plus_volume,
};
use one_format_scans::{OneFormat, Scanned};

const MARK: [u8; 1] = *b"H";
const VOLUMES: OneFormat = OneFormat {
    modules: &[&HFS_PLUS_VOLUMES],
    for_any_kind: &[],
    typed_by: (1024, &MARK),
};
const EXTRA_SIZE: &str = "ExtraSize";
const EXTENTS_FORK_AT: usize = 192;

fn text(of: &str, bytes: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of {of}\n").into_bytes())
        .take(bytes)
        .collect()
}

fn written(files: Vec<File>) -> Vec<u8> {
    let mut volume = HfsPlusVolume::of(files);
    volume.boot_blocks = vec![0; HEADER_AT];
    hfs_plus_volume(&volume).bytes
}

fn holding_extra_content_of(volume: &[u8], most_bytes_held: u64) -> Scanned {
    let limits = Limits {
        extra_content: ExtraContentLimits {
            most_bytes_held,
            ..ExtraContentLimits::default()
        },
        ..Limits::default()
    };
    VOLUMES.scanned_within(volume, &limits)
}

fn files_in_many_pieces() -> Vec<u8> {
    written(
        (0..12)
            .map(|number| {
                let name = format!("file {number:02}");
                File::holding(&name, &text(&name, 30 * BLOCK)).in_pieces(30)
            })
            .collect(),
    )
}

#[test]
fn want_of_room_for_a_list_is_named() {
    let volume = files_in_many_pieces();
    for (case, most_bytes_held) in [
        ("the list of the further extents", 400),
        ("the list of the pieces of a fork", 128),
        ("the list of the pieces of the last fork", 7_072),
        ("the list of the nodes of a tree", 32),
    ] {
        let named = holding_extra_content_of(&volume, most_bytes_held).named();
        assert!(named.contains(&EXTRA_SIZE.to_owned()), "{case}: {named:?}");
    }
}

#[test]
fn a_fork_there_is_no_room_to_list_never_passes_as_scanned() {
    let contents = text("scattered", 400 * BLOCK);
    let mut volume = written(vec![File::holding("scattered", &contents).in_pieces(400)]);
    let spare_at = volume.len() - 1024;
    for header in [HEADER_AT, spare_at] {
        put(&mut volume, header + 2, &[0, 5]);
    }
    for most_bytes_held in (1..=300).map(|step| step * 128) {
        let seen = holding_extra_content_of(&volume, most_bytes_held);
        assert!(
            seen.times_holding(&contents) == 1 || !seen.named().is_empty(),
            "{most_bytes_held}"
        );
    }
}

#[test]
fn a_volume_there_is_no_room_to_check_is_named_for_that_alone() {
    let volume = written(
        (0..300)
            .map(|number| File::holding(&format!("file {number:03}"), b""))
            .collect(),
    );
    assert_eq!(
        holding_extra_content_of(&volume, 200_000).named(),
        Vec::<String>::new()
    );
    for most_bytes_held in [1_000, 4_000, 10_000] {
        assert_eq!(
            holding_extra_content_of(&volume, most_bytes_held).named(),
            [EXTRA_SIZE],
            "{most_bytes_held}"
        );
    }
}

#[test]
fn want_of_room_is_never_taken_for_damage() {
    let packed_in_attributes = written(
        (0..200)
            .map(|number| {
                let name = format!("file {number:03}");
                let contents = text(&name, 300);
                let stored = [&[0xff], contents.as_slice()].concat();
                File::compressed(&name, 3, contents.len(), Packed::InTheAttribute(stored))
            })
            .collect(),
    );
    for (case, volume) in [
        ("further extents", files_in_many_pieces()),
        ("compressed files", packed_in_attributes),
    ] {
        for most_bytes_held in (1..=1600).map(|step| step * 16) {
            let named = holding_extra_content_of(&volume, most_bytes_held).named();
            assert!(
                !named.contains(&"DamagedStructure".to_owned()),
                "{case}, {most_bytes_held}: {named:?}"
            );
        }
    }
}

#[test]
fn want_of_room_for_the_compression_attributes_is_named() {
    let volume = written(
        (0..200)
            .map(|number| {
                File::compressed(
                    &format!("file {number:03}"),
                    5,
                    3,
                    Packed::InTheAttribute(vec![1, 2, 3]),
                )
            })
            .collect(),
    );
    let named = holding_extra_content_of(&volume, 256).named();
    assert!(named.contains(&EXTRA_SIZE.to_owned()), "{named:?}");
}

#[test]
fn an_attribute_there_is_no_room_to_keep_is_named() {
    let volume = written(vec![
        File::holding("one", &text("one", 50))
            .with_an_attribute("big", Value::InTheRecord(text("value", 3_000))),
    ]);
    let seen = holding_extra_content_of(&volume, 1_024);
    assert_eq!(seen.named(), [EXTRA_SIZE]);
    assert_eq!(seen.times_holding(&text("one", 50)), 1);
    assert_eq!(seen.times_holding(&text("value", 3_000)), 0);
}

#[test]
fn content_left_for_want_of_added_scan_time_is_named() {
    let volume = written(vec![
        File::holding("one", &text("one", 50))
            .with_an_attribute("big", Value::InTheRecord(text("value", 3_000))),
    ]);
    let limits = Limits {
        extra_content: ExtraContentLimits {
            longest_added_scan: ScanTime::from_milliseconds(0),
            ..ExtraContentLimits::default()
        },
        ..Limits::default()
    };
    let seen = VOLUMES.scanned_within(&volume, &limits);
    assert_eq!(seen.named(), ["AddedScanTime"]);
    assert_eq!(seen.times_holding(&text("one", 50)), 1);
}

fn extents_tree_of(records: usize) -> Vec<u8> {
    const IN_A_NODE: usize = 50;
    const RECORD_BYTES: usize = 76;
    let leaves = records.div_ceil(IN_A_NODE);
    let mut tree = vec![0; (leaves + 1) * NODE];
    tree[8] = 1;
    put_half(&mut tree, 10, 3);
    put_word(&mut tree, 20, u32::try_from(records).unwrap());
    put_word(&mut tree, 24, 1);
    put_half(&mut tree, 32, NODE);
    put_half(&mut tree, 34, 10);
    put_word(&mut tree, 36, u32::try_from(leaves + 1).unwrap());
    for leaf in 0..leaves {
        let node = &mut tree[(leaf + 1) * NODE..(leaf + 2) * NODE];
        let held = IN_A_NODE.min(records - leaf * IN_A_NODE);
        if leaf + 1 < leaves {
            put_word(node, 0, u32::try_from(leaf + 2).unwrap());
        }
        node[8] = 0xff;
        node[9] = 1;
        put_half(node, 10, held);
        for index in 0..=held {
            let at = 14 + index * RECORD_BYTES;
            put_half(node, NODE - 2 * (index + 1), at);
            if index < held {
                put_half(node, at, 10);
                let number = 1_000 + leaf * IN_A_NODE + index;
                put_word(node, at + 4, u32::try_from(number).unwrap());
            }
        }
    }
    tree
}

#[test]
fn bytes_in_use_are_not_learned_without_room_for_the_further_extents() {
    let mut file = written(vec![File::holding("one", &text("one", 50))]);
    let seen = VOLUMES.compared_within(&file, &Limits::default());
    assert_eq!(seen.named(), Vec::<String>::new());
    let tree = extents_tree_of(9_000);
    let spare_at = file.len() - 1024;
    file[spare_at..spare_at + 512].fill(0);
    let first = u32::try_from(file.len() / BLOCK).unwrap();
    let blocks = u32::try_from(tree.len() / BLOCK).unwrap();
    file.extend(&tree);
    file.resize(file.len() + BLOCK, 0);
    put_word(
        &mut file,
        HEADER_AT + COUNT_OF_BLOCKS_AT,
        first + blocks + 1,
    );
    let fork = HEADER_AT + EXTENTS_FORK_AT;
    put(
        &mut file,
        fork,
        &u64::try_from(tree.len()).unwrap().to_be_bytes(),
    );
    put_word(&mut file, fork + 12, blocks);
    put_word(&mut file, fork + 16, first);
    put_word(&mut file, fork + 20, blocks);
    let spare_at = file.len() - 1024;
    file.copy_within(HEADER_AT..HEADER_AT + 512, spare_at);
    let seen = VOLUMES.compared_within(&file, &Limits::default());
    assert_eq!(seen.named(), ["Content(\"account-of-what-was-scanned\")"]);
}
