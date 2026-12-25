#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/hfs_plus_volume.rs"]
#[allow(dead_code)]
mod hfs_plus_volume;
#[path = "modules/one_format_scans.rs"]
#[allow(dead_code)]
mod one_format_scans;

use debar_formats::{HFS_PLUS_VOLUMES, PARTITIONS_OF_ANY_KIND};
use debar_image::ObjectKind;
use debar_scan::Limits;
use hfs_plus_volume::{BLOCK, File, HEADER_AT, HfsPlusVolume, hfs_plus_volume};
use one_format_scans::OneFormat;

const MARK: [u8; 1] = *b"H";
const VOLUMES: OneFormat = OneFormat {
    modules: &[&HFS_PLUS_VOLUMES],
    for_any_kind: &[],
    typed_by: (1024, &MARK),
};
const WRAPPERS: OneFormat = OneFormat {
    typed_by: (1024, b"BD"),
    ..VOLUMES
};
const VOLUMES_WITHOUT_THE_FIRST_HEADER: OneFormat = OneFormat {
    typed_by: (1024, &[0; 2]),
    ..VOLUMES
};
const ALLOCATION_FIRST_BLOCK_AT: usize = 112 + 16;
const BYTES_IN_USE: &str = "Content(\"bytes-in-use\")";
const WRAPPED_BLOCK: usize = 512;
const WRAPPED_AT: usize = 4 * WRAPPED_BLOCK + 2 * WRAPPED_BLOCK;

fn volume() -> Vec<u8> {
    let mut volume = HfsPlusVolume::of(vec![File::holding("one", b"contents of one")]);
    volume.boot_blocks = vec![0; HEADER_AT];
    hfs_plus_volume(&volume).bytes
}

fn in_a_wrapper(volume: &[u8], mark: &[u8], bitmap_starts_at: u16, blocks: usize) -> Vec<u8> {
    let mut wrapper = vec![0; WRAPPED_AT];
    let mut put = |at: usize, bytes: &[u8]| {
        wrapper[HEADER_AT + at..HEADER_AT + at + bytes.len()].copy_from_slice(bytes);
    };
    put(0, b"BD");
    put(14, &bitmap_starts_at.to_be_bytes());
    put(20, &u32::try_from(WRAPPED_BLOCK).unwrap().to_be_bytes());
    put(28, &4u16.to_be_bytes());
    put(124, mark);
    put(126, &2u16.to_be_bytes());
    put(128, &u16::try_from(blocks).unwrap().to_be_bytes());
    wrapper.extend_from_slice(volume);
    wrapper
}

#[test]
fn a_volume_typed_as_one_without_a_header_to_read_is_named() {
    let seen = VOLUMES_WITHOUT_THE_FIRST_HEADER.scanned(&[0; 2 * BLOCK]);
    assert_eq!(seen.named(), ["DamagedStructure"]);
}

#[test]
fn a_partition_that_is_the_volume_is_handed_on_once() {
    let volume = volume();
    let seen = VOLUMES.scanned_typed_as(ObjectKind::AnyPartition, &volume);
    assert_eq!(seen.times_holding(&volume), 1);
    assert_eq!(seen.objects.len(), 1);
}

#[test]
fn a_volume_a_wrapper_holds_is_handed_on_as_far_as_the_wrapper_reaches() {
    let volume = volume();
    let blocks = volume.len() / WRAPPED_BLOCK;
    for (case, mark, bitmap_starts_at, said) in [
        ("an HFS+ volume", b"H+", 3, blocks),
        ("an HFSX volume", b"HX", 3, blocks),
        ("another bitmap start", b"H+", 4, blocks),
        ("more than there is", b"H+", 3, blocks + 40),
    ] {
        let wrapper = in_a_wrapper(&volume, mark, bitmap_starts_at, said);
        let seen = WRAPPERS.scanned_typed_as(ObjectKind::AnyPartition, &wrapper);
        assert_eq!(seen.objects, [wrapper, volume.clone()], "{case}");
    }
}

#[test]
fn a_volume_a_wrapper_holds_is_handed_on_whatever_mark_stands_before_it() {
    let volume = volume();
    for (case, said, mark) in [
        ("apfs", volume.len() / WRAPPED_BLOCK, b"NXSB\0\x10\0\0"),
        ("a wrapped volume of no blocks", 0, &[0; 8]),
    ] {
        let mut wrapper = in_a_wrapper(&volume, b"H+", 3, said);
        wrapper[32..40].copy_from_slice(mark);
        let seen = WRAPPERS.scanned_typed_as(ObjectKind::AnyPartition, &wrapper);
        assert_eq!(seen.objects, [wrapper, volume.clone()], "{case}");
    }
}

#[test]
fn a_partition_read_only_as_the_reference_reads_it_names_nothing() {
    const PARTITIONS: OneFormat = OneFormat {
        modules: &[&PARTITIONS_OF_ANY_KIND],
        for_any_kind: &[],
        typed_by: (1024, b"BD"),
    };
    let volume = volume();
    let wrapper = in_a_wrapper(&volume, b"H+", 3, volume.len() / WRAPPED_BLOCK);
    let seen = PARTITIONS.compared_within(&wrapper, &Limits::default());
    assert_eq!(seen.objects, Vec::<Vec<u8>>::new());
    assert_eq!(seen.named(), Vec::<String>::new());
}

#[test]
fn bytes_behind_a_volume_read_only_as_the_reference_reads_it_are_in_use() {
    let mut behind = HfsPlusVolume::of(vec![File::holding("one", b"contents of one")]);
    behind.boot_blocks = vec![0; HEADER_AT];
    let alone = hfs_plus_volume(&behind).bytes;
    let seen = VOLUMES.compared_within(&alone, &Limits::default());
    assert_eq!(seen.named(), Vec::<String>::new());
    behind.behind_the_volume = b"kept behind the volume".to_vec();
    let followed = hfs_plus_volume(&behind).bytes;
    let seen = VOLUMES.compared_within(&followed, &Limits::default());
    assert_eq!(seen.named(), [BYTES_IN_USE]);
}

#[test]
fn content_in_the_last_stretch_of_blocks_in_use_is_named() {
    let mut volume = HfsPlusVolume::of(vec![File::holding("one", &vec![7; BLOCK])]);
    volume.boot_blocks = vec![0; HEADER_AT];
    volume.blocks_of_nothing = vec![b"claimed by nobody".to_vec()];
    let mut file = hfs_plus_volume(&volume).bytes;
    let started_at = HEADER_AT + ALLOCATION_FIRST_BLOCK_AT;
    let first_block = u32::from_be_bytes(file[started_at..started_at + 4].try_into().unwrap());
    let bitmap = usize::try_from(first_block).unwrap() * BLOCK;
    file[bitmap..bitmap + BLOCK].fill(0xff);
    assert_eq!(VOLUMES.scanned(&file).named(), ["DamagedStructure"]);
}

#[test]
fn a_spare_header_that_describes_another_volume_is_scanned() {
    let mut file = volume();
    let spare_at = file.len() - 1024;
    file[spare_at + 272 + 19] ^= 1;
    file[spare_at + 80..spare_at + 92].copy_from_slice(b"kept in here");
    let seen = VOLUMES.scanned(&file);
    assert_eq!(seen.times_holding(&file[spare_at..]), 1);
}

#[test]
fn what_an_own_file_keeps_for_nobody_is_cut_where_nothing_is() {
    let one = b"behind the bits of the bitmap";
    let other = b"behind a piece of nothing";
    let whole_window = 4 * BLOCK - 2;
    let behind_the_zeros = whole_window - 64;
    for (case, padding, expected) in [
        ("zeros", 0, vec![15, whole_window, behind_the_zeros, BLOCK]),
        ("another value", 0xaa, vec![15, whole_window, BLOCK]),
    ] {
        let mut volume = HfsPlusVolume::of(vec![File::holding("one", b"contents of one")]);
        volume.boot_blocks = vec![0; HEADER_AT];
        volume.blocks_of_nothing = vec![vec![1; 4 * BLOCK]];
        let written = hfs_plus_volume(&volume);
        let mut file = written.bytes;
        let bitmap = file[written.allocation.clone()].to_vec();
        let used = usize::try_from(u32::from_be_bytes(
            file[HEADER_AT + 44..HEADER_AT + 48].try_into().unwrap(),
        ))
        .unwrap()
        .div_ceil(8);
        let starts_at = BLOCK;
        let region = starts_at..starts_at + 4 * BLOCK;
        file[region.clone()].fill(0);
        file[starts_at..starts_at + used].copy_from_slice(&bitmap[..used]);
        let unused = starts_at + used;
        file[unused..unused + 32].fill(padding);
        let first = unused + 64;
        file[first..first + one.len()].copy_from_slice(one);
        let second = starts_at + 3 * BLOCK;
        file[second..second + other.len()].copy_from_slice(other);
        let spare_at = file.len() - 1024;
        for header in [HEADER_AT, spare_at] {
            let fork = header + 112;
            file[fork..fork + 8].copy_from_slice(&(4 * 4096u64).to_be_bytes());
            file[fork + 12..fork + 16].copy_from_slice(&4u32.to_be_bytes());
            file[fork + 16..fork + 20].copy_from_slice(&1u32.to_be_bytes());
            file[fork + 20..fork + 24].copy_from_slice(&4u32.to_be_bytes());
        }
        let seen = VOLUMES.scanned(&file);
        let handed_on: Vec<_> = seen.objects.iter().map(Vec::len).collect();
        assert_eq!(handed_on, expected, "{case}");
    }
}
