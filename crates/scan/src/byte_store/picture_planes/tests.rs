#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;

use debar_formats::{
    Limit, MOST_PLANE_BYTES_OF_A_PICTURE, PicturePlanePages, ProducedBytesHeld, ProgramBuffers,
    StoreError,
};
use debar_matching::WorkMeter;
use debar_platform::threads::ThreadCount;

use crate::byte_store::buffer_pages::BUFFER_PAGES_KEPT_OPEN;
use crate::byte_store::{KeptBytes, KeptBytesSettings, WhenMemoryIsFull};
use crate::process_spill::ProcessSpill;
use crate::settings::DEFAULT_READ_AHEAD;

const PAGE: u64 = 4096;

fn kept_holding(most_held: u64) -> (KeptBytes, ProducedBytesHeld) {
    let held = ProducedBytesHeld::default();
    let kept = KeptBytes::new(
        WhenMemoryIsFull::Spill(ProcessSpill::in_directory(
            Path::new("/tmp"),
            ThreadCount::new(4).unwrap(),
        )),
        KeptBytesSettings {
            most_held: Some(most_held),
            kept_bound: None,
            refused_past: None,
            most_buffer_bytes: None,
            largest_buffer: None,
            most_chunks_spilled: None,
            pages_kept_open: DEFAULT_READ_AHEAD.pages(),
        },
        &held,
        WorkMeter::unlimited(),
    );
    (kept, held)
}

fn mark(plane: usize, page: u64) -> [u8; 8] {
    (page ^ (u64::try_from(plane).unwrap() << 40) ^ 0x5a5a_5a5a).to_le_bytes()
}

#[test]
fn planes_spilled_past_the_memory_held_read_back_as_written() {
    let (kept, held) = kept_holding(4 * PAGE);
    let pages = u64::try_from(BUFFER_PAGES_KEPT_OPEN).unwrap() * 3;
    let planes = kept
        .allocate_planes(&[pages * PAGE + 7, pages * PAGE - 3])
        .unwrap();
    for (index, plane) in planes.iter().enumerate() {
        for page in 0..pages {
            kept.write_plane(*plane, page * PAGE + 1, &mark(index, page))
                .unwrap();
        }
    }
    for (index, plane) in planes.iter().enumerate() {
        for page in 0..pages {
            let mut read = [0; 8];
            kept.read_plane(*plane, page * PAGE + 1, &mut read).unwrap();
            assert_eq!(read, mark(index, page), "plane {index} page {page}");
        }
    }
    assert!(held.bytes() <= 4 * PAGE);
    kept.free_planes_from(planes[0]);
}

#[test]
fn a_plane_is_read_and_written_only_within_its_length() {
    let (kept, _held) = kept_holding(64 * PAGE);
    let planes = kept.allocate_planes(&[10, 20]).unwrap();
    let mut read = [0; 4];
    assert!(kept.read_plane(planes[0], 8, &mut read).is_err());
    assert!(kept.write_plane(planes[1], 18, &[1, 2, 3]).is_err());
    kept.write_plane(planes[1], 0, &[9; 20]).unwrap();
    let mut first = [0; 10];
    kept.read_plane(planes[0], 0, &mut first).unwrap();
    assert_eq!(first, [0; 10]);
}

#[test]
fn planes_past_the_most_a_picture_keeps_are_refused() {
    let (kept, _held) = kept_holding(64 * PAGE);
    assert!(matches!(
        kept.allocate_planes(&[MOST_PLANE_BYTES_OF_A_PICTURE, 64 * 1024 * 1024]),
        Err(StoreError::Refused(Limit::PictureMemory))
    ));
}

#[test]
fn freed_planes_give_their_pages_back_to_the_buffers_after_them() {
    let (kept, _held) = kept_holding(64 * PAGE);
    let before = kept.allocate(4 * u32::try_from(PAGE).unwrap()).unwrap();
    let planes = kept.allocate_planes(&[3 * PAGE]).unwrap();
    kept.free_planes_from(planes[0]);
    let again = kept.allocate_planes(&[3 * PAGE]).unwrap();
    assert_eq!(again, planes);
    kept.free_planes_from(again[0]);
    kept.free_from(before);
}

#[test]
fn the_bookkeeping_of_planes_is_counted_once_with_the_table_it_moves() {
    let plane_bytes = 1_000_000_000;
    let alone = super::bookkeeping_held_for(0, plane_bytes);
    assert!(alone >= plane_bytes.div_ceil(PAGE) * 32);
    assert!(alone < plane_bytes.div_ceil(PAGE) * 33);
    let moved = super::bookkeeping_held_for(1000, plane_bytes) - alone;
    assert!((1000 * 32..1000 * 33).contains(&moved), "{moved}");
}
