#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;
use std::sync::Arc;

use debar_formats::{
    ByteStore, Limit, PagesMoved, ProducedBytesHeld, ProgramBuffer, ProgramBuffers, StoreError,
    StoreFault,
};
use debar_matching::WorkMeter;
use debar_platform::threads::ThreadCount;

use super::BUFFER_PAGES_KEPT_OPEN;
use crate::byte_store::{CHUNK_LENGTH, KeptBytes, KeptBytesSettings, WhenMemoryIsFull};
use crate::process_spill::ProcessSpill;
use crate::settings::DEFAULT_READ_AHEAD;

const PAGE: u32 = 4096;

fn a_spill() -> Arc<ProcessSpill> {
    ProcessSpill::in_directory(Path::new("/tmp"), ThreadCount::new(4).unwrap())
}

fn settings(most_held: u64) -> KeptBytesSettings {
    KeptBytesSettings {
        most_held: Some(most_held),
        kept_bound: None,
        refused_past: None,
        most_buffer_bytes: None,
        largest_buffer: None,
        most_chunks_spilled: None,
        pages_kept_open: DEFAULT_READ_AHEAD.pages(),
    }
}

fn kept_with(settings: KeptBytesSettings) -> (KeptBytes, ProducedBytesHeld) {
    let held = ProducedBytesHeld::default();
    let kept = KeptBytes::new(
        WhenMemoryIsFull::Spill(a_spill()),
        settings,
        &held,
        WorkMeter::unlimited(),
    );
    (kept, held)
}

fn page_mark(page: u32) -> [u8; 4] {
    (page ^ 0x5a5a_0000).to_le_bytes()
}

fn rewritten_after_its_page_spilled(kept: &KeptBytes) -> (Vec<u8>, Vec<u8>) {
    let pages = u32::try_from(BUFFER_PAGES_KEPT_OPEN).unwrap() * 3;
    let buffer = kept.allocate(pages * PAGE).unwrap();
    for page in 0..pages {
        kept.write(buffer, page * PAGE + 9, &page_mark(page))
            .unwrap();
    }
    kept.write(buffer, 9, b"REWRITTEN").unwrap();
    for page in (1..pages).rev() {
        kept.write(buffer, page * PAGE + 100, &page_mark(page))
            .unwrap();
    }
    let mut first = vec![0; 20];
    kept.read(buffer, 0, &mut first).unwrap();
    let mut every_mark = Vec::new();
    for page in 1..pages {
        let mut mark = [0; 4];
        kept.read(buffer, page * PAGE + 9, &mut mark).unwrap();
        every_mark.extend_from_slice(&mark);
        kept.read(buffer, page * PAGE + 100, &mut mark).unwrap();
        every_mark.extend_from_slice(&mark);
    }
    kept.free_from(buffer);
    (first, every_mark)
}

#[test]
#[cfg_attr(
    miri,
    ignore = "the spill locks memory and reads /proc, which Miri cannot"
)]
fn a_buffer_rewritten_at_an_earlier_offset_after_its_page_spilled_reads_back_the_rewrite() {
    let (kept, held) = kept_with(settings(0));

    let (first, _) = rewritten_after_its_page_spilled(&kept);

    let mut expected = vec![0; 20];
    expected[9..18].copy_from_slice(b"REWRITTEN");
    assert_eq!(first, expected);
    assert!(kept.pages_opened_from_the_spill() > 0);
    assert_eq!(held.bytes(), 0);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "the spill locks memory and reads /proc, which Miri cannot"
)]
fn each_read_and_write_says_how_many_pages_it_sealed_and_opened() {
    let (kept, _) = kept_with(settings(0));
    let open = u32::try_from(BUFFER_PAGES_KEPT_OPEN).unwrap();
    let buffer = kept.allocate((open + 2) * PAGE).unwrap();
    let written = |at: u32, bytes: &[u8]| kept.write(buffer, at, bytes).unwrap();
    let read = |page: u32| kept.read(buffer, page * PAGE, &mut [0]).unwrap();
    let moved = |sealed, opened| PagesMoved { sealed, opened };
    for page in 0..open {
        assert_eq!(written(page * PAGE, &[1]), PagesMoved::NONE, "{page}");
    }
    assert_eq!(read(0), PagesMoved::NONE);
    assert_eq!(written(open * PAGE, &[1]), moved(1, 0));
    assert_eq!(read(0), PagesMoved::NONE, "a page just used stays open");
    assert_eq!(read(1), moved(1, 1), "the one unused longest was sealed");
    assert_eq!(read(open + 1), PagesMoved::NONE, "a page never written");
    assert_eq!(written(3 * PAGE - 1, &[1, 1]), moved(2, 2));
    let (held, _) = kept_with(settings(u64::MAX));
    let buffer = held.allocate(40 * PAGE).unwrap();
    for page in 0..40 {
        assert_eq!(
            held.write(buffer, page * PAGE, &[1]).unwrap(),
            PagesMoved::NONE
        );
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "the spill locks memory and reads /proc, which Miri cannot"
)]
fn a_buffer_reads_back_the_same_bytes_whether_its_pages_are_held_or_spilled() {
    let (held_in_memory, _) = kept_with(settings(u64::MAX));
    let (spilled, _) = kept_with(settings(0));

    let from_memory = rewritten_after_its_page_spilled(&held_in_memory);
    let from_the_spill = rewritten_after_its_page_spilled(&spilled);

    assert_eq!(from_memory, from_the_spill);
    assert_eq!(held_in_memory.pages_opened_from_the_spill(), 0);
    assert!(spilled.pages_opened_from_the_spill() > 0);
}

#[test]
fn a_page_never_written_reads_as_zero_and_holds_no_memory() {
    let (kept, held) = kept_with(settings(u64::MAX));
    let buffer = kept.allocate(1 << 30).unwrap();

    let mut read = [0xff; 16];
    kept.read(buffer, (1 << 30) - 16, &mut read).unwrap();

    assert_eq!(read, [0; 16]);
    assert_eq!(held.bytes(), 0);
}

#[test]
fn many_one_byte_buffers_are_each_counted_as_a_whole_page() {
    let (kept, _) = kept_with(KeptBytesSettings {
        most_buffer_bytes: Some(10 * u64::from(PAGE)),
        ..settings(u64::MAX)
    });

    let made = (0..20).take_while(|_| kept.allocate(1).is_ok()).count();

    assert_eq!(made, 10);
    assert!(matches!(
        kept.allocate(1),
        Err(StoreError::Refused(Limit::ProgramBuffers))
    ));
    kept.free_from(ProgramBuffer(5));
    assert_eq!((0..20).take_while(|_| kept.allocate(1).is_ok()).count(), 5);
}

#[test]
fn a_buffer_larger_than_the_largest_file_is_that_limit_reached() {
    let (kept, _) = kept_with(KeptBytesSettings {
        largest_buffer: Some(100),
        ..settings(u64::MAX)
    });

    assert!(kept.allocate(100).is_ok());
    assert!(matches!(
        kept.allocate(101),
        Err(StoreError::Refused(Limit::LargestFile))
    ));
}

#[test]
fn buffers_and_produced_bytes_count_together_against_the_kept_bound() {
    let (kept, _) = kept_with(KeptBytesSettings {
        kept_bound: Some(2 * CHUNK_LENGTH),
        ..settings(u64::MAX)
    });
    let buffer = kept.allocate(1).unwrap();
    let mut production = kept.produce().unwrap();
    production
        .write(&vec![7; usize::try_from(CHUNK_LENGTH).unwrap()])
        .unwrap();
    production.write(&[7]).unwrap();
    drop(production.finished());

    assert!(matches!(
        kept.take_fault(),
        Some(StoreFault::BoundExceeded { .. })
    ));
    kept.free_from(buffer);
}

#[test]
fn freeing_a_runs_buffers_gives_back_the_memory_their_pages_held() {
    let (kept, held) = kept_with(settings(u64::MAX));
    let kept_before = kept.allocate(PAGE).unwrap();
    kept.write(kept_before, 0, &[1]).unwrap();
    let held_before = held.bytes();
    let first = kept.allocate(4 * PAGE).unwrap();
    for page in 0..4 {
        kept.write(first, page * PAGE, &[2]).unwrap();
    }

    assert_eq!(held.bytes(), held_before + 4 * u64::from(PAGE));
    kept.free_from(first);
    assert_eq!(held.bytes(), held_before);
    let mut read = [0];
    kept.read(kept_before, 0, &mut read).unwrap();
    assert_eq!(read, [1]);
}
