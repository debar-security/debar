#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::io;
use std::num::NonZeroUsize;
use std::path::PathBuf;

use debar_platform::spill::{
    CHUNK_BYTES, ChunkPlace, KeyPages, KeyPagesError, OpeningError, PAGE_BYTES, PAGES_PER_CHUNK,
    PageInChunk, SLOT_BYTES, SLOTS_PER_STEP, STEP_BYTES, SealedSlot, SealingError, Shortage,
    SpillSetupError, SpilledContent,
};

const PLACE: ChunkPlace = ChunkPlace {
    content: SpilledContent::StreamBytes,
    chunk: 0,
};

#[test]
fn a_slot_and_a_step_have_the_sizes_the_design_gives() {
    assert_eq!(SLOT_BYTES, 131_584);
    assert_eq!(STEP_BYTES, SLOTS_PER_STEP * 131_584);
    assert_eq!(STEP_BYTES, 16_842_752);
}

#[test]
fn a_page_index_is_within_its_chunk() {
    assert!(PageInChunk::new(PAGES_PER_CHUNK - 1).is_some());
    assert!(PageInChunk::new(PAGES_PER_CHUNK).is_none());
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot lock memory")]
fn an_empty_or_oversized_chunk_is_not_sealed() {
    let pages = KeyPages::up_to(NonZeroUsize::MIN).unwrap();
    let mut key = pages.key_for_a_scan().unwrap();
    let mut sealed = SealedSlot::new();

    for length in [0, CHUNK_BYTES + 1] {
        assert_eq!(
            key.seal_chunk(PLACE, &vec![1; length], &mut sealed),
            Err(SealingError::NotAChunk { length })
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot lock memory")]
fn a_page_is_opened_only_into_room_for_a_page() {
    let pages = KeyPages::up_to(NonZeroUsize::MIN).unwrap();
    let mut key = pages.key_for_a_scan().unwrap();
    let mut sealed = SealedSlot::new();
    let seal = key
        .seal_chunk(PLACE, &vec![7; CHUNK_BYTES], &mut sealed)
        .unwrap();
    let first = PageInChunk::new(0).unwrap();

    for length in [0, PAGE_BYTES + 1] {
        assert_eq!(
            key.open_page(&sealed, PLACE, seal, first, &mut vec![0; length]),
            Err(OpeningError::NotAPage { length })
        );
    }
    let mut opened = [0; PAGE_BYTES];
    key.open_page(&sealed, PLACE, seal, first, &mut opened)
        .unwrap();
    assert_eq!(opened, [7; PAGE_BYTES]);
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot lock memory")]
fn a_page_sealed_under_another_scans_key_does_not_open() {
    let pages = KeyPages::up_to(NonZeroUsize::new(2).unwrap()).unwrap();
    let mut sealing = pages.key_for_a_scan().unwrap();
    let other = pages.key_for_a_scan().unwrap();
    let mut sealed = SealedSlot::new();
    let seal = sealing.seal_chunk(PLACE, &[7; 100], &mut sealed).unwrap();
    let first = PageInChunk::new(0).unwrap();

    assert!(matches!(
        other.open_page(&sealed, PLACE, seal, first, &mut [0; 100]),
        Err(OpeningError::DoesNotOpen { .. })
    ));
    sealing
        .open_page(&sealed, PLACE, seal, first, &mut [0; 100])
        .unwrap();
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot lock memory")]
fn the_key_pages_hold_keys_for_the_scans_they_were_made_for_and_take_back_each_dropped_key() {
    let scans_at_once = NonZeroUsize::new(3).unwrap();
    let pages = KeyPages::up_to(scans_at_once).unwrap();
    let keys: Vec<_> = (0..3).map(|_| pages.key_for_a_scan().unwrap()).collect();

    assert!(matches!(
        pages.key_for_a_scan(),
        Err(KeyPagesError::EveryKeyTaken { .. })
    ));
    drop(keys);
    pages.key_for_a_scan().unwrap();
}

#[test]
fn a_spill_refused_for_want_of_locked_memory_descriptors_or_keys_is_a_shortage_and_other_refusals_are_not()
 {
    let lock_refused = |error| {
        SpillSetupError::KeyPages(KeyPagesError::Lock {
            reason: io::Error::from_raw_os_error(error),
        })
        .shortage()
    };
    let file_refused = |error| {
        SpillSetupError::SpillFile {
            path: PathBuf::from("spill"),
            reason: io::Error::from_raw_os_error(error),
        }
        .shortage()
    };

    assert_eq!(lock_refused(libc::EAGAIN), Some(Shortage::LockedMemory));
    assert_eq!(lock_refused(libc::ENOMEM), Some(Shortage::LockedMemory));
    assert_eq!(lock_refused(libc::EPERM), None);
    assert_eq!(file_refused(libc::EMFILE), Some(Shortage::FileDescriptors));
    assert_eq!(file_refused(libc::ENFILE), Some(Shortage::FileDescriptors));
    assert_eq!(file_refused(libc::EACCES), None);
    assert_eq!(
        SpillSetupError::KeyPages(KeyPagesError::EveryKeyTaken {
            scans_at_once: NonZeroUsize::MIN
        })
        .shortage(),
        Some(Shortage::SpillKeys)
    );
}
