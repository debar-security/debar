#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;

use debar_formats::{Limit, ProducedBytesHeld, StoreError, StoreFault};
use debar_platform::input::ObjectBytes;
use debar_platform::spill::Spill;

use super::open_pages::{OPEN_PAGES_BYTES, PAGES_KEPT_OPEN};
use super::{
    CHUNK_LENGTH, KeptBytes, KeptBytesSettings, MEMORY_THE_STORE_WORKS_IN, SEALED_SLOT_BYTES,
};

fn counting(length: usize) -> Vec<u8> {
    (0..length)
        .map(|at| u8::try_from(at % 251).unwrap())
        .collect()
}

fn a_spill() -> Arc<Spill> {
    Arc::new(Spill::in_directory(Path::new("/tmp"), NonZeroUsize::MIN))
}

fn kept_within(most_held: u64, spill: Option<Arc<Spill>>) -> (KeptBytes, ProducedBytesHeld) {
    let held = ProducedBytesHeld::default();
    let kept = KeptBytes::new(
        spill,
        KeptBytesSettings {
            most_held: Some(most_held),
            kept_bound: None,
        },
        &held,
    );
    (kept, held)
}

fn read_whole(unit: &dyn ObjectBytes) -> Vec<u8> {
    let mut whole = vec![0; usize::try_from(unit.length()).unwrap()];
    unit.read_at(0, &mut whole).unwrap();
    whole
}

#[test]
fn bytes_produced_within_memory_are_read_back_as_written_without_a_spill() {
    let (kept, held) = kept_within(12 * CHUNK_LENGTH, None);
    let bytes = counting(5 * 128 * 1024 + 17);

    let mut production = kept.store().produce().unwrap();
    production.write(&bytes).unwrap();
    let unit = production.finished();

    assert_eq!(read_whole(&*unit), bytes);
    assert_eq!(kept.chunks_spilled(), 0);
    assert_eq!(held.bytes(), 4 * CHUNK_LENGTH);
    drop(unit);
    assert_eq!(held.bytes(), 0);
    assert_eq!(kept.extent(), 0);
}

#[test]
fn bytes_beyond_memory_with_no_spill_are_refused_at_memory_produced_bytes() {
    let (kept, _held) = kept_within(0, None);

    let mut production = kept.store().produce().unwrap();
    let written = production.write(&counting(3 * 128 * 1024));

    assert!(matches!(
        written,
        Err(StoreError::Refused(Limit::MostProducedBytesHeld))
    ));
    drop(production);
    assert_eq!(kept.extent(), 0);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "the spill locks memory and reads /proc, which Miri cannot"
)]
fn bytes_beyond_memory_are_spilled_and_read_back_as_written_in_any_order() {
    let (kept, held) = kept_within(CHUNK_LENGTH + MEMORY_THE_STORE_WORKS_IN, Some(a_spill()));
    let outer = counting(3 * 128 * 1024 + 5);
    let inner: Vec<u8> = counting(6 * 128 * 1024 + 99).into_iter().rev().collect();

    let mut production = kept.store().produce().unwrap();
    production.write(&outer).unwrap();
    let outer_unit = production.finished();
    let mut production = kept.store().produce().unwrap();
    for piece in inner.chunks(10_000) {
        production.write(piece).unwrap();
    }
    let inner_unit = production.finished();
    let mut backwards = Vec::new();
    for at in (0..inner.len()).step_by(4097).rev() {
        let mut byte = [0];
        inner_unit
            .read_at(u64::try_from(at).unwrap(), &mut byte)
            .unwrap();
        backwards.push((at, byte[0]));
    }

    assert!(kept.chunks_spilled() > 0);
    assert_eq!(held.bytes(), CHUNK_LENGTH);
    assert_eq!(read_whole(&*outer_unit), outer);
    assert_eq!(read_whole(&*inner_unit), inner);
    assert!(backwards.iter().all(|(at, byte)| inner[*at] == *byte));
    drop(inner_unit);
    let mut production = kept.store().produce().unwrap();
    production.write(&inner).unwrap();
    let written_again = production.finished();
    assert_eq!(read_whole(&*written_again), inner);
    assert_eq!(read_whole(&*outer_unit), outer);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "the spill locks memory and reads /proc, which Miri cannot"
)]
fn memory_held_for_kept_bytes_is_given_back_to_the_spill_when_asked_and_read_back_alike() {
    let (kept, held) = kept_within(12 * CHUNK_LENGTH, Some(a_spill()));
    let bytes = counting(6 * 128 * 1024 + 3);
    let mut production = kept.store().produce().unwrap();
    production.write(&bytes).unwrap();
    let unit = production.finished();
    let store = kept.store();
    let held_before = held.bytes();
    let could_give_back = store.memory_it_can_give_back();

    store.give_back_memory(CHUNK_LENGTH + 1);

    assert_eq!(held_before, 5 * CHUNK_LENGTH);
    assert_eq!(could_give_back, held_before);
    assert_eq!(held.bytes(), 3 * CHUNK_LENGTH);
    assert!(kept.take_fault().is_none());
    assert_eq!(read_whole(&*unit), bytes);
}

#[test]
fn memory_held_without_a_spill_is_never_given_back() {
    let (kept, held) = kept_within(12 * CHUNK_LENGTH, None);
    let mut production = kept.store().produce().unwrap();
    production.write(&counting(6 * 128 * 1024)).unwrap();
    let _unit = production.finished();
    let store = kept.store();

    store.give_back_memory(CHUNK_LENGTH);

    assert_eq!(store.memory_it_can_give_back(), 0);
    assert_eq!(held.bytes(), 4 * CHUNK_LENGTH);
}

#[test]
fn a_unit_freed_below_a_live_one_is_reclaimed_when_the_one_above_it_is_freed() {
    let (kept, _held) = kept_within(16 * CHUNK_LENGTH, None);
    let mut production = kept.store().produce().unwrap();
    production.write(&counting(1000)).unwrap();
    let below = production.finished();
    let mut production = kept.store().produce().unwrap();
    production.write(&counting(2000)).unwrap();
    let above = production.finished();

    drop(below);
    let extent_with_the_one_above_live = kept.extent();
    drop(above);

    assert_eq!(extent_with_the_one_above_live, 3000);
    assert_eq!(kept.extent(), 0);
}

#[test]
fn a_production_dropped_before_it_finished_gives_its_bytes_back() {
    let (kept, _held) = kept_within(16 * CHUNK_LENGTH, None);
    let mut production = kept.store().produce().unwrap();
    production.write(&counting(300_000)).unwrap();

    drop(production);

    assert_eq!(kept.extent(), 0);
}

#[test]
fn a_second_production_while_one_is_being_produced_is_a_defect() {
    let (kept, _held) = kept_within(16 * CHUNK_LENGTH, None);
    let _first = kept.store().produce().unwrap();

    let second = kept.store().produce();

    assert!(matches!(
        second,
        Err(StoreError::Fault(StoreFault::ProducedWhileProducing))
    ));
}

#[test]
fn bytes_past_the_kept_bound_fail_the_scan_as_a_defect() {
    let held = ProducedBytesHeld::default();
    let kept = KeptBytes::new(
        None,
        KeptBytesSettings {
            most_held: None,
            kept_bound: Some(1000),
        },
        &held,
    );

    let mut production = kept.store().produce().unwrap();
    production.write(&counting(1000)).unwrap();
    let past = production.write(&[0]);

    assert!(matches!(
        past,
        Err(StoreError::Fault(StoreFault::BoundExceeded {
            kept_bound: 1000
        }))
    ));
}

#[test]
fn the_lengths_the_store_counts_are_the_spill_gates() {
    use debar_platform::spill::{CHUNK_BYTES, PAGE_BYTES, SLOT_BYTES};

    assert_eq!(CHUNK_LENGTH, u64::try_from(CHUNK_BYTES).unwrap());
    assert_eq!(SEALED_SLOT_BYTES, u64::try_from(SLOT_BYTES).unwrap());
    assert_eq!(
        OPEN_PAGES_BYTES,
        u64::try_from(PAGES_KEPT_OPEN * PAGE_BYTES).unwrap()
    );
}
