#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use debar_matching::{DecodingWork, UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL, WorkMeter};
use debar_platform::threads::{ThreadCount, each_in_parallel};

use crate::process_spill::ProcessSpill;
use crate::settings::DEFAULT_READ_AHEAD;
use debar_formats::{ByteStore, Limit, ProducedBytesHeld, StoreError, StoreFault};
use debar_platform::input::ObjectBytes;
use debar_platform::spill::{KeyPagesError, SpillSetupError};

use super::{CHUNK_LENGTH, KeptBytes, KeptBytesSettings, WhenMemoryIsFull};

fn counting(length: usize) -> Vec<u8> {
    (0..length)
        .map(|at| u8::try_from(at % 251).unwrap())
        .collect()
}

fn a_spill() -> Arc<ProcessSpill> {
    a_spill_for(4)
}

fn a_spill_for(scans_at_once: usize) -> Arc<ProcessSpill> {
    ProcessSpill::in_directory(Path::new("/tmp"), ThreadCount::new(scans_at_once).unwrap())
}

fn kept_within(most_held: u64, spill: Arc<ProcessSpill>) -> (KeptBytes, ProducedBytesHeld) {
    let held = ProducedBytesHeld::default();
    let kept = KeptBytes::new(
        WhenMemoryIsFull::Spill(spill),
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

fn read_whole(unit: &dyn ObjectBytes) -> Vec<u8> {
    let mut whole = vec![0; usize::try_from(unit.length()).unwrap()];
    unit.read_at(0, &mut whole).unwrap();
    whole
}

#[test]
fn bytes_produced_within_memory_are_read_back_as_written_without_a_spill() {
    let (kept, held) = kept_within(12 * CHUNK_LENGTH, a_spill());
    let bytes = counting(5 * 128 * 1024 + 17);

    let mut production = kept.produce().unwrap();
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
#[cfg_attr(
    miri,
    ignore = "the spill locks memory and reads /proc, which Miri cannot"
)]
fn bytes_produced_out_of_memory_hold_no_chunk_once_it_leaves_the_top() {
    let (kept, held) = kept_within(12 * CHUNK_LENGTH, a_spill());
    let bytes = counting(5 * 128 * 1024 + 17);

    let mut production = kept.produce_out_of_memory().unwrap();
    production.write(&bytes).unwrap();
    let unit = production.finished();

    assert_eq!(read_whole(&*unit), bytes);
    assert_eq!(held.bytes(), 0);
    assert_eq!(kept.chunks_spilled(), 4);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "the spill locks memory and reads /proc, which Miri cannot"
)]
fn bytes_beyond_memory_are_spilled_and_read_back_as_written_in_any_order() {
    let (kept, held) = kept_within(CHUNK_LENGTH, a_spill());
    let outer = counting(3 * 128 * 1024 + 5);
    let inner: Vec<u8> = counting(6 * 128 * 1024 + 99).into_iter().rev().collect();

    let mut production = kept.produce().unwrap();
    production.write(&outer).unwrap();
    let outer_unit = production.finished();
    let mut production = kept.produce().unwrap();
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
    let mut production = kept.produce().unwrap();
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
    let (kept, held) = kept_within(12 * CHUNK_LENGTH, a_spill());
    let bytes = counting(6 * 128 * 1024 + 3);
    let mut production = kept.produce().unwrap();
    production.write(&bytes).unwrap();
    let unit = production.finished();
    let store = &kept;
    let held_before = held.bytes();
    let could_give_back = store.memory_it_can_give_back();

    store.give_back_memory(CHUNK_LENGTH + 1);

    assert_eq!(held_before, 5 * CHUNK_LENGTH);
    assert_eq!(could_give_back, held_before);
    assert_eq!(held.bytes(), 3 * CHUNK_LENGTH);
    assert!(kept.take_fault().is_none());
    assert_eq!(read_whole(&*unit), bytes);
}

fn chunks_visited_giving_back_one_chunk_at_a_time(chunks: usize) -> u64 {
    let (kept, _held) = kept_within(u64::MAX / 2, a_spill());
    let mut production = kept.produce().unwrap();
    production
        .write(&counting(chunks * usize::try_from(CHUNK_LENGTH).unwrap()))
        .unwrap();
    let _unit = production.finished();
    while kept.memory_it_can_give_back() > 0 {
        kept.give_back_memory(1);
    }
    assert!(kept.take_fault().is_none());
    kept.chunks_visited_giving_back()
}

#[test]
#[cfg_attr(
    miri,
    ignore = "the spill locks memory and reads /proc, which Miri cannot"
)]
fn memory_given_back_one_chunk_at_a_time_visits_each_chunk_a_bounded_number_of_times() {
    let visited = chunks_visited_giving_back_one_chunk_at_a_time(64);
    let visited_for_twice_as_many = chunks_visited_giving_back_one_chunk_at_a_time(128);

    assert!(
        visited_for_twice_as_many < 3 * visited,
        "{visited} chunks visited for 64 given back one at a time, {visited_for_twice_as_many} for 128"
    );
}

#[test]
fn each_page_read_back_from_the_spill_is_charged_once_while_it_stays_open() {
    let held = ProducedBytesHeld::default();
    let work = WorkMeter::allowing(u64::MAX);
    let kept = KeptBytes::new(
        WhenMemoryIsFull::Spill(a_spill()),
        KeptBytesSettings {
            most_held: Some(0),
            kept_bound: None,
            refused_past: None,
            most_buffer_bytes: None,
            largest_buffer: None,
            most_chunks_spilled: None,
            pages_kept_open: DEFAULT_READ_AHEAD.pages(),
        },
        &held,
        work.clone(),
    );
    let bytes = counting(8 * 128 * 1024);
    let mut production = kept.produce().unwrap();
    production.write(&bytes).unwrap();
    let unit = production.finished();
    assert!(kept.chunks_spilled() > 0);
    let pages_of_the_first_chunk: u64 = 32;
    let mut page = [0u8; 4096];

    let before = work.spent();
    for index in 0..pages_of_the_first_chunk {
        unit.read_at(index * 4096, &mut page).unwrap();
    }
    let first_reads = work.spent() - before;
    for index in 0..pages_of_the_first_chunk {
        unit.read_at(index * 4096, &mut page).unwrap();
    }
    let reads_while_open = work.spent() - before - first_reads;

    assert_eq!(
        first_reads,
        pages_of_the_first_chunk * UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL
    );
    assert_eq!(reads_while_open, 0);
}

#[cfg(debug_assertions)]
#[test]
fn a_spill_made_to_compare_scans_reads_back_the_same_bytes_and_charges_no_page_it_opens() {
    let chunk = usize::try_from(CHUNK_LENGTH).unwrap();
    let read_back_and_written_into_again = |spill: Arc<ProcessSpill>| {
        let work = WorkMeter::allowing(u64::MAX);
        let kept = KeptBytes::new(
            WhenMemoryIsFull::Spill(spill),
            KeptBytesSettings {
                most_held: Some(0),
                kept_bound: None,
                refused_past: None,
                most_buffer_bytes: None,
                largest_buffer: None,
                most_chunks_spilled: None,
                pages_kept_open: DEFAULT_READ_AHEAD.pages(),
            },
            &ProducedBytesHeld::default(),
            work.clone(),
        );
        let mut below = kept.produce().unwrap();
        below.write(&counting(3 * chunk + chunk / 2)).unwrap();
        let below = below.finished();
        let mut above = kept.produce().unwrap();
        above.write(&counting(4 * chunk)).unwrap();
        drop(above.finished());
        let mut into_the_reopened_chunk = kept.produce().unwrap();
        into_the_reopened_chunk.write(&[7; 16]).unwrap();
        drop(into_the_reopened_chunk);
        let read_back = read_whole(below.as_ref());
        (read_back, kept.pages_opened_from_the_spill(), work.spent())
    };

    let (charged_bytes, charged_pages, charged) = read_back_and_written_into_again(a_spill());
    let (bytes, pages, uncharged) = read_back_and_written_into_again(
        ProcessSpill::opening_pages_uncharged_to_compare_scans(Path::new("/tmp"), ThreadCount::ONE),
    );

    assert_eq!(bytes, charged_bytes);
    assert!(pages > 0);
    assert_eq!(pages, charged_pages);
    assert_eq!(
        charged - uncharged,
        pages * UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL
    );
}

#[test]
fn a_page_read_back_while_another_meter_is_charged_spends_that_meter_and_not_the_scans() {
    let held = ProducedBytesHeld::default();
    let the_scans = WorkMeter::allowing(u64::MAX);
    let signature_trusts = WorkMeter::allowing(u64::MAX);
    let kept = KeptBytes::new(
        WhenMemoryIsFull::Spill(a_spill()),
        KeptBytesSettings {
            most_held: Some(0),
            kept_bound: None,
            refused_past: None,
            most_chunks_spilled: None,
            most_buffer_bytes: None,
            largest_buffer: None,
            pages_kept_open: DEFAULT_READ_AHEAD.pages(),
        },
        &held,
        the_scans.clone(),
    );
    let mut production = kept.produce().unwrap();
    production.write(&counting(8 * 128 * 1024)).unwrap();
    let unit = production.finished();
    assert!(kept.chunks_spilled() > 0);
    let mut page = [0u8; 4096];

    let scans_before = the_scans.spent();
    let previous = kept.charge_to(signature_trusts.clone());
    unit.read_at(0, &mut page).unwrap();
    kept.charge_to(previous);
    let scans_after_trusts_read = the_scans.spent();
    unit.read_at(4096, &mut page).unwrap();

    assert_eq!(scans_after_trusts_read, scans_before);
    assert_eq!(
        signature_trusts.spent(),
        UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL
    );
    assert_eq!(
        the_scans.spent() - scans_after_trusts_read,
        UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL
    );
}

#[test]
fn a_spilled_chunk_reopened_to_write_into_is_charged_for_every_page_it_opens() {
    let held = ProducedBytesHeld::default();
    let work = WorkMeter::allowing(u64::MAX);
    let kept = KeptBytes::new(
        WhenMemoryIsFull::Spill(a_spill()),
        KeptBytesSettings {
            most_held: Some(0),
            kept_bound: None,
            refused_past: None,
            most_buffer_bytes: None,
            largest_buffer: None,
            most_chunks_spilled: None,
            pages_kept_open: DEFAULT_READ_AHEAD.pages(),
        },
        &held,
        work.clone(),
    );
    let chunk = usize::try_from(CHUNK_LENGTH).unwrap();
    let mut below = kept.produce().unwrap();
    below.write(&counting(3 * chunk + chunk / 2)).unwrap();
    let below = below.finished();
    let mut above = kept.produce().unwrap();
    above.write(&counting(4 * chunk)).unwrap();
    let above = above.finished();
    assert!(kept.chunks_spilled() >= 4);
    drop(above);

    let before = work.spent();
    let mut written_into_the_reopened_chunk = kept.produce().unwrap();
    written_into_the_reopened_chunk.write(&[7; 16]).unwrap();
    let reopened = work.spent() - before;

    let for_the_bytes_kept = WorkMeter::unlimited();
    for_the_bytes_kept.charge_decoding(DecodingWork::Kept { bytes: 16 });
    let least = 32 * UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL + for_the_bytes_kept.spent();
    assert!((least..=least + 1).contains(&reopened), "{reopened}");
    drop(written_into_the_reopened_chunk);
    assert_eq!(read_whole(below.as_ref()), counting(3 * chunk + chunk / 2));
}

#[test]
fn a_unit_freed_below_a_live_one_is_reclaimed_when_the_one_above_it_is_freed() {
    let (kept, _held) = kept_within(16 * CHUNK_LENGTH, a_spill());
    let mut production = kept.produce().unwrap();
    production.write(&counting(1000)).unwrap();
    let below = production.finished();
    let mut production = kept.produce().unwrap();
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
    let (kept, _held) = kept_within(16 * CHUNK_LENGTH, a_spill());
    let mut production = kept.produce().unwrap();
    production.write(&counting(300_000)).unwrap();

    drop(production);

    assert_eq!(kept.extent(), 0);
}

#[test]
fn a_second_production_while_one_is_being_produced_is_a_defect() {
    let (kept, _held) = kept_within(16 * CHUNK_LENGTH, a_spill());
    let _first = kept.produce().unwrap();

    let second = kept.produce();

    assert!(matches!(
        second,
        Err(StoreError::Fault(StoreFault::ProducedWhileProducing))
    ));
}

#[test]
fn bytes_past_the_kept_bound_are_not_kept_and_fail_the_scan_once_finished() {
    let held = ProducedBytesHeld::default();
    let kept = KeptBytes::new(
        WhenMemoryIsFull::Spill(a_spill()),
        KeptBytesSettings {
            most_held: None,
            kept_bound: Some(1000),
            refused_past: None,
            most_buffer_bytes: None,
            largest_buffer: None,
            most_chunks_spilled: None,
            pages_kept_open: DEFAULT_READ_AHEAD.pages(),
        },
        &held,
        WorkMeter::unlimited(),
    );

    let mut production = kept.produce().unwrap();
    production.write(&counting(1000)).unwrap();
    production.write(&[0]).unwrap();
    let unit = production.finished();

    assert!(matches!(
        kept.take_fault(),
        Some(StoreFault::BoundExceeded { kept_bound: 1000 })
    ));
    assert!(unit.read_at(0, &mut [0u8; 1]).is_err());
}

#[test]
fn bytes_past_what_the_spill_space_keeps_are_refused_and_free_their_room_when_dropped() {
    let held = ProducedBytesHeld::default();
    let kept = KeptBytes::new(
        WhenMemoryIsFull::Spill(a_spill()),
        KeptBytesSettings {
            most_held: Some(0),
            kept_bound: None,
            refused_past: Some(3 * CHUNK_LENGTH),
            most_buffer_bytes: None,
            largest_buffer: None,
            most_chunks_spilled: None,
            pages_kept_open: DEFAULT_READ_AHEAD.pages(),
        },
        &held,
        WorkMeter::unlimited(),
    );

    let mut below = kept.produce().unwrap();
    below.write(&counting(2 * 128 * 1024)).unwrap();
    let below = below.finished();

    let mut past = kept.produce().unwrap();
    past.write(&counting(128 * 1024)).unwrap();
    assert!(matches!(
        past.write(&[0]),
        Err(StoreError::Refused(Limit::SpillSpace))
    ));
    drop(past);
    assert_eq!(kept.extent(), 2 * CHUNK_LENGTH);

    let mut within = kept.produce().unwrap();
    within.write(&counting(128 * 1024)).unwrap();
    let within = within.finished();
    assert_eq!(read_whole(within.as_ref()), counting(128 * 1024));
    assert_eq!(read_whole(below.as_ref()), counting(2 * 128 * 1024));
    assert!(kept.take_fault().is_none());
}

#[test]
fn bytes_that_could_not_be_kept_fail_nothing_when_their_production_is_dropped_unread() {
    let held = ProducedBytesHeld::default();
    let kept = KeptBytes::new(
        WhenMemoryIsFull::Spill(a_spill()),
        KeptBytesSettings {
            most_held: None,
            kept_bound: Some(1000),
            refused_past: None,
            most_buffer_bytes: None,
            largest_buffer: None,
            most_chunks_spilled: None,
            pages_kept_open: DEFAULT_READ_AHEAD.pages(),
        },
        &held,
        WorkMeter::unlimited(),
    );

    let mut production = kept.produce().unwrap();
    production.write(&counting(2000)).unwrap();
    drop(production);

    assert!(kept.take_fault().is_none());
}

#[test]
fn memory_asked_back_when_nothing_can_be_spilled_is_kept_and_fails_nothing() {
    let unspillable = ProcessSpill::in_directory(
        Path::new("/no-such-directory/for-the-spill"),
        ThreadCount::ONE,
    );
    let (kept, held) = kept_within(12 * CHUNK_LENGTH, unspillable);
    let bytes = counting(6 * 128 * 1024 + 3);
    let mut production = kept.produce().unwrap();
    production.write(&bytes).unwrap();
    let unit = production.finished();
    let held_before = held.bytes();

    kept.give_back_memory(CHUNK_LENGTH + 1);

    assert_eq!(held.bytes(), held_before);
    assert!(kept.take_fault().is_none());
    assert_eq!(read_whole(&*unit), bytes);
}

fn spilled_and_read_back(spill: &Arc<ProcessSpill>) -> bool {
    let (kept, _held) = kept_within(0, Arc::clone(spill));
    let bytes = counting(4 * 128 * 1024 + 11);
    let mut production = kept.produce().unwrap();
    production.write(&bytes).unwrap();
    let unit = production.finished();
    kept.chunks_spilled() > 0 && read_whole(&*unit) == bytes
}

#[test]
#[cfg_attr(
    miri,
    ignore = "the spill locks memory and reads /proc, which Miri cannot"
)]
fn a_scan_gives_its_spill_key_back_when_it_ends_so_the_next_one_spills() {
    let spill = a_spill_for(1);

    let first = spilled_and_read_back(&spill);
    let second = spilled_and_read_back(&spill);

    assert!(first && second);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "the spill locks memory and reads /proc, which Miri cannot"
)]
fn scans_on_several_threads_sharing_one_spill_each_spill() {
    let spill = a_spill();

    let spilled = each_in_parallel(&[(); 4], ThreadCount::new(4).unwrap(), |()| {
        spilled_and_read_back(&spill)
    })
    .unwrap();

    assert_eq!(spilled, [true; 4]);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "the spill locks memory and reads /proc, which Miri cannot"
)]
fn a_scan_holding_spilled_bytes_can_wait_for_another_threads_scan_that_spills() {
    let spill = a_spill_for(2);
    let (finished, waited_on) = mpsc::channel();
    let finished = Mutex::new(finished);
    let waited_on = Mutex::new(waited_on);
    let (holding_spilled, spilled_while_held) = mpsc::channel();
    let holding_spilled = Mutex::new(holding_spilled);
    let spilled_while_held = Mutex::new(spilled_while_held);

    let outcomes = each_in_parallel(
        &[Side::Holding, Side::WaitedOn],
        ThreadCount::new(2).unwrap(),
        |side| match side {
            Side::Holding => {
                let (holding, _held) = kept_within(0, Arc::clone(&spill));
                let mut production = holding.produce().unwrap();
                production.write(&counting(4 * 128 * 1024)).unwrap();
                let _unit = production.finished();
                holding_spilled.lock().unwrap().send(()).unwrap();
                let other_finished = waited_on
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(60));
                holding.chunks_spilled() > 0 && other_finished == Ok(true)
            }
            Side::WaitedOn => {
                let holding = spilled_while_held
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(60));
                if holding.is_err() {
                    return false;
                }
                let spilled = spilled_and_read_back(&spill);
                finished.lock().unwrap().send(spilled).unwrap();
                spilled
            }
        },
    )
    .unwrap();

    assert_eq!(outcomes, [true, true]);
}

enum Side {
    Holding,
    WaitedOn,
}

#[test]
#[cfg_attr(
    miri,
    ignore = "the spill locks memory and reads /proc, which Miri cannot"
)]
fn a_scan_started_inside_one_holding_spilled_bytes_on_the_same_thread_spills_too() {
    let spill = a_spill_for(2);
    let (outer, _outer_held) = kept_within(0, Arc::clone(&spill));
    let mut production = outer.produce().unwrap();
    production.write(&counting(4 * 128 * 1024)).unwrap();
    let _outer_unit = production.finished();

    let inner = spilled_and_read_back(&spill);

    assert!(outer.chunks_spilled() > 0);
    assert!(inner);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "the spill locks memory and reads /proc, which Miri cannot"
)]
fn a_scan_that_spills_while_every_spill_key_is_taken_fails_at_once_once_its_bytes_are_finished() {
    let spill = a_spill_for(1);
    let (outer, _outer_held) = kept_within(0, Arc::clone(&spill));
    let mut production = outer.produce().unwrap();
    production.write(&counting(4 * 128 * 1024)).unwrap();
    let _outer_unit = production.finished();
    let (inner, _inner_held) = kept_within(0, Arc::clone(&spill));

    let mut production = inner.produce().unwrap();
    production.write(&counting(4 * 128 * 1024)).unwrap();
    let inner_unit = production.finished();

    assert!(outer.chunks_spilled() > 0);
    assert!(inner_unit.read_at(0, &mut [0u8; 1]).is_err());
    assert!(matches!(
        inner.take_fault(),
        Some(StoreFault::SpillNotSetUp(SpillSetupError::KeyPages(
            KeyPagesError::EveryKeyTaken { .. }
        )))
    ));
}

fn disk_full(fault: Option<&StoreFault>) -> bool {
    matches!(
        fault,
        Some(StoreFault::SpillNotWritten(
            debar_platform::spill::SpillWriteError::DiskFull { .. }
        ))
    )
}

fn holding_chunks_on_a_full_disk() -> (KeptBytes, Rc<dyn ObjectBytes>) {
    let (kept, _held) = kept_within(12 * CHUNK_LENGTH, a_spill());
    let mut production = kept.produce().unwrap();
    production.write(&counting(6 * 128 * 1024 + 3)).unwrap();
    let unit = production.finished();
    kept.failing_every_spill_on_a_full_disk();
    (kept, unit)
}

#[test]
fn room_made_for_admitted_content_carries_the_spill_fault_that_stopped_it() {
    let (kept, _unit) = holding_chunks_on_a_full_disk();

    let made = kept.make_room_for_admitted(CHUNK_LENGTH + 1);

    assert!(disk_full(made.as_ref().err()));
}

#[test]
fn memory_given_back_for_optional_work_on_a_full_disk_records_no_fault() {
    let (kept, unit) = holding_chunks_on_a_full_disk();

    kept.give_back_memory(CHUNK_LENGTH + 1);

    assert!(kept.take_fault().is_none());
    assert_eq!(unit.length(), 6 * 128 * 1024 + 3);
}

#[test]
fn a_production_finished_after_a_spill_fault_fails_the_scan_even_if_nothing_reads_it() {
    let (kept, _held) = kept_within(0, a_spill());
    kept.failing_every_spill_on_a_full_disk();
    let mut production = kept.produce().unwrap();
    production.write(&counting(4 * 128 * 1024)).unwrap();

    let _unit = production.finished();

    assert!(disk_full(kept.take_fault().as_ref()));
}

#[test]
fn a_production_dropped_unfinished_after_a_spill_fault_fails_nothing() {
    let (kept, _held) = kept_within(0, a_spill());
    kept.failing_every_spill_on_a_full_disk();
    let mut production = kept.produce().unwrap();
    production.write(&counting(4 * 128 * 1024)).unwrap();

    drop(production);

    assert!(kept.take_fault().is_none());
}

#[test]
#[cfg_attr(
    miri,
    ignore = "the spill locks memory and reads /proc, which Miri cannot"
)]
fn a_unit_written_over_a_freed_longer_one_keeps_none_of_its_bytes_and_spills_with_a_zero_tail() {
    let (kept, _held) = kept_within(0, a_spill());
    let mut longer = kept.produce().unwrap();
    longer.write(&vec![0xaa; 128 * 1024 + 1000]).unwrap();
    drop(longer.finished());
    let shorter_bytes = counting(3000);
    let mut shorter = kept.produce().unwrap();
    shorter.write(&shorter_bytes).unwrap();
    let shorter = shorter.finished();

    let chunk = kept.chunk_spilled_and_read_back(0).unwrap();

    assert_eq!(read_whole(&*shorter), shorter_bytes);
    assert_eq!(chunk.len(), 128 * 1024);
    assert_eq!(chunk[..3000], shorter_bytes[..]);
    assert!(chunk[3000..].iter().all(|byte| *byte == 0));
}

fn kept_spilling_none(most_held: u64) -> (KeptBytes, ProducedBytesHeld) {
    let held = ProducedBytesHeld::default();
    let no_spill_directory = Path::new("/nonexistent/debar-no-spill");
    let kept = KeptBytes::new(
        WhenMemoryIsFull::Spill(ProcessSpill::in_directory(
            no_spill_directory,
            ThreadCount::ONE,
        )),
        KeptBytesSettings {
            most_held: Some(most_held),
            kept_bound: None,
            refused_past: None,
            most_chunks_spilled: Some(0),
            most_buffer_bytes: None,
            largest_buffer: None,
            pages_kept_open: DEFAULT_READ_AHEAD.pages(),
        },
        &held,
        WorkMeter::unlimited(),
    );
    (kept, held)
}

#[test]
fn bytes_produced_out_of_memory_stay_in_memory_when_the_spill_space_keeps_nothing() {
    let (kept, _held) = kept_spilling_none(16 * CHUNK_LENGTH);
    let bytes = counting(4 * 128 * 1024 + 5);

    let mut production = kept.produce_out_of_memory().unwrap();
    production.write(&bytes).unwrap();
    assert!(production.kept_whole().is_ok());
    let unit = production.finished();

    assert!(kept.take_fault().is_none(), "no spill was tried");
    assert_eq!(read_whole(unit.as_ref()), bytes);
}

#[test]
fn bytes_neither_memory_nor_the_spill_space_keeps_are_refused_by_the_spill_space() {
    let (kept, _held) = kept_spilling_none(0);

    let mut production = kept.produce().unwrap();
    let refused = production.write(&counting(6 * 128 * 1024));

    assert!(matches!(
        refused,
        Err(StoreError::Refused(Limit::SpillSpace))
    ));
    drop(production);
    assert!(kept.take_fault().is_none(), "no spill was tried");
}

#[test]
fn a_spill_slot_whose_seal_failed_is_given_back_for_the_next_spill() {
    let held = ProducedBytesHeld::default();
    let kept = KeptBytes::new(
        WhenMemoryIsFull::Spill(a_spill()),
        KeptBytesSettings {
            most_held: Some(0),
            kept_bound: None,
            refused_past: None,
            most_chunks_spilled: Some(1),
            most_buffer_bytes: None,
            largest_buffer: None,
            pages_kept_open: DEFAULT_READ_AHEAD.pages(),
        },
        &held,
        WorkMeter::unlimited(),
    );
    kept.failing_every_spill_on_a_full_disk();
    let mut failed = kept.produce().unwrap();
    failed.write(&counting(3 * 128 * 1024)).unwrap();
    assert!(failed.kept_whole().is_err(), "the seal failed");
    drop(failed);
    kept.spills_succeeding_again();

    let mut production = kept.produce().unwrap();
    production.write(&counting(3 * 128 * 1024)).unwrap();

    assert!(
        production.kept_whole().is_ok(),
        "the one slot is still there to spill into"
    );
    drop(production.finished());
    assert!(kept.take_fault().is_none());
}

#[test]
fn a_store_that_refuses_when_memory_is_full_keeps_within_memory_and_never_spills() {
    let held = ProducedBytesHeld::default();
    let most_held = 4 * CHUNK_LENGTH;
    let kept = KeptBytes::new(
        WhenMemoryIsFull::Refuse(debar_formats::Limit::ExtraSize),
        KeptBytesSettings {
            most_held: Some(most_held),
            kept_bound: None,
            refused_past: None,
            most_chunks_spilled: None,
            most_buffer_bytes: None,
            largest_buffer: None,
            pages_kept_open: DEFAULT_READ_AHEAD.pages(),
        },
        &held,
        WorkMeter::allowing(u64::MAX),
    );
    let fits = counting(usize::try_from(4 * CHUNK_LENGTH).unwrap());

    let mut production = kept.produce().unwrap();
    production.write(&fits).unwrap();
    let unit = production.finished();
    assert_eq!(read_whole(&*unit), fits);
    assert_eq!(held.bytes(), 4 * CHUNK_LENGTH);
    assert_eq!(kept.memory_it_can_give_back(), 0);
    drop(unit);
    assert_eq!(held.bytes(), 0);

    let too_much = counting(usize::try_from(5 * CHUNK_LENGTH).unwrap());
    let mut production = kept.produce().unwrap();
    assert!(matches!(
        production.write(&too_much),
        Err(StoreError::Refused(debar_formats::Limit::ExtraSize))
    ));
    drop(production);
    assert_eq!(kept.chunks_spilled(), 0);
    assert_eq!(held.bytes(), 0);
    assert!(kept.take_fault().is_none());
}

#[test]
#[cfg_attr(
    miri,
    ignore = "the spill locks memory and reads /proc, which Miri cannot"
)]
fn a_unit_being_produced_is_read_back_as_written_wherever_its_bytes_lie() {
    let held = ProducedBytesHeld::default();
    let work = WorkMeter::allowing(u64::MAX);
    let kept = KeptBytes::new(
        WhenMemoryIsFull::Spill(a_spill()),
        KeptBytesSettings {
            most_held: Some(CHUNK_LENGTH),
            kept_bound: None,
            refused_past: None,
            most_chunks_spilled: None,
            most_buffer_bytes: None,
            largest_buffer: None,
            pages_kept_open: DEFAULT_READ_AHEAD.pages(),
        },
        &held,
        work.clone(),
    );
    let mut below = kept.produce().unwrap();
    below.write(&counting(1000)).unwrap();
    let below = below.finished();
    let bytes: Vec<u8> = counting(6 * 128 * 1024 + 77).into_iter().rev().collect();
    let mut production = kept.produce().unwrap();
    for piece in bytes.chunks(50_000) {
        production.write(piece).unwrap();
    }
    assert!(kept.chunks_spilled() > 0);

    let spilled_page_at = 2 * CHUNK_LENGTH + 4096 - 1000;
    let before = work.spent();
    let mut spilled_page = [0u8; 4096];
    production
        .read_back(spilled_page_at, &mut spilled_page)
        .unwrap();
    let opening_a_spilled_page = work.spent() - before;
    for at in (0..bytes.len() - 300).step_by(9_973) {
        let mut read = [0u8; 300];
        production
            .read_back(u64::try_from(at).unwrap(), &mut read)
            .unwrap();
        assert_eq!(read, bytes[at..at + 300], "at {at}");
    }
    let mut past_the_end = [0u8; 2];
    let beyond = production.read_back(u64::try_from(bytes.len() - 1).unwrap(), &mut past_the_end);

    let spilled_page_at = usize::try_from(spilled_page_at).unwrap();
    assert_eq!(spilled_page, bytes[spilled_page_at..spilled_page_at + 4096]);
    assert_eq!(
        opening_a_spilled_page,
        UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL
    );
    assert!(beyond.is_err());
    assert_eq!(read_whole(&*production.finished()), bytes);
    assert_eq!(read_whole(&*below), counting(1000));
}

#[test]
fn bytes_kept_before_a_write_fails_on_a_full_disk_count_toward_the_most_kept() {
    let (kept, _held) = kept_within(0, a_spill());
    let mut production = kept.produce().unwrap();
    kept.failing_every_spill_on_a_full_disk();

    production.write(&counting(6 * 128 * 1024)).unwrap();
    let _unit = production.finished();

    assert!(disk_full(kept.take_fault().as_ref()));
    assert_eq!(kept.most_bytes_kept(), 2 * CHUNK_LENGTH);
}
