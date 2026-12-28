#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use acceptance::{instruction_counter, release_example, run, scratch_directory};

const MOST_INSTRUCTIONS_FOR_A_UNIT_OF_PROGRAM_WORK: u64 = 140;
const LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_PROGRAM_WORK: u64 = 10;
const LESS_WORK: u64 = 500_000;
const MORE_WORK: u64 = 2_000_000;
const MEASURED_AT_ONCE: usize = 4;
const HELD: &str = "held";
const SPILLED: &str = "spilled";
const LOOPS: [(&str, &str); 27] = [
    ("buffer-loads", HELD),
    ("buffer-stores", HELD),
    ("buffer-copies-of-a-byte", HELD),
    ("buffer-copies-of-a-byte", SPILLED),
    ("buffer-comparisons-of-a-byte", HELD),
    ("buffer-comparisons-of-a-byte", SPILLED),
    ("buffer-searches-of-few-bytes", HELD),
    ("buffer-pages-loaded", SPILLED),
    ("buffer-pages-stored", HELD),
    ("buffer-pages-stored", SPILLED),
    ("buffer-pages-copied", HELD),
    ("buffer-pages-copied", SPILLED),
    ("set-chains", HELD),
    ("set-chains", SPILLED),
    ("set-numbers-added", SPILLED),
    ("sets-made", HELD),
    ("map-keys-of-one-mix", HELD),
    ("map-keys-of-one-mix", SPILLED),
    ("map-long-keys-of-one-mix", HELD),
    ("map-long-keys-of-one-mix", SPILLED),
    ("map-large-entries-added", HELD),
    ("map-large-entries-added", SPILLED),
    ("map-keys-found", HELD),
    ("map-pointer-loads", HELD),
    ("map-pointers", HELD),
    ("map-values-moved", HELD),
    ("maps-made", HELD),
];

fn instructions(example: &Path, kind: &str, kept: &str, work: u64, into: &Path) -> u64 {
    let profile = into.join(format!("{kind}-{kept}-{work}.callgrind"));
    run(instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(example)
        .args([kind, kept, &work.to_string()]))
    .unwrap();
    std::fs::read_to_string(&profile)
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .unwrap()
}

#[test]
fn a_unit_of_program_work_on_a_scans_own_store_costs_at_most_what_two_units_of_scan_work_stand_for()
{
    let directory = scratch_directory("program-store-cost").unwrap();
    let example = release_example("program_store_cost").unwrap();
    let next = AtomicUsize::new(0);
    let mispriced = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..MEASURED_AT_ONCE {
            scope.spawn(|| {
                while let Some((kind, kept)) = LOOPS.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let counted = |work| instructions(&example, kind, kept, work, &directory);
                    let each = counted(MORE_WORK)
                        .saturating_sub(counted(LESS_WORK))
                        .div_ceil(MORE_WORK.saturating_sub(LESS_WORK));
                    let line = format!("{kind}, buffers {kept}: {each} instructions a unit");
                    println!("{line}");
                    if !(LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_PROGRAM_WORK
                        ..=MOST_INSTRUCTIONS_FOR_A_UNIT_OF_PROGRAM_WORK)
                        .contains(&each)
                    {
                        mispriced.lock().unwrap().push(line);
                    }
                }
            });
        }
    });
    assert_eq!(mispriced.into_inner().unwrap(), Vec::<String>::new());
}
