#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

#[allow(dead_code, clippy::indexing_slicing)]
#[path = "../../crates/formats/tests/modules/bzip2_blocks.rs"]
mod bzip2_blocks;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use bzip2_blocks::bzip2_of;
use flate2::Compression;
use flate2::write::DeflateEncoder;

use acceptance::{instruction_counter, release_example, run, scratch_directory};

const MOST_INSTRUCTIONS_FOR_A_UNIT_OF_PROGRAM_WORK: u64 = 140;
const LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_PROGRAM_WORK: u64 = 10;
const LESS_WORK: u64 = 500_000;
const MORE_WORK: u64 = 2_000_000;
const MEASURED_AT_ONCE: usize = 4;
const HELD: &str = "held";
const SPILLED: &str = "spilled";
const LOOPS: [(&str, &str); 41] = [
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
    ("shortest-pipes-made", HELD),
    ("shortest-pipes-made", SPILLED),
    ("pipe-pointers", HELD),
    ("pipe-places", HELD),
    ("pipe-copies-of-the-input", HELD),
    ("lzma-copies", HELD),
    ("lzma-copies", SPILLED),
    ("lzma-literals", HELD),
    ("lzma-streams-opened", HELD),
    ("lzma-one-byte-in", HELD),
    (INFLATE_MARKERS, HELD),
    (INFLATE_BY_BYTES, HELD),
    ("bzip2", HELD),
    ("bzip2", SPILLED),
];
const INFLATE_MARKERS: &str = "inflate";
const INFLATE_BY_BYTES: &str = "inflate-one-byte-in";
const FEW_LETTERS: &[u8] = b"etaoin shrdlu\n";
const DAMAGE_BEHIND_A_MARKER_OFF_A_BYTE: [u8; 8] = [2, 0, 0, 0, 0, 0xff, 0xff, 7];

fn text_of_few_letters(length: usize) -> Vec<u8> {
    let mut state = 7u32;
    std::iter::repeat_with(|| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let at = usize::try_from(state >> 16).unwrap() % FEW_LETTERS.len();
        FEW_LETTERS.get(at).copied().unwrap()
    })
    .take(length)
    .collect()
}

fn stream_decoded_by(kind: &str) -> Option<Vec<u8>> {
    let text = text_of_few_letters(90_000);
    match kind {
        INFLATE_MARKERS => Some(DAMAGE_BEHIND_A_MARKER_OFF_A_BYTE.repeat(6_000)),
        INFLATE_BY_BYTES => {
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
            encoder.write_all(&text).unwrap();
            Some(encoder.finish().unwrap())
        }
        "bzip2" => Some(bzip2_of(&[&text])),
        _ => None,
    }
}

fn stream_file(kind: &str, kept: &str, into: &Path) -> Option<PathBuf> {
    let stream = stream_decoded_by(kind)?;
    let file = into.join(format!("{kind}-{kept}.stream"));
    std::fs::write(&file, stream).unwrap();
    Some(file)
}

fn instructions(
    example: &Path,
    (kind, kept): (&str, &str),
    stream: Option<&PathBuf>,
    work: u64,
    into: &Path,
) -> u64 {
    let profile = into.join(format!("{kind}-{kept}-{work}.callgrind"));
    run(instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(example)
        .args([kind, kept, &work.to_string()])
        .args(stream))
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
                    let stream = stream_file(kind, kept, &directory);
                    let counted = |work| {
                        instructions(&example, (kind, kept), stream.as_ref(), work, &directory)
                    };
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
