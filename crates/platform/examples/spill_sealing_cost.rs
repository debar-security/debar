#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss
)]

use std::hint::black_box;
use std::num::NonZeroUsize;

use debar_platform::spill::{
    CHUNK_BYTES, ChunkPlace, KeyPages, PAGE_BYTES, PAGES_PER_CHUNK, PageInChunk, SealedSlot,
    SpilledContent,
};
use debar_platform::stopwatch::Stopwatch;

const MEBIBYTE: usize = 1 << 20;
const PLACE: ChunkPlace = ChunkPlace {
    content: SpilledContent::Stack,
    chunk: 0,
};

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let (Some(work), Some(mebibytes)) = (arguments.get(1), arguments.get(2)) else {
        eprintln!("usage: spill_sealing_cost seal|open|copy MEBIBYTES");
        std::process::exit(2);
    };
    let chunks = mebibytes.parse::<usize>().unwrap() * MEBIBYTE / CHUNK_BYTES;
    let pages = KeyPages::lock(NonZeroUsize::MIN).unwrap();
    let mut key = pages.key_for_a_scan().unwrap();
    let chunk: Vec<u8> = (0..CHUNK_BYTES).map(|index| index as u8).collect();
    let mut sealed = SealedSlot::new();
    let seal = key.seal_chunk(PLACE, &chunk, &mut sealed).unwrap();
    let mut opened = vec![0; PAGE_BYTES];

    let stopwatch = Stopwatch::start();
    match work.as_str() {
        "seal" => {
            for _ in 0..chunks {
                black_box(
                    key.seal_chunk(PLACE, black_box(&chunk), &mut sealed)
                        .unwrap(),
                );
            }
        }
        "open" => {
            for _ in 0..chunks {
                for page in (0..PAGES_PER_CHUNK).map(|index| PageInChunk::new(index).unwrap()) {
                    key.open_page(&sealed, PLACE, seal, page, &mut opened)
                        .unwrap();
                    black_box(&opened);
                }
            }
        }
        "copy" => {
            let mut copied = vec![0; CHUNK_BYTES];
            for _ in 0..chunks {
                copied.copy_from_slice(black_box(&chunk));
                for page in copied.chunks(PAGE_BYTES) {
                    opened.copy_from_slice(black_box(page));
                    black_box(&opened);
                }
            }
        }
        _ => {
            eprintln!("work is seal, open or copy");
            std::process::exit(2);
        }
    }
    let seconds = stopwatch.elapsed().as_secs_f64();
    println!(
        "{work} {mebibytes} MiB: {:.1} ms, {:.0} MiB/s",
        seconds * 1e3,
        (chunks * CHUNK_BYTES) as f64 / MEBIBYTE as f64 / seconds
    );
}
