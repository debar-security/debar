#![forbid(unsafe_code)]

use std::error::Error;
use std::hint::black_box;
use std::num::NonZeroUsize;

use debar_platform::spill::{
    CHUNK_BYTES, ChunkPlace, KeyPages, PAGE_BYTES, PAGES_PER_CHUNK, PageInChunk, SealedSlot,
    SpilledContent,
};
use debar_platform::standard_streams::standard_output;
use debar_platform::stopwatch::Stopwatch;

const MEBIBYTE: usize = 1 << 20;
const MILLISECONDS_PER_SECOND: f64 = 1e3;
const USAGE: &str = "usage: spill_sealing_cost seal|open|copy MEBIBYTES";
const PLACE: ChunkPlace = ChunkPlace {
    content: SpilledContent::Stack,
    chunk: 0,
};

fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = std::env::args().skip(1);
    let (Some(work), Some(mebibytes)) = (arguments.next(), arguments.next()) else {
        return Err(USAGE.into());
    };
    let mebibytes: u32 = mebibytes.parse()?;
    let chunks = usize::try_from(mebibytes)?
        .checked_mul(MEBIBYTE)
        .and_then(|bytes| bytes.checked_div(CHUNK_BYTES))
        .ok_or("too many mebibytes")?;
    let pages = KeyPages::up_to(NonZeroUsize::MIN)?;
    let mut key = pages.key_for_a_scan()?;
    let chunk: Vec<u8> = (0..=u8::MAX).cycle().take(CHUNK_BYTES).collect();
    let mut sealed = SealedSlot::new();
    let seal = key.seal_chunk(PLACE, &chunk, &mut sealed)?;
    let mut opened = vec![0; PAGE_BYTES];

    let stopwatch = Stopwatch::start();
    match work.as_str() {
        "seal" => {
            for _ in 0..chunks {
                black_box(key.seal_chunk(PLACE, black_box(&chunk), &mut sealed)?);
            }
        }
        "open" => {
            for _ in 0..chunks {
                for index in 0..PAGES_PER_CHUNK {
                    let page = PageInChunk::new(index).ok_or("a page beyond its chunk")?;
                    key.open_page(&sealed, PLACE, seal, page, &mut opened)?;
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
        _ => return Err(USAGE.into()),
    }
    let seconds = stopwatch.elapsed().as_secs_f64();
    standard_output().write(&format!(
        "{work} {mebibytes} MiB: {:.1} ms, {:.0} MiB/s\n",
        seconds * MILLISECONDS_PER_SECOND,
        f64::from(mebibytes) / seconds
    ))?;
    Ok(())
}
