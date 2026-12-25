#![forbid(unsafe_code)]

use std::error::Error;
use std::hint::black_box;
use std::num::NonZeroUsize;
use std::path::Path;

use debar_platform::spill::{
    CHUNK_BYTES, ChunkPlace, PAGE_BYTES, PAGES_PER_CHUNK, PageInChunk, Seal, Slot, Spill,
    SpilledContent,
};
use debar_platform::standard_streams::standard_output;
use debar_platform::stopwatch::Stopwatch;

const MEBIBYTE: usize = 1 << 20;
const NANOSECONDS_PER_SECOND: f64 = 1e9;
const USAGE: &str = "usage: spill_page_miss_cost held|spilled SPILL-DIRECTORY MEBIBYTES READS";
const FIRST_PICK: u64 = 0x9E37_79B9_7F4A_7C15;

fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = std::env::args().skip(1);
    let (Some(residence), Some(directory), Some(mebibytes), Some(reads)) = (
        arguments.next(),
        arguments.next(),
        arguments.next(),
        arguments.next(),
    ) else {
        return Err(USAGE.into());
    };
    let mebibytes: usize = mebibytes.parse()?;
    let reads: u64 = reads.parse()?;
    let chunks = mebibytes
        .checked_mul(MEBIBYTE)
        .and_then(|bytes| bytes.checked_div(CHUNK_BYTES))
        .filter(|chunks| *chunks > 0)
        .ok_or("at least one chunk's mebibytes")?;
    let chunk: Vec<u8> = (0..=u8::MAX).cycle().take(CHUNK_BYTES).collect();
    let mut page = vec![0; PAGE_BYTES];
    let mut picks = PagePicks::new(chunks);

    let nanoseconds = match residence.as_str() {
        "held" => {
            let held: Vec<Vec<u8>> = (0..chunks).map(|_| chunk.clone()).collect();
            let stopwatch = Stopwatch::start();
            for _ in 0..reads {
                let (index, within) = picks.next();
                let start = within
                    .checked_mul(PAGE_BYTES)
                    .ok_or("a page beyond its chunk")?;
                let bytes = held
                    .get(index)
                    .and_then(|chunk| chunk.get(start..start.saturating_add(PAGE_BYTES)))
                    .ok_or("a page beyond the held chunks")?;
                page.copy_from_slice(black_box(bytes));
                black_box(&page);
            }
            stopwatch.elapsed().as_secs_f64()
        }
        "spilled" => {
            let spill = Spill::in_directory(Path::new(&directory), NonZeroUsize::MIN);
            let mut file = spill.file_for_a_scan()?;
            let mut seals: Vec<Seal> = Vec::with_capacity(chunks);
            for index in 0..chunks {
                seals.push(file.seal_chunk(slot_of(index)?, place_of(index)?, &chunk)?);
            }
            let stopwatch = Stopwatch::start();
            for _ in 0..reads {
                let (index, within) = picks.next();
                let seal = *seals.get(index).ok_or("a chunk never sealed")?;
                let in_chunk = PageInChunk::new(within).ok_or("a page beyond its chunk")?;
                file.open_page(slot_of(index)?, place_of(index)?, seal, in_chunk, &mut page)?;
                black_box(&page);
            }
            stopwatch.elapsed().as_secs_f64()
        }
        _ => return Err(USAGE.into()),
    } * NANOSECONDS_PER_SECOND;
    let per_read = nanoseconds / f64::from(u32::try_from(reads)?);
    standard_output().write(&format!(
        "{residence} {mebibytes} MiB, {reads} random page reads: {per_read:.0} ns a page\n"
    ))?;
    Ok(())
}

fn slot_of(index: usize) -> Result<Slot, Box<dyn Error>> {
    Ok(Slot(u64::try_from(index)?))
}

fn place_of(index: usize) -> Result<ChunkPlace, Box<dyn Error>> {
    Ok(ChunkPlace {
        content: SpilledContent::Stack,
        chunk: u64::try_from(index)?,
    })
}

struct PagePicks {
    state: u64,
    pages: u64,
}

impl PagePicks {
    fn new(chunks: usize) -> Self {
        let pages = u64::try_from(chunks.saturating_mul(PAGES_PER_CHUNK)).unwrap_or(u64::MAX);
        Self {
            state: FIRST_PICK,
            pages,
        }
    }

    fn next(&mut self) -> (usize, usize) {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        let page = usize::try_from(self.state.checked_rem(self.pages).unwrap_or(0)).unwrap_or(0);
        (
            page.checked_div(PAGES_PER_CHUNK).unwrap_or(0),
            page.checked_rem(PAGES_PER_CHUNK).unwrap_or(0),
        )
    }
}
