use std::sync::OnceLock;

use acceptance::help_file::{HelpFile, Written};

use crate::assembling::FilePart;
use crate::choice_by_number::choice_of;
use crate::directory_chunk::{Chunk, ChunkKind, ChunkRead};
use crate::help_files_together::carried_together;

const PAGES: usize = 12;
const ORDINARY_CHUNK_BYTES: usize = 512;
const CHUNK_BYTES: [usize; 8] = [ORDINARY_CHUNK_BYTES, 22, 32, 64, 1024, 2048, 4096, 8192];
const ORDINARY_DENSITY: u32 = 2;
const DENSITIES: [u32; 8] = [ORDINARY_DENSITY, 0, 1, 3, 5, 8, 16, 31];
const DIRECTORY_PLACE_AT: usize = 72;
const DECLARED_LENGTH_AT: usize = 104;
const DIRECTORY_AT: usize = 120;
const DIRECTORY_HEADER_BYTES: usize = 84;
const CHUNK_BYTES_AT: usize = 16;
const DENSITY_AT: usize = 20;
const INDEX_ROOT_AT: usize = 28;
const LAST_LISTING_CHUNK_AT: usize = 36;
const CHUNKS_AT: usize = 44;
const NO_INDEX: u32 = u32::MAX;
const MOST_CHUNKS_DECLARED: usize = 100_000;
const MOST_HELP_FILES: usize = 128;
const LARGEST_DIRECTORY: usize = 64 * 1024 * 1024;
const LARGER_THAN_ANY_FILE: u64 = 1 << 40;

#[derive(Debug, Clone, Copy)]
struct Settings {
    chunk_bytes: usize,
    index_root: IndexRoot,
    last_listed: LastListed,
    declared_for_each: usize,
    density: u32,
}

#[derive(Debug, Clone, Copy)]
enum IndexRoot {
    TheLastChunk,
    NoIndex,
    Chunk(usize),
}

#[derive(Debug, Clone, Copy)]
enum LastListed {
    TheLastChunk,
    Chunk(usize),
}

impl Settings {
    fn written_in(name: &[u8]) -> Self {
        let [chunk_bytes, root, listed, declared, density] =
            [3, 4, 5, 6, 7].map(|at| usize::from(name.get(at).copied().unwrap_or_default()));
        Self {
            chunk_bytes: choice_of(&CHUNK_BYTES, chunk_bytes, ORDINARY_CHUNK_BYTES),
            index_root: match root {
                0 => IndexRoot::TheLastChunk,
                1 => IndexRoot::NoIndex,
                _ => IndexRoot::Chunk(root.saturating_sub(2)),
            },
            last_listed: match listed.checked_sub(1) {
                None => LastListed::TheLastChunk,
                Some(chunk) => LastListed::Chunk(chunk),
            },
            declared_for_each: 1 << (declared % 16),
            density: choice_of(&DENSITIES, density, ORDINARY_DENSITY),
        }
    }
}

fn ordinary() -> Option<&'static Written> {
    static ORDINARY: OnceLock<Option<Written>> = OnceLock::new();
    ORDINARY
        .get_or_init(|| {
            let pages = (0..PAGES).fold(HelpFile::default(), |help, page| {
                help.with_compressed(
                    &format!("/chapter{page:02}/an ordinary page.htm"),
                    format!("<html><body>page {page}</body></html>\r\n").as_bytes(),
                )
            });
            HelpFile {
                chunk_bytes: ORDINARY_CHUNK_BYTES,
                ..pages
            }
            .written()
        })
        .as_ref()
}

#[must_use]
pub fn ordinary_chunks() -> Vec<FilePart> {
    let chunks_at = DIRECTORY_AT.saturating_add(DIRECTORY_HEADER_BYTES);
    ordinary()
        .and_then(|written| written.bytes.get(chunks_at..written.structure.end))
        .unwrap_or_default()
        .chunks(ORDINARY_CHUNK_BYTES)
        .filter_map(ChunkRead::of)
        .map(|chunk| FilePart {
            name: vec![chunk.kind.to_byte(), 0, 0, 0, 0, 0, 0, 0],
            contents: chunk.entries.to_vec(),
        })
        .collect()
}

#[must_use]
pub fn help_file_of_chunks(parts: &[FilePart]) -> Vec<u8> {
    let Some((first, ordinary)) = parts.first().zip(ordinary()) else {
        return Vec::new();
    };
    let settings = Settings::written_in(&first.name);
    let most = LARGEST_DIRECTORY
        .checked_div(settings.chunk_bytes)
        .unwrap_or(1)
        .min(MOST_CHUNKS_DECLARED);
    let count = parts.len().min(most);
    let chunks: Vec<u8> = parts
        .iter()
        .take(count)
        .enumerate()
        .flat_map(|(at, part)| {
            let chunk = Chunk {
                kind: ChunkKind::from_byte(part.name.first().copied().unwrap_or_default()),
                link: part.name.get(1).copied().unwrap_or_default(),
                counted: part.name.get(2).copied().unwrap_or_default(),
                entries: &part.contents,
            };
            chunk.written(at, count, settings.chunk_bytes, settings.density)
        })
        .collect();
    let mut left = parts.len().saturating_mul(settings.declared_for_each);
    let mut files = Vec::new();
    while left > 0 && files.len() < MOST_HELP_FILES {
        let declared = left.clamp(count, MOST_CHUNKS_DECLARED);
        left = left.saturating_sub(declared);
        files.push(with_a_directory(
            ordinary, settings, count, declared, &chunks,
        ));
    }
    carried_together(files)
}

fn with_a_directory(
    ordinary: &Written,
    settings: Settings,
    count: usize,
    declared: usize,
    chunks: &[u8],
) -> Vec<u8> {
    let mut file = ordinary.bytes.clone();
    let header_end = DIRECTORY_AT.saturating_add(DIRECTORY_HEADER_BYTES);
    let mut header = file
        .get(DIRECTORY_AT..header_end)
        .unwrap_or_default()
        .to_vec();
    let last = count.saturating_sub(1);
    let of_those_there = |chunk: usize| number_of(chunk.checked_rem(count).unwrap_or(0));
    for (at, number) in [
        (CHUNK_BYTES_AT, number_of(settings.chunk_bytes)),
        (DENSITY_AT, settings.density),
        (
            INDEX_ROOT_AT,
            match settings.index_root {
                IndexRoot::TheLastChunk => number_of(last),
                IndexRoot::NoIndex => NO_INDEX,
                IndexRoot::Chunk(chunk) => of_those_there(chunk),
            },
        ),
        (
            LAST_LISTING_CHUNK_AT,
            match settings.last_listed {
                LastListed::TheLastChunk => number_of(last),
                LastListed::Chunk(chunk) => of_those_there(chunk),
            },
        ),
        (CHUNKS_AT, number_of(declared)),
    ] {
        put(&mut header, at, &number.to_le_bytes());
    }
    let moved_to = u64::try_from(file.len()).unwrap_or(u64::MAX);
    put(&mut file, DIRECTORY_PLACE_AT, &moved_to.to_le_bytes());
    put(
        &mut file,
        DECLARED_LENGTH_AT,
        &LARGER_THAN_ANY_FILE.to_le_bytes(),
    );
    file.extend_from_slice(&header);
    file.extend_from_slice(chunks);
    file
}

fn number_of(count: usize) -> u32 {
    u32::try_from(count).unwrap_or(u32::MAX)
}

fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
    if let Some(place) = bytes
        .get_mut(at..)
        .and_then(|onward| onward.get_mut(..field.len()))
    {
        place.copy_from_slice(field);
    }
}
