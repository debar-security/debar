use std::cmp::Ordering;

use debar_matching::DecodingWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::help_file::header::Header;
use crate::help_file::listing::{ENTRY_COUNT_BYTES, LISTING_CHUNK, LISTING_ENTRIES_AT, Place};
use crate::help_file::numbers::{Cursor, low_half};
use crate::little_endian::Fields;
use crate::object::Object;

const INDEX_CHUNK: &[u8] = b"PMGI";
const INDEX_ENTRIES_AT: usize = 8;
const QUICK_REFERENCE_BYTES_AT: usize = 4;
const NEXT_LISTING_CHUNK_AT: usize = 16;
const QUICK_REFERENCE_BYTES: usize = 2;
const NUMBERS_OF_A_PLACE: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Search {
    Found(Place),
    NotFound,
    Failed,
}

enum InAChunk {
    Leads { to: usize },
    NoEntry,
    Damaged,
}

enum ChunkRead {
    Read,
    Beyond,
    Damaged,
}

pub fn searched(file: &Object<'_>, header: &Header, name: &[u8]) -> Result<Search, InputError> {
    match header.index_root {
        Some(root) => down_the_index(file, header, name, root),
        None => along_the_listing(file, header, name),
    }
}

fn down_the_index(
    file: &Object<'_>,
    header: &Header,
    name: &[u8],
    root: u32,
) -> Result<Search, InputError> {
    let mut chunk = root;
    let mut bytes = Vec::new();
    for _ in 0..=header.chunks {
        match chunk_read(file, header, chunk, &mut bytes)? {
            ChunkRead::Read => {}
            ChunkRead::Beyond => return Ok(Search::NotFound),
            ChunkRead::Damaged => return Ok(Search::Failed),
        }
        let to = match found_in(file, header, &bytes, name)? {
            InAChunk::Leads { to } => to,
            InAChunk::NoEntry => return Ok(Search::NotFound),
            InAChunk::Damaged => return Ok(Search::Failed),
        };
        let mut cursor = Cursor::starting(entries_of(&bytes), to);
        if bytes.starts_with(LISTING_CHUNK) {
            return Ok(place_at(&mut cursor));
        }
        let Some(next) = cursor.number() else {
            return Ok(Search::Failed);
        };
        chunk = low_half(next);
    }
    Ok(Search::Failed)
}

fn along_the_listing(
    file: &Object<'_>,
    header: &Header,
    name: &[u8],
) -> Result<Search, InputError> {
    let mut chunk = header.first_listing_chunk;
    let mut last = Search::Failed;
    let mut bytes = Vec::new();
    for _ in 0..=header.chunks {
        if chunk > header.last_listing_chunk {
            return Ok(last);
        }
        match chunk_read(file, header, chunk, &mut bytes)? {
            ChunkRead::Read => {}
            ChunkRead::Beyond => return Ok(last),
            ChunkRead::Damaged => return Ok(Search::Failed),
        }
        last = match found_in(file, header, &bytes, name)? {
            InAChunk::Leads { to } => {
                return Ok(place_at(&mut Cursor::starting(entries_of(&bytes), to)));
            }
            InAChunk::NoEntry => Search::NotFound,
            InAChunk::Damaged => Search::Failed,
        };
        let next = Fields::of(&bytes).u32_at(NEXT_LISTING_CHUNK_AT);
        if next == chunk {
            return Ok(last);
        }
        chunk = next;
    }
    Ok(Search::Failed)
}

fn chunk_read(
    file: &Object<'_>,
    header: &Header,
    chunk: u32,
    bytes: &mut Vec<u8>,
) -> Result<ChunkRead, InputError> {
    if chunk >= header.chunks {
        return Ok(ChunkRead::Beyond);
    }
    file.charge_decoding(DecodingWork::HelpFileChunk)?;
    let at = header.chunk_at(chunk);
    let length = u64::from(header.chunk_bytes);
    if at.saturating_add(length) > file.length() {
        return Ok(ChunkRead::Damaged);
    }
    bytes.resize(usize::try_from(length).unwrap_or(usize::MAX), 0);
    file.read_at(at, bytes)?;
    Ok(
        if bytes.starts_with(LISTING_CHUNK) || bytes.starts_with(INDEX_CHUNK) {
            ChunkRead::Read
        } else {
            ChunkRead::Damaged
        },
    )
}

fn entries_of(chunk: &[u8]) -> &[u8] {
    let quick_reference =
        usize::try_from(Fields::of(chunk).u32_at(QUICK_REFERENCE_BYTES_AT)).unwrap_or(usize::MAX);
    chunk
        .len()
        .checked_sub(quick_reference)
        .and_then(|end| chunk.get(..end))
        .unwrap_or_default()
}

fn place_at(cursor: &mut Cursor<'_>) -> Search {
    let mut place = || {
        Some(Place {
            section: low_half(cursor.number()?).min(1),
            offset: cursor.number()?,
            length: cursor.number()?,
        })
    };
    place().map_or(Search::Failed, Search::Found)
}

fn found_in(
    file: &Object<'_>,
    header: &Header,
    chunk: &[u8],
    name: &[u8],
) -> Result<InAChunk, InputError> {
    let lists = chunk.starts_with(LISTING_CHUNK);
    let entries_at = if lists {
        LISTING_ENTRIES_AT
    } else {
        INDEX_ENTRIES_AT
    };
    let fields = Fields::of(chunk);
    let counted_at = chunk.len().saturating_sub(ENTRY_COUNT_BYTES);
    let entries = u32::from(fields.u16_at(counted_at));
    let within = entries_of(chunk);
    if entries == 0 || within.is_empty() {
        return Ok(InAChunk::Damaged);
    }
    let entries_each = 1u32.wrapping_shl(header.density).wrapping_add(1);
    let quick_references = entries
        .wrapping_add(entries_each)
        .wrapping_sub(1)
        .checked_div(entries_each)
        .unwrap_or(0);
    let quick_reference_room = counted_at.saturating_sub(within.len());
    let held = usize::try_from(quick_references)
        .unwrap_or(usize::MAX)
        .saturating_mul(QUICK_REFERENCE_BYTES)
        <= quick_reference_room;
    let entry_of = |reference: u32| {
        let back = usize::try_from(reference)
            .unwrap_or(usize::MAX)
            .saturating_mul(QUICK_REFERENCE_BYTES);
        let onward = if reference == 0 {
            0
        } else {
            usize::from(fields.u16_at(counted_at.saturating_sub(back)))
        };
        entries_at.saturating_add(onward)
    };
    let mut at = entries_at;
    let mut left = entries;
    if held && quick_references > 0 {
        let (mut low, mut high) = (0u32, quick_references.saturating_sub(1));
        while low <= high {
            let middle = low.saturating_add(high) >> 1;
            let mut cursor = Cursor::starting(within, entry_of(middle));
            let compared = cursor.name_beside(name);
            file.charge_decoding(cursor.work_done())?;
            match compared {
                None => return Ok(InAChunk::Damaged),
                Some(Ordering::Equal) => return Ok(InAChunk::Leads { to: cursor.at() }),
                Some(Ordering::Less) if middle == 0 => return Ok(InAChunk::NoEntry),
                Some(Ordering::Less) => high = middle.saturating_sub(1),
                Some(Ordering::Greater) => low = middle.saturating_add(1),
            }
        }
        let nearest = low.saturating_add(high) >> 1;
        at = entry_of(nearest);
        left = entries
            .wrapping_sub(nearest.wrapping_mul(entries_each))
            .min(entries_each);
    }
    let mut may_lead_to = None;
    for _ in 0..left {
        let mut cursor = Cursor::starting(within, at);
        let compared = cursor.name_beside(name);
        let leads_to = cursor.at();
        if compared == Some(Ordering::Greater) {
            for _ in 0..if lists { NUMBERS_OF_A_PLACE } else { 1 } {
                cursor.number_passed_over();
            }
        }
        file.charge_decoding(cursor.work_done())?;
        match compared {
            None => return Ok(InAChunk::Damaged),
            Some(Ordering::Equal) => return Ok(InAChunk::Leads { to: leads_to }),
            Some(Ordering::Less) => break,
            Some(Ordering::Greater) => {
                if !lists {
                    may_lead_to = Some(leads_to);
                }
                at = cursor.at();
            }
        }
    }
    Ok(may_lead_to.map_or(InAChunk::NoEntry, |to| InAChunk::Leads { to }))
}
