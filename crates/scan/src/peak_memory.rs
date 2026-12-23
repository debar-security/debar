use debar_formats::{PDF_STREAM_DECODING_HELD_BYTES, WALK_STATE_HELD_PER_LEVEL_BYTES};
use debar_matching::{
    BYTES_FOR_A_WAITING_CANDIDATE, largest_armed_search_bytes, one_pass_hits_bytes,
};
use debar_platform::spill::PAGE_BYTES;

use crate::byte_store::CHUNK_LENGTH;
use crate::settings::ScanSettings;

pub const SCAN_FIXED_STATE_BYTES: u64 = 8 * 1024 * 1024;
pub const BYTE_STORE_WORKING_BYTES: u64 = 393_728;
pub const BOOKKEEPING_BYTES_PER_OPEN_PAGE: u64 = 256;
const CHUNK_TABLE_BYTES_PER_CHUNK: u64 = 16;
const BUFFER_PAGE_TABLE_BYTES_PER_PAGE: u64 = 32;
const BUFFER_WORKING_SET_BYTES: u64 = 64 * 1024;
const LEAST_WHOLE_OBJECT_HOLDING_BYTES: u64 = 128 * 1024;
const TYPE_FIND_HELD_BYTES: u64 = 96;
const LEVEL_BOOKKEEPING_BYTES: u64 = 4096;
const BACKTRACKING_STACK_ENTRY_BYTES: u64 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeakMemory {
    Bounded(u64),
    Unbounded,
}

impl ScanSettings<'_> {
    #[must_use]
    pub fn peak_memory(&self) -> PeakMemory {
        self.peak_memory_bytes()
            .map_or(PeakMemory::Unbounded, PeakMemory::Bounded)
    }

    fn peak_memory_bytes(&self) -> Option<u64> {
        let limits = &self.limits;
        let matching = &limits.matching;
        [
            Some(SCAN_FIXED_STATE_BYTES),
            limits.largest_matching_state,
            limits.most_produced_bytes_held,
            Some(self.byte_store_working_bytes()),
            self.chunk_table_bytes(),
            Some(self.program_buffer_page_table_bytes()),
            matching
                .whole_object_bytes
                .map(|bytes| bytes.max(LEAST_WHOLE_OBJECT_HOLDING_BYTES)),
            matching
                .waiting_candidates
                .and_then(|count| count.checked_mul(BYTES_FOR_A_WAITING_CANDIDATE)),
            self.held_by_the_levels(),
            Some(widened(PDF_STREAM_DECODING_HELD_BYTES)),
            matching
                .second_pass_programs
                .map(largest_armed_search_bytes),
            one_pass_hits_bytes(matching.second_pass_programs),
            matching
                .backtracking
                .stack_entries
                .checked_mul(BACKTRACKING_STACK_ENTRY_BYTES),
            Some(limits.largest_decoder_history),
            limits.most_regenerated_reading_memory,
            limits.most_signature_trust_memory,
            limits.largest_program_state,
            limits
                .largest_picture
                .zip(limits.most_held_for_a_script)
                .map(|(picture, script)| picture.max(script)),
            Some(limits.extra_content.most_bytes_held),
        ]
        .into_iter()
        .try_fold(0u64, |sum, term| sum.checked_add(term?))
    }

    fn held_by_the_levels(&self) -> Option<u64> {
        let limits = &self.limits;
        let levels = u64::from(limits.deepest_level.level()).checked_add(1)?;
        let type_finds = limits
            .matching
            .held_type_finds?
            .checked_add(limits.most_files?)?
            .checked_add(limits.extra_content.most_files)?;
        let one_level = type_finds
            .checked_mul(TYPE_FIND_HELD_BYTES)?
            .checked_add(widened(WALK_STATE_HELD_PER_LEVEL_BYTES))?
            .checked_add(LEVEL_BOOKKEEPING_BYTES)?;
        one_level.checked_mul(levels)
    }

    fn byte_store_working_bytes(&self) -> u64 {
        let read_ahead = self.limits.read_ahead.bytes();
        let pages = read_ahead.checked_div(widened(PAGE_BYTES)).unwrap_or(0);
        BYTE_STORE_WORKING_BYTES
            .saturating_add(read_ahead)
            .saturating_add(pages.saturating_mul(BOOKKEEPING_BYTES_PER_OPEN_PAGE))
    }

    fn chunk_table_bytes(&self) -> Option<u64> {
        let kept = self.kept_bound().map(|bound| bound.div_ceil(CHUNK_LENGTH));
        let room = self.chunks_the_spill_space_keeps().and_then(|spilled| {
            let held = self.limits.most_produced_bytes_held? / CHUNK_LENGTH;
            spilled.checked_add(held)
        });
        let chunks = match (kept, room) {
            (Some(kept), Some(room)) => kept.min(room),
            (Some(chunks), None) | (None, Some(chunks)) => chunks,
            (None, None) => return None,
        };
        chunks.checked_mul(CHUNK_TABLE_BYTES_PER_CHUNK)
    }

    fn program_buffer_page_table_bytes(&self) -> u64 {
        self.limits
            .most_program_buffer_bytes
            .div_ceil(widened(PAGE_BYTES))
            .saturating_mul(BUFFER_PAGE_TABLE_BYTES_PER_PAGE)
            .saturating_add(BUFFER_WORKING_SET_BYTES)
    }
}

fn widened(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}
