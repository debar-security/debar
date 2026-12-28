use debar_formats::{
    DECODERS_HOLD_BESIDE_A_PICTURE_OR_SCRIPT, ObjectWindow, PDF_STREAM_DECODING_HELD_BYTES,
};
use debar_image::ObjectKind;
use debar_matching::{
    BYTES_FOR_A_WAITING_CANDIDATE, ONE_RESCAN_OF_EACH_KIND_BYTES, TypeFound,
    largest_armed_search_bytes, one_pass_hits_bytes,
};
use debar_platform::spill::PAGE_BYTES;

use crate::account_of_an_object::ROOM_FOR_THE_ACCOUNTS;
use crate::byte_store::CHUNK_LENGTH;
use crate::bytes_holding_nothing::BYTES_HOLDING_NOTHING_REMEMBERED_BYTES;
use crate::carried_bytes::EmbeddedObjectFound;
use crate::content_telling_nothing::CONTENT_TELLING_NOTHING_REMEMBERED_BYTES;
use crate::layers::{MemberLeftOut, StartOfAMember};
use crate::scan::{HASH_TRUST_GRANTED_BYTES, WAITING_OBJECT_BYTES};
use crate::settings::ScanSettings;

pub const SCAN_FIXED_STATE_BYTES: u64 = 8 * 1024 * 1024;
pub const BYTE_STORE_WORKING_BYTES: u64 = 393_728;
pub const BOOKKEEPING_BYTES_PER_OPEN_PAGE: u64 = 256;
const CHUNK_TABLE_BYTES_PER_CHUNK: u64 = 16;
const BUFFER_PAGE_TABLE_BYTES_PER_PAGE: u64 = 32;
const BUFFER_WORKING_SET_BYTES: u64 = 64 * 1024;
const LEAST_WHOLE_OBJECT_HOLDING_BYTES: u64 = 128 * 1024;
const TYPE_FIND_HELD_WHILE_MATCHING_BYTES: u64 = 96;
pub const FIND_KEPT_BYTES: u64 = widened(size_of::<TypeFound>());
pub const ROOM_A_GROWN_LIST_TAKES: u64 = 2;
const NOTED_OF_AN_OBJECT_OPENED_BYTES: u64 = widened(
    size_of::<ObjectWindow>() + size_of::<EmbeddedObjectFound>() + size_of::<StartOfAMember>(),
);
const NOTED_OF_A_FIND_LEFT_OUT_BYTES: u64 = widened(size_of::<MemberLeftOut>());
const FIND_ACTED_ON_BYTES: u64 = FIND_KEPT_BYTES
    + ROOM_A_GROWN_LIST_TAKES
        * larger_of(
            NOTED_OF_AN_OBJECT_OPENED_BYTES,
            NOTED_OF_A_FIND_LEFT_OUT_BYTES,
        );
const FIRST_AND_LAST: u64 = 2;
const ENDS_OF_EACH_KIND_BYTES: u64 =
    FIRST_AND_LAST * widened(ObjectKind::ALL.len()) * FIND_KEPT_BYTES;
const LEVEL_BOOKKEEPING_BYTES: u64 = 16 * 1024;
const OBJECTS_OF_A_LEVEL_WITH_ONE_READ_AGAIN: u64 = 2;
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
        [
            Some(SCAN_FIXED_STATE_BYTES),
            Some(ROOM_FOR_THE_ACCOUNTS),
            Some(BYTES_HOLDING_NOTHING_REMEMBERED_BYTES),
            Some(CONTENT_TELLING_NOTHING_REMEMBERED_BYTES),
            self.decoders_beside_matching_or_a_picture_or_a_script(),
            limits.most_produced_bytes_held,
            Some(self.byte_store_working_bytes()),
            self.chunk_table_bytes(),
            Some(self.program_buffer_page_table_bytes()),
            self.held_by_the_levels(),
            limits
                .matching
                .held_type_finds
                .and_then(|finds| finds.checked_mul(FIND_KEPT_BYTES)),
            self.held_by_the_objects_waiting(),
            self.finds_acted_on_in_an_object()
                .and_then(|objects| objects.checked_mul(HASH_TRUST_GRANTED_BYTES)),
            limits.most_held_for_results,
            Some(widened(PDF_STREAM_DECODING_HELD_BYTES)),
            limits.most_regenerated_reading_memory,
            limits.most_signature_trust_memory,
            limits.largest_program_state,
            Some(limits.extra_content.most_bytes_held),
        ]
        .into_iter()
        .try_fold(0u64, |sum, term| sum.checked_add(term?))
    }

    fn decoders_beside_matching_or_a_picture_or_a_script(&self) -> Option<u64> {
        let decoders = self.limits.largest_decoder_history;
        let picture_or_script = self
            .limits
            .largest_picture?
            .max(self.limits.most_held_for_a_script?);
        let beside_a_picture_or_script = decoders
            .min(DECODERS_HOLD_BESIDE_A_PICTURE_OR_SCRIPT)
            .checked_add(picture_or_script)?;
        self.held_while_one_object_is_matched()?
            .checked_add(decoders)
            .map(|beside_matching| beside_matching.max(beside_a_picture_or_script))
    }

    pub(crate) fn held_while_one_object_is_matched(&self) -> Option<u64> {
        let matching = &self.limits.matching;
        [
            self.limits.largest_matching_state,
            matching
                .whole_object_bytes
                .map(|bytes| bytes.max(LEAST_WHOLE_OBJECT_HOLDING_BYTES)),
            matching
                .waiting_candidates
                .and_then(|count| count.checked_mul(BYTES_FOR_A_WAITING_CANDIDATE)),
            matching
                .held_type_finds
                .zip(self.finds_acted_on_in_an_object())
                .and_then(|(past_the_count, acted_on)| {
                    past_the_count
                        .checked_add(acted_on)?
                        .checked_mul(TYPE_FIND_HELD_WHILE_MATCHING_BYTES)
                }),
            matching
                .second_pass_programs
                .map(largest_armed_search_bytes),
            one_pass_hits_bytes(matching.second_pass_programs),
            matching
                .backtracking
                .stack_entries
                .checked_mul(BACKTRACKING_STACK_ENTRY_BYTES),
        ]
        .into_iter()
        .try_fold(0u64, |sum, term| sum.checked_add(term?))
    }

    fn finds_acted_on_in_an_object(&self) -> Option<u64> {
        self.limits
            .most_files?
            .checked_add(self.limits.extra_content.most_files)
    }

    fn held_by_the_levels(&self) -> Option<u64> {
        let levels = u64::from(self.limits.deepest_level.level()).checked_add(1)?;
        self.finds_acted_on_in_an_object()?
            .checked_mul(FIND_ACTED_ON_BYTES)?
            .checked_add(ENDS_OF_EACH_KIND_BYTES)?
            .checked_add(ONE_RESCAN_OF_EACH_KIND_BYTES)?
            .checked_add(OBJECTS_OF_A_LEVEL_WITH_ONE_READ_AGAIN * LEVEL_BOOKKEEPING_BYTES)?
            .checked_mul(levels)
    }

    fn held_by_the_objects_waiting(&self) -> Option<u64> {
        let kinds_above_one = u64::from(self.limits.deepest_level.level())
            .checked_add(1)?
            .checked_mul(widened(size_of::<ObjectKind>()))?
            .checked_mul(ROOM_A_GROWN_LIST_TAKES)?;
        self.limits
            .extra_content
            .most_files
            .checked_mul(WAITING_OBJECT_BYTES.checked_add(kinds_above_one)?)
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

const fn larger_of(one: u64, other: u64) -> u64 {
    if one > other { one } else { other }
}

#[expect(
    clippy::as_conversions,
    reason = "a usize is never wider than a u64, as the assertion proves"
)]
pub const fn widened(bytes: usize) -> u64 {
    const { assert!(usize::BITS <= u64::BITS) };
    bytes as u64
}
