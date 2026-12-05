#![forbid(unsafe_code)]
#![no_main]

use std::num::NonZeroUsize;
use std::ops::Range;
use std::sync::{Arc, OnceLock};

use debar_platform::spill::{
    CHUNK_BYTES, ChunkPlace, KeyPages, OpeningError, PAGE_BYTES, PageInChunk, SLOT_BYTES, ScanKey,
    Seal, SealedSlot, SpilledContent,
};

const SEALED_PLACE: ChunkPlace = ChunkPlace {
    content: SpilledContent::Stack,
    chunk: 3,
};
const OPENED_FOR_OTHER_CONTENT: u8 = 0b01;
const OPENED_FOR_ANOTHER_CHUNK: u8 = 0b10;
const TAG_BYTES: usize = 16;
const SETTINGS_BYTES: usize = 4;
const CHANGE_BYTES: usize = 4;

static KEY_PAGES: OnceLock<Arc<KeyPages>> = OnceLock::new();

struct Changes {
    flipped: Vec<u8>,
}

impl Changes {
    fn touch(&mut self, offset: usize, flip: u8) {
        if let Some(flipped) = self.flipped.get_mut(offset) {
            *flipped ^= flip;
        }
    }

    fn any_in(&self, range: Range<usize>) -> bool {
        self.flipped
            .get(range)
            .is_none_or(|bytes| bytes.iter().any(|flipped| *flipped != 0))
    }

    fn page_untouched(&self, index: usize, length: usize) -> bool {
        let ciphertext = index
            .checked_mul(PAGE_BYTES)
            .and_then(|start| Some(start..start.checked_add(length)?));
        let tag = index
            .checked_mul(TAG_BYTES)
            .and_then(|start| start.checked_add(CHUNK_BYTES))
            .and_then(|start| Some(start..start.checked_add(TAG_BYTES)?));
        match (ciphertext, tag) {
            (Some(ciphertext), Some(tag)) => !self.any_in(ciphertext) && !self.any_in(tag),
            _ => false,
        }
    }
}

fn change_offset(change: [u8; CHANGE_BYTES]) -> Option<(usize, u8)> {
    let [high, middle, low, flip] = change;
    let offset = u32::from_be_bytes([0, high, middle, low]);
    let offset = usize::try_from(offset).ok()?.checked_rem(SLOT_BYTES)?;
    Some((offset, flip))
}

#[expect(clippy::expect_used)]
fn a_key_for_this_input() -> ScanKey {
    KEY_PAGES
        .get_or_init(|| {
            KeyPages::lock(NonZeroUsize::MIN).expect("the fuzz target's spill key page is locked")
        })
        .key_for_a_scan()
        .expect("the one key taken for an input is given back before the next")
}

#[expect(clippy::expect_used)]
fn seal_the_chunk(key: &mut ScanKey, chunk: &[u8], into: &mut SealedSlot) -> Seal {
    key.seal_chunk(SEALED_PLACE, chunk, into)
        .expect("a chunk of 1 to CHUNK_BYTES bytes is sealed")
}

fn fuzzed(data: &[u8]) {
    let Some(([opened_for, length_high, length_middle, length_low], changes)) = data
        .split_first_chunk::<SETTINGS_BYTES>()
        .map(|(settings, rest)| (*settings, rest))
    else {
        return;
    };
    let Some(chunk_length) = usize::try_from(u32::from_be_bytes([
        0,
        length_high,
        length_middle,
        length_low,
    ]))
    .ok()
    .and_then(|length| length.checked_rem(CHUNK_BYTES))
    .and_then(|length| length.checked_add(1)) else {
        return;
    };
    let mut key = a_key_for_this_input();
    let chunk: Vec<u8> = (0..chunk_length)
        .map(|index| index.to_le_bytes()[0])
        .collect();
    let mut sealed = SealedSlot::new();
    let seal = seal_the_chunk(&mut key, &chunk, &mut sealed);

    let mut changes_made = Changes {
        flipped: vec![0; SLOT_BYTES],
    };
    for (offset, flip) in changes
        .as_chunks::<CHANGE_BYTES>()
        .0
        .iter()
        .copied()
        .filter_map(change_offset)
    {
        if let Some(byte) = sealed.byte_mut(offset) {
            *byte ^= flip;
        }
        changes_made.touch(offset, flip);
    }

    let place = ChunkPlace {
        content: if opened_for & OPENED_FOR_OTHER_CONTENT == 0 {
            SEALED_PLACE.content
        } else {
            SpilledContent::StreamBytes
        },
        chunk: if opened_for & OPENED_FOR_ANOTHER_CHUNK == 0 {
            SEALED_PLACE.chunk
        } else {
            SEALED_PLACE.chunk.wrapping_add(1)
        },
    };
    let opened_where_sealed = place == SEALED_PLACE;

    let mut every_page_opens = opened_where_sealed;
    for (index, plain) in chunk.chunks(PAGE_BYTES).enumerate() {
        let Some(page) = PageInChunk::new(index) else {
            return;
        };
        let should_open = opened_where_sealed && changes_made.page_untouched(index, plain.len());
        every_page_opens &= should_open;
        let mut opened = vec![0; plain.len()];
        let outcome = key.open_page(&sealed, place, seal, page, &mut opened);
        assert!(
            matches!(outcome, Ok(()) | Err(OpeningError::DoesNotOpen { .. })),
            "opening a page failed for another reason: {outcome:?}"
        );
        assert_eq!(outcome.is_ok(), should_open, "page {index}");
        if outcome.is_ok() {
            assert_eq!(opened, plain, "page {index} opened to other bytes");
        } else {
            assert!(
                opened.iter().all(|byte| *byte == 0),
                "page {index} gave bytes"
            );
        }
    }

    let mut whole = vec![0; chunk_length];
    let outcome = key.open_chunk(&sealed, place, seal, &mut whole);
    assert_eq!(outcome.is_ok(), every_page_opens, "the whole chunk");
    if outcome.is_ok() {
        assert_eq!(whole, chunk);
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
