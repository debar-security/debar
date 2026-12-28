use debar_matching::PageStep;
use memchr::memmem;

use crate::encoded_scripts::block_in_chunks::{BlockInChunks, LENGTH_FIELD_BYTES};
use crate::encoded_scripts::mark::MARK;
use crate::html::view_work::ViewWork;

const A_COMMENT_OPENS: &[u8] = b"//";
const LENGTH_FIELD_ENDS_THE_COMMENT_AT: usize = LENGTH_FIELD_BYTES - 1;

#[derive(Clone, Default)]
pub struct EncodedScriptsOfAPage {
    block: Option<BlockInChunks>,
    every_chunk_is_searched: bool,
    a_search_is_due: bool,
    found_up_to: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthField {
    ReadUpTo(usize),
    CutOffByTheChunk,
}

impl EncodedScriptsOfAPage {
    pub const fn search_from_here(&mut self) {
        self.a_search_is_due = true;
    }

    pub const fn a_search_is_due(&self) -> bool {
        self.a_search_is_due
    }

    pub const fn a_block_goes_on(&self) -> bool {
        self.block.is_some()
    }

    pub const fn may_cut_off_a_tag(&self) -> bool {
        self.every_chunk_is_searched
    }

    pub const fn found_a_block(&self) -> bool {
        self.found_up_to.is_some()
    }

    pub const fn found_up_to(&mut self) -> Option<usize> {
        self.found_up_to.take()
    }

    pub const fn a_chunk_ended(&mut self) {
        self.a_search_is_due |= self.every_chunk_is_searched && self.block.is_none();
    }

    pub fn search(&mut self, chunk: &mut [u8], from: usize, work: &ViewWork) {
        self.a_search_is_due = false;
        self.every_chunk_is_searched = true;
        let rest = chunk.get(from..).unwrap_or_default();
        work.take(PageStep::PackedWordByteSearched, rest.len());
        let found = memmem::find(rest, MARK).map(|place| from.saturating_add(place));
        self.found_up_to = found.map(|mark_at| pass_the_mark(chunk, mark_at));
    }

    pub fn read_the_length(&mut self, chunk: &mut [u8], at: usize) -> LengthField {
        let Some(field) = chunk
            .get_mut(at..)
            .and_then(|rest| rest.first_chunk_mut::<LENGTH_FIELD_BYTES>())
        else {
            return LengthField::CutOffByTheChunk;
        };
        if let [first @ b'\n', ..] = field {
            *first = b' ';
        }
        self.block = Some(BlockInChunks::of_the_length_in(field));
        field[LENGTH_FIELD_ENDS_THE_COMMENT_AT] = b'\n';
        LengthField::ReadUpTo(at.saturating_add(LENGTH_FIELD_BYTES))
    }

    pub fn decode(&mut self, chunk: &mut Vec<u8>, from: usize, work: &ViewWork) {
        let Some(block) = &mut self.block else {
            return;
        };
        if let Some(first) = chunk.get_mut(from).filter(|first| **first == b'\n') {
            *first = b' ';
        }
        let read = block.decode_where_it_lies(chunk, from);
        work.take(PageStep::ScriptByteDecoded, read);
        if block.is_read_whole() {
            self.block = None;
        }
    }
}

pub fn pass_the_mark(chunk: &mut [u8], at: usize) -> usize {
    if let Some(opens) = chunk
        .get_mut(at..)
        .and_then(|rest| rest.get_mut(..A_COMMENT_OPENS.len()))
    {
        opens.copy_from_slice(A_COMMENT_OPENS);
    }
    at.saturating_add(MARK.len())
}
