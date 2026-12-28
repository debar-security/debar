use debar_matching::PageStep;
use debar_platform::input::{InputError, ObjectBytes};

use crate::html::page_normaliser::is_whitespace;
use crate::html::view_work::ViewWork;
use crate::object::Object;

const LONGEST_CHUNK: usize = 8191;
const FEWEST_BYTES_READ_TO_FILL_A_CHUNK: usize = 512;

#[derive(Clone, Copy)]
pub enum Reread {
    No,
    Yes,
}

pub struct TextInChunks {
    next_at: u64,
    raw: Vec<u8>,
}

impl TextInChunks {
    pub const fn from(at: u64) -> Self {
        Self {
            next_at: at,
            raw: Vec::new(),
        }
    }

    pub const fn next_at(&self) -> u64 {
        self.next_at
    }

    pub const fn bytes_held(&self) -> usize {
        self.raw.capacity()
    }

    pub fn give_back_its_buffer(&mut self) {
        self.raw = Vec::new();
    }

    pub fn read_the_next_into(
        &mut self,
        chunk: &mut Vec<u8>,
        text: &Object<'_>,
        reread: Reread,
        work: &ViewWork,
    ) -> Result<bool, InputError> {
        chunk.clear();
        let at = self.next_at;
        if at >= text.length() {
            return Ok(false);
        }
        let mut read_to = at;
        let mut read_at_once = 0usize;
        while chunk.len() < LONGEST_CHUNK && read_to < text.length() {
            let wanted = LONGEST_CHUNK.saturating_sub(chunk.len());
            read_at_once = read_at_once.saturating_mul(2).clamp(wanted, LONGEST_CHUNK);
            if read_to > at {
                read_at_once = read_at_once.max(FEWEST_BYTES_READ_TO_FILL_A_CHUNK);
            }
            let take = usize::try_from(text.length().saturating_sub(read_to))
                .unwrap_or(usize::MAX)
                .min(read_at_once);
            self.raw.resize(take, 0);
            match reread {
                Reread::No => text.read_at(read_to, &mut self.raw)?,
                Reread::Yes => text.read_again_at(read_to, &mut self.raw)?,
            }
            work.take(PageStep::PageRead, 1);
            work.take(PageStep::PageByteRead, take);
            read_to = read_to.saturating_add(as_offset(self.filled_into(chunk)));
        }
        let cut_off = if read_to < text.length() {
            let mut next = [0u8; 1];
            work.take(PageStep::PageRead, 1);
            text.read_again_at(read_to, &mut next)?;
            if next.iter().any(|&byte| is_whitespace(byte)) {
                0
            } else {
                cut_back_to_the_last_whitespace(chunk)
            }
        } else {
            0
        };
        self.next_at = read_to.saturating_sub(as_offset(cut_off));
        Ok(true)
    }

    fn filled_into(&self, chunk: &mut Vec<u8>) -> usize {
        for (index, &byte) in self.raw.iter().enumerate() {
            if chunk.len() >= LONGEST_CHUNK {
                return index;
            }
            if byte != 0 {
                chunk.push(byte);
            }
        }
        self.raw.len()
    }
}

fn cut_back_to_the_last_whitespace(chunk: &mut Vec<u8>) -> usize {
    let last_whitespace = chunk
        .iter()
        .enumerate()
        .skip(1)
        .rev()
        .find(|(_, byte)| is_whitespace(**byte))
        .map(|(index, _)| index);
    let Some(kept) = last_whitespace.map(|index| index.saturating_add(1)) else {
        return 0;
    };
    let cut_off = chunk.len().saturating_sub(kept);
    chunk.truncate(kept);
    cut_off
}

fn as_offset(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}
