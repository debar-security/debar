use memchr::memchr2;

use crate::mail::encoded_blocks::{BlockEnded, BlockSearch, may_announce_a_block};
use crate::mail::generous_headers::AS_WRITTEN;
use crate::mail::lines::RawLine;
use crate::mail::marker_lines::names_binhex;

const BYTES_COMPARED_AT_ONCE: usize = 1024;
const ANNOUNCEMENTS_COMPARED_AT_ONCE: usize = 16;

#[derive(Debug, Default)]
pub struct BlocksGiven {
    search: BlockSearch,
    line: Vec<u8>,
    line_is_cut: bool,
    ended_by: Option<u8>,
    given: Given,
}

#[derive(Debug, Default)]
struct Given {
    announced: Vec<Vec<u8>>,
    data: Vec<u8>,
    named: Vec<BlockEnded>,
    more_than_is_compared: bool,
}

impl BlocksGiven {
    pub fn going_on_past_damage() -> Self {
        Self {
            search: BlockSearch::going_on_past_damage(),
            ..Self::default()
        }
    }

    pub fn take(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while !rest.is_empty() {
            let ended_by = self.ended_by.take();
            if let Some((&first, after)) = rest.split_first()
                && ended_by.is_some_and(|ended_by| is_one_line_end([ended_by, first]))
            {
                rest = after;
                continue;
            }
            let end = memchr2(b'\n', b'\r', rest);
            self.goes_on_with(rest.get(..end.unwrap_or(rest.len())).unwrap_or_default());
            let Some(end) = end else {
                return;
            };
            self.line_ends();
            self.ended_by = rest.get(end).copied();
            rest = rest.get(end.saturating_add(1)..).unwrap_or_default();
        }
    }

    pub fn end(&mut self) {
        if !self.line.is_empty() {
            self.line_ends();
        }
    }

    pub const fn is_inside_a_line_to_compare(&self) -> bool {
        !self.line.is_empty() && !self.line_is_cut && !self.given.more_than_is_compared
    }

    pub fn more_than(&mut self, other: &mut Self) -> bool {
        let given = std::mem::take(&mut self.given);
        let by_the_other = std::mem::take(&mut other.given);
        given.more_than_is_compared
            || (!given.data.is_empty() && given.data != by_the_other.data)
            || given
                .announced
                .iter()
                .any(|line| !by_the_other.announced.contains(line))
            || given
                .named
                .iter()
                .any(|named| !by_the_other.named.contains(named))
    }

    fn goes_on_with(&mut self, bytes: &[u8]) {
        let room = BYTES_COMPARED_AT_ONCE.saturating_sub(self.line.len());
        let kept = bytes.get(..room.min(bytes.len())).unwrap_or_default();
        self.line.extend(kept.iter().filter(|byte| **byte != 0));
        if kept.len() < bytes.len() && !self.line_is_cut {
            self.line_is_cut = true;
            self.given.more_than_is_compared |= self.search.any_block_is_open();
        }
    }

    fn line_ends(&mut self) {
        let line = RawLine {
            start: 0,
            ends: u64::try_from(self.line.len()).unwrap_or(u64::MAX),
            cut: false,
            ended_by: b"\n",
            text: std::mem::take(&mut self.line),
        };
        self.line_is_cut = false;
        if may_announce_a_block(&line.text) {
            self.given.announces(&line.text);
        }
        self.search
            .next(&line, line.after(), AS_WRITTEN, names_binhex(&line.text));
        self.given.holds(self.search.data_of(&line.text));
        for ended in self.search.take_ended() {
            self.given.names(ended);
        }
        self.line = line.text;
        self.line.clear();
    }
}

impl Given {
    fn announces(&mut self, line: &[u8]) {
        if self.announced.len() < ANNOUNCEMENTS_COMPARED_AT_ONCE {
            self.announced.push(line.to_vec());
        } else {
            self.more_than_is_compared = true;
        }
    }

    fn holds(&mut self, data: Vec<u8>) {
        if self.data.len().saturating_add(data.len()) <= BYTES_COMPARED_AT_ONCE {
            self.data.extend(data);
        } else {
            self.more_than_is_compared = true;
        }
    }

    fn names(&mut self, ended: BlockEnded) {
        if !matches!(ended, BlockEnded::Block { .. }) && !self.named.contains(&ended) {
            self.named.push(ended);
        }
    }
}

const fn is_one_line_end(ends: [u8; 2]) -> bool {
    matches!(ends, [b'\n', b'\r'] | [b'\r', b'\n'])
}
