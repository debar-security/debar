use memchr::{memchr, memchr2};

use crate::mail::encoded_blocks::{BlockEnded, BlockSearch, may_announce_a_block};
use crate::mail::generous_headers::AS_WRITTEN;
use crate::mail::lines::RawLine;
use crate::mail::marker_lines::names_binhex;

const BYTES_COMPARED_AT_ONCE: usize = 1024;
const ANNOUNCEMENTS_COMPARED_AT_ONCE: usize = 16;
const HEADERS_COMPARED_AT_ONCE: usize = 16;
const CONTENT_HEADER: &[u8] = b"content-";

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
    more_starts_than_are_compared: bool,
    content_headers: Vec<Vec<u8>>,
    more_headers_than_are_compared: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OnlyDecodingShows {
    pub blocks: bool,
    pub starts_of_blocks: bool,
    pub content_headers: bool,
}

impl OnlyDecodingShows {
    pub const fn and(self, other: Self) -> Self {
        Self {
            blocks: self.blocks || other.blocks,
            starts_of_blocks: self.starts_of_blocks || other.starts_of_blocks,
            content_headers: self.content_headers || other.content_headers,
        }
    }

    pub const fn everything_looked_for(self) -> bool {
        self.starts_of_blocks && self.content_headers
    }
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

    pub fn beyond(&mut self, as_written: &mut Self) -> OnlyDecodingShows {
        let given = std::mem::take(&mut self.given);
        let by_the_other = std::mem::take(&mut as_written.given);
        let starts_of_blocks = given.more_starts_than_are_compared
            || given
                .announced
                .iter()
                .any(|line| !by_the_other.announced.contains(line));
        let blocks = starts_of_blocks
            || given.more_than_is_compared
            || (!given.data.is_empty() && given.data != by_the_other.data)
            || given
                .named
                .iter()
                .any(|named| !by_the_other.named.contains(named));
        let content_headers = given.more_headers_than_are_compared
            || given
                .content_headers
                .iter()
                .any(|line| !by_the_other.content_headers.contains(line));
        OnlyDecodingShows {
            blocks,
            starts_of_blocks,
            content_headers,
        }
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
        if let Some(name) = name_of_a_content_header(&line.text) {
            self.given.states(name);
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
            self.more_starts_than_are_compared = true;
        }
    }

    fn states(&mut self, name: Vec<u8>) {
        if self.content_headers.contains(&name) {
            return;
        }
        if self.content_headers.len() < HEADERS_COMPARED_AT_ONCE {
            self.content_headers.push(name);
        } else {
            self.more_headers_than_are_compared = true;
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

fn name_of_a_content_header(line: &[u8]) -> Option<Vec<u8>> {
    let end = memchr(b':', line)?;
    let name = line.get(..end)?.to_ascii_lowercase();
    name.starts_with(CONTENT_HEADER).then_some(name)
}

const fn is_one_line_end(ends: [u8; 2]) -> bool {
    matches!(ends, [b'\n', b'\r'] | [b'\r', b'\n'])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn giving(given: Given) -> BlocksGiven {
        BlocksGiven {
            given,
            ..BlocksGiven::default()
        }
    }

    #[test]
    fn each_thing_a_text_gives_alone_is_more_than_a_text_that_does_not_give_it() {
        type Giving = fn() -> Given;
        let gives: [Giving; 6] = [
            || Given {
                announced: vec![b"begin 644 a".to_vec()],
                ..Given::default()
            },
            || Given {
                data: b"words".to_vec(),
                ..Given::default()
            },
            || Given {
                named: vec![BlockEnded::BinhexFile],
                ..Given::default()
            },
            || Given {
                more_than_is_compared: true,
                ..Given::default()
            },
            || Given {
                content_headers: vec![b"content-type".to_vec()],
                ..Given::default()
            },
            || Given {
                more_starts_than_are_compared: true,
                more_headers_than_are_compared: true,
                ..Given::default()
            },
        ];
        for (nth, given) in gives.iter().enumerate() {
            let alone = giving(given()).beyond(&mut BlocksGiven::default());
            assert_eq!(alone.blocks, nth != 4, "{nth}");
            assert_eq!(alone.starts_of_blocks, [0, 5].contains(&nth), "{nth}");
            assert_eq!(alone.content_headers, nth >= 4, "{nth}");
            let nothing = BlocksGiven::default().beyond(&mut giving(given()));
            assert_eq!(nothing, OnlyDecodingShows::default(), "{nth}");
            if ![3, 5].contains(&nth) {
                let same = giving(given()).beyond(&mut giving(given()));
                assert_eq!(same, OnlyDecodingShows::default(), "{nth}");
            }
        }
    }
    #[test]
    fn a_header_is_shown_by_decoding_alone_when_its_name_is_not_written_whatever_its_value() {
        for (decoded, written, shown) in [
            (
                b"Content-Type: a/b; boundary\x16\n".as_slice(),
                b"Content-Type: a/b; boundary=16\n".as_slice(),
                false,
            ),
            (b"Content-Type: a/b\n", b"=43ontent-Type: a/b\n", true),
            (b"CONTENT-type: a/b\n", b"content-Type: a/b\n", false),
            (b"Content- words\n", b"=43ontent- words\n", false),
        ] {
            let mut decoded_gives = BlocksGiven::default();
            let mut written_gives = BlocksGiven::default();
            decoded_gives.take(decoded);
            written_gives.take(written);
            assert_eq!(
                decoded_gives.beyond(&mut written_gives).content_headers,
                shown,
                "{decoded:?}"
            );
        }
    }
}
