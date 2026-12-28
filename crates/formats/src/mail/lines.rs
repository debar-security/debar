use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};
use memchr::{memchr, memchr2};

use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::object::Object;

const MOST_BYTES_A_LINE_READ_TAKES: usize = 999;
const BYTES_OF_A_CHUNK_AT_FIRST: usize = 1024;
const BYTES_OF_A_CHUNK_IN_A_LONG_READ: usize = 64 * 1024;
const WORK_OF_A_LINE_IN_BYTES: usize = 11;
const WORK_OF_HOLDING_A_LINE_FEED_IN_BYTES: usize = 6;
const WORK_OF_TAKING_A_LINE_IN_BYTES: usize = 32;

pub fn charge_work_on(object: &Object<'_>, bytes: usize) -> Result<(), InputError> {
    object.work().charge_bytes_within_the_budget(
        ByteWork::ConvertedAgain,
        u64::try_from(bytes).unwrap_or(u64::MAX),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    First,
    Again,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawLine {
    pub start: u64,
    pub ends: u64,
    pub cut: bool,
    pub ended_by: &'static [u8],
    pub text: Vec<u8>,
}

impl RawLine {
    pub fn after(&self) -> u64 {
        self.ends
            .saturating_add(u64::try_from(self.ended_by.len()).unwrap_or(u64::MAX))
    }

    pub fn leaves_bytes_out(&self) -> bool {
        let written = self.ends.saturating_sub(self.start);
        u64::try_from(self.text.len()).unwrap_or(u64::MAX) != written
    }

    pub fn is_not_kept_as_written(&self) -> bool {
        self.ended_by == b"\r" || self.leaves_bytes_out()
    }
}

pub struct LineReader<'o> {
    object: Object<'o>,
    reading: Reading,
    at: u64,
    end: u64,
    chunk: Vec<u8>,
    chunk_start: u64,
    likely_done_at: u64,
    room_ahead: Option<GrowingRoom>,
    returns_alone_up_to: u64,
}

impl<'o> LineReader<'o> {
    pub fn new(object: &Object<'o>, from: u64, to: u64, reading: Reading) -> Self {
        Self {
            object: object.clone(),
            reading,
            at: from,
            end: to.min(object.length()),
            chunk: Vec::new(),
            chunk_start: from,
            returns_alone_up_to: from,
            likely_done_at: u64::MAX,
            room_ahead: None,
        }
    }

    pub fn reading_ahead_within(self, memory: &BoundedMemory) -> Self {
        Self {
            room_ahead: Some(memory.to_read_faster().growing_room()),
            ..self
        }
    }

    pub const fn likely_done_at(mut self, position: u64) -> Self {
        self.likely_done_at = position;
        self
    }

    pub const fn position(&self) -> u64 {
        self.at
    }

    pub const fn move_to(&mut self, position: u64) {
        self.at = position;
    }

    fn charge_a_line(&self, start: u64, takes_text: bool) -> Result<(), InputError> {
        let length = usize::try_from(self.at.saturating_sub(start)).unwrap_or(usize::MAX);
        charge_work_on(
            &self.object,
            length
                .saturating_add(WORK_OF_A_LINE_IN_BYTES)
                .saturating_add(if takes_text {
                    WORK_OF_TAKING_A_LINE_IN_BYTES
                } else {
                    0
                }),
        )
    }

    pub fn held_between(&self, from: u64, to: u64) -> Option<&[u8]> {
        let index = |place: u64| usize::try_from(place.checked_sub(self.chunk_start)?).ok();
        self.chunk.get(index(from)?..index(to)?)
    }

    pub fn byte_at_position(&mut self) -> Result<Option<u8>, InputError> {
        self.byte(self.at)
    }

    pub fn next_line(&mut self) -> Result<Option<RawLine>, InputError> {
        let start = self.at;
        let mut position = start;
        let mut taken = 0usize;
        let mut text = Vec::new();
        let mut ended = None;
        while ended.is_none() && taken < MOST_BYTES_A_LINE_READ_TAKES {
            let ahead =
                self.bytes_from(position, MOST_BYTES_A_LINE_READ_TAKES.saturating_sub(taken))?;
            if ahead.is_empty() {
                if text.is_empty() {
                    return Ok(None);
                }
                break;
            }
            let line_end = memchr2(b'\n', b'\r', ahead);
            let of_the_line = ahead
                .get(..line_end.unwrap_or(ahead.len()))
                .unwrap_or_default();
            text.extend_from_slice(of_the_line);
            if memchr(0, of_the_line).is_some() {
                text.retain(|byte| *byte != 0);
            }
            taken = taken.saturating_add(of_the_line.len());
            position = position.saturating_add(length_of(of_the_line.len()));
            ended = line_end.and_then(|at| ahead.get(at)).copied();
        }
        let ends = position;
        let ended_by: &[u8] = match ended {
            None => b"",
            Some(first) => {
                position = position.saturating_add(1);
                let (alone, both, partner): (&[u8], &[u8], u8) = if first == b'\n' {
                    (b"\n", b"\n\r", b'\r')
                } else {
                    (b"\r", b"\r\n", b'\n')
                };
                if self.byte(position)? == Some(partner) {
                    position = position.saturating_add(1);
                    both
                } else {
                    alone
                }
            }
        };
        self.at = position;
        self.charge_a_line(start, taken > 0)?;
        Ok(Some(RawLine {
            start,
            ends,
            cut: ended.is_none() && taken == MOST_BYTES_A_LINE_READ_TAKES,
            ended_by,
            text,
        }))
    }

    pub fn goes_past_returns_and_a_line_feed(&mut self) -> Result<bool, InputError> {
        if self.at < self.returns_alone_up_to {
            return Ok(false);
        }
        let mut position = self.at;
        loop {
            let ahead = self.bytes_from(position, usize::MAX)?;
            let returns = ahead.iter().take_while(|byte| **byte == b'\r').count();
            let next = ahead.get(returns).copied();
            let nothing_left = ahead.is_empty();
            position = position.saturating_add(length_of(returns));
            if next.is_none() && !nothing_left {
                continue;
            }
            let looked_at = position.saturating_sub(self.at);
            charge_work_on(
                &self.object,
                usize::try_from(looked_at).unwrap_or(usize::MAX),
            )?;
            if next == Some(b'\n') {
                self.at = position.saturating_add(1);
                return Ok(true);
            }
            self.returns_alone_up_to = position;
            return Ok(false);
        }
    }

    pub fn next_line_up_to_a_line_feed(&mut self) -> Result<Option<RawLine>, InputError> {
        let start = self.at;
        let mut position = start;
        let mut text: Vec<u8> = Vec::new();
        while text.last() != Some(&b'\n') {
            let ahead = self.bytes_from(
                position,
                MOST_BYTES_A_LINE_READ_TAKES.saturating_sub(text.len()),
            )?;
            if ahead.is_empty() {
                break;
            }
            let taken = memchr(b'\n', ahead).map_or(ahead.len(), |feed| feed.saturating_add(1));
            text.extend_from_slice(ahead.get(..taken).unwrap_or_default());
            position = position.saturating_add(length_of(taken));
        }
        if text.is_empty() {
            return Ok(None);
        }
        self.at = position;
        charge_work_on(&self.object, WORK_OF_HOLDING_A_LINE_FEED_IN_BYTES)?;
        self.charge_a_line(start, text.len() > 1)?;
        Ok(Some(RawLine {
            start,
            ends: position,
            cut: false,
            ended_by: b"",
            text,
        }))
    }

    fn byte(&mut self, offset: u64) -> Result<Option<u8>, InputError> {
        Ok(self.bytes_from(offset, 1)?.first().copied())
    }

    fn bytes_from(&mut self, offset: u64, most: usize) -> Result<&[u8], InputError> {
        if offset >= self.end {
            return Ok(&[]);
        }
        let chunk_end = self.chunk_start.saturating_add(length_of(self.chunk.len()));
        if offset < self.chunk_start || offset >= chunk_end {
            self.fill_from(offset)?;
        }
        let index = usize::try_from(offset.saturating_sub(self.chunk_start)).unwrap_or(usize::MAX);
        let held = self.chunk.get(index..).unwrap_or_default();
        Ok(held.get(..most).unwrap_or(held))
    }

    fn as_much_as_has_room(&mut self, wanted: usize) -> usize {
        let Some(room) = &mut self.room_ahead else {
            return wanted;
        };
        let more = length_of(wanted).saturating_sub(room.charged());
        if room.grown_by(more) {
            return wanted;
        }
        let charged = usize::try_from(room.charged()).unwrap_or(usize::MAX);
        wanted.min(charged.max(BYTES_OF_A_CHUNK_AT_FIRST))
    }

    fn fill_from(&mut self, offset: u64) -> Result<(), InputError> {
        let reads_on = !self.chunk.is_empty()
            && offset == self.chunk_start.saturating_add(length_of(self.chunk.len()));
        let goes_past_its_likely_end =
            self.chunk_start < self.likely_done_at && offset >= self.likely_done_at;
        let chunk = if reads_on && !goes_past_its_likely_end {
            self.chunk
                .len()
                .saturating_mul(2)
                .min(BYTES_OF_A_CHUNK_IN_A_LONG_READ)
        } else {
            BYTES_OF_A_CHUNK_AT_FIRST
        };
        let up_to = if offset < self.likely_done_at {
            self.end.min(self.likely_done_at)
        } else {
            self.end
        };
        let left = usize::try_from(up_to.saturating_sub(offset)).unwrap_or(usize::MAX);
        let chunk = self.as_much_as_has_room(chunk.min(left));
        self.chunk
            .reserve_exact(chunk.saturating_sub(self.chunk.len()));
        self.chunk.resize(chunk, 0);
        match self.reading {
            Reading::First => self.object.read_at(offset, &mut self.chunk)?,
            Reading::Again => self.object.read_again_at(offset, &mut self.chunk)?,
        }
        self.chunk_start = offset;
        Ok(())
    }
}

fn length_of(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

pub fn without_line_ends(text: &[u8]) -> &[u8] {
    let kept = text
        .iter()
        .rposition(|byte| *byte != b'\n' && *byte != b'\r')
        .map_or(0, |last| last.saturating_add(1));
    text.get(..kept).unwrap_or_default()
}

pub fn up_to_the_first_nul(text: &[u8]) -> &[u8] {
    let kept = text
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(text.len());
    text.get(..kept).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn lines_of(bytes: &[u8]) -> Vec<Vec<u8>> {
        let object = Object::held(bytes.to_vec(), debar_matching::WorkMeter::unlimited());
        let mut reader = LineReader::new(&object, 0, object.length(), Reading::First);
        let mut lines = Vec::new();
        while let Some(line) = reader.next_line().unwrap() {
            lines.push(line.text);
        }
        lines
    }

    #[test]
    fn each_of_the_four_line_ends_ends_one_line() {
        assert_eq!(
            lines_of(b"a\nb\r\nc\rd\n\re\r\r\nf"),
            [
                b"a".to_vec(),
                b"b".to_vec(),
                b"c".to_vec(),
                b"d".to_vec(),
                b"e".to_vec(),
                b"".to_vec(),
                b"f".to_vec()
            ]
        );
    }

    #[test]
    fn a_nul_is_dropped_but_counts_toward_the_longest_line() {
        let mut long = vec![0u8; 3];
        long.extend(vec![b'x'; 996]);
        long.extend_from_slice(b"\nz");
        let lines = lines_of(&long);
        assert_eq!(lines[0].len(), 996);
        assert_eq!(lines[1], b"");
        assert_eq!(lines[2], b"z");
    }

    #[test]
    fn a_line_of_only_nuls_at_the_end_is_no_line() {
        assert_eq!(lines_of(b"a\n\0\0"), [b"a".to_vec()]);
    }

    #[test]
    fn a_line_and_its_end_are_read_whole_wherever_the_read_chunks_end() {
        for length in 900..1100 {
            let long = vec![b'a'; MOST_BYTES_A_LINE_READ_TAKES.min(length)];
            let mut bytes = b"b\r\n".repeat(length.saturating_sub(900));
            bytes.extend_from_slice(&long);
            bytes.extend_from_slice(b"\r\nc\0d\n\re");
            let mut expected = vec![b"b".to_vec(); length.saturating_sub(900)];
            expected.push(long);
            if length >= MOST_BYTES_A_LINE_READ_TAKES {
                expected.push(Vec::new());
            }
            expected.extend([b"cd".to_vec(), b"e".to_vec()]);
            assert_eq!(lines_of(&bytes), expected, "{length}");
        }
    }

    #[test]
    fn a_mailbox_line_holds_at_most_as_many_bytes_as_a_read_takes_its_line_feed_among_them() {
        for (length, taken) in [(997, 998), (998, 999), (999, 999), (1000, 999)] {
            let mut bytes = vec![b'x'; length];
            bytes.extend_from_slice(b"\nz");
            let object = Object::held(bytes.clone(), debar_matching::WorkMeter::unlimited());
            let mut reader = LineReader::new(&object, 0, object.length(), Reading::First);
            let first = reader.next_line_up_to_a_line_feed().unwrap().unwrap().text;
            assert_eq!(first, bytes[..taken], "{length}");
        }
    }
}
