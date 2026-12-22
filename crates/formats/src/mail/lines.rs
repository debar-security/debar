use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const MOST_BYTES_A_LINE_READ_TAKES: u64 = 999;
const CHUNK_BYTES: usize = 64 * 1024;
const WORK_OF_A_LINE_IN_BYTES: u64 = 80;
const TIMES_A_BYTE_OF_A_LINE_IS_CONVERTED: u64 = 3;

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
        }
    }

    pub const fn position(&self) -> u64 {
        self.at
    }

    pub const fn move_to(&mut self, position: u64) {
        self.at = position;
    }

    fn charge_a_line(&self, start: u64) -> Result<(), InputError> {
        self.object.work().charge_bytes_within_the_budget(
            ByteWork::ConvertedAgain,
            self.at
                .saturating_sub(start)
                .saturating_mul(TIMES_A_BYTE_OF_A_LINE_IS_CONVERTED)
                .saturating_add(WORK_OF_A_LINE_IN_BYTES),
        )
    }

    pub fn byte_at_position(&mut self) -> Result<Option<u8>, InputError> {
        self.byte(self.at)
    }

    pub fn next_line(&mut self) -> Result<Option<RawLine>, InputError> {
        let start = self.at;
        let mut position = start;
        let mut left_to_take = MOST_BYTES_A_LINE_READ_TAKES;
        let mut text = Vec::new();
        let mut ended = None;
        while left_to_take > 0 && ended.is_none() {
            let bytes = self.bytes_from(position, left_to_take)?;
            if bytes.is_empty() {
                if text.is_empty() {
                    return Ok(None);
                }
                break;
            }
            let line_end = bytes.iter().position(|byte| matches!(byte, b'\n' | b'\r'));
            let taken = bytes
                .get(..line_end.unwrap_or(bytes.len()))
                .unwrap_or_default();
            if taken.contains(&0) {
                text.extend(taken.iter().filter(|byte| **byte != 0));
            } else {
                text.extend_from_slice(taken);
            }
            let length = u64::try_from(taken.len()).unwrap_or(u64::MAX);
            position = position.saturating_add(length);
            left_to_take = left_to_take.saturating_sub(length);
            ended = line_end.and_then(|at| bytes.get(at)).copied();
        }
        let ends = position;
        let ended_by: &[u8] = match ended {
            None => b"",
            Some(first) => {
                position = position.saturating_add(1);
                let second = self.byte(position)?;
                let (alone, both, partner): (&[u8], &[u8], u8) = if first == b'\n' {
                    (b"\n", b"\n\r", b'\r')
                } else {
                    (b"\r", b"\r\n", b'\n')
                };
                if second == Some(partner) {
                    position = position.saturating_add(1);
                    both
                } else {
                    alone
                }
            }
        };
        self.at = position;
        self.charge_a_line(start)?;
        Ok(Some(RawLine {
            start,
            ends,
            cut: ended.is_none() && left_to_take == 0,
            ended_by,
            text,
        }))
    }

    pub fn next_line_up_to_a_line_feed(&mut self) -> Result<Option<RawLine>, InputError> {
        let start = self.at;
        let mut position = start;
        let mut left_to_take = MOST_BYTES_A_LINE_READ_TAKES;
        let mut text = Vec::new();
        while left_to_take > 0 && text.last() != Some(&b'\n') {
            let bytes = self.bytes_from(position, left_to_take)?;
            if bytes.is_empty() {
                break;
            }
            let length = bytes
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(bytes.len(), |at| at.saturating_add(1));
            text.extend_from_slice(bytes.get(..length).unwrap_or_default());
            let length = u64::try_from(length).unwrap_or(u64::MAX);
            position = position.saturating_add(length);
            left_to_take = left_to_take.saturating_sub(length);
        }
        if text.is_empty() {
            return Ok(None);
        }
        self.at = position;
        self.charge_a_line(start)?;
        Ok(Some(RawLine {
            start,
            ends: position,
            cut: false,
            ended_by: b"",
            text,
        }))
    }

    fn bytes_from(&mut self, offset: u64, most: u64) -> Result<&[u8], InputError> {
        if self.byte(offset)?.is_none() {
            return Ok(&[]);
        }
        let from = usize::try_from(offset.saturating_sub(self.chunk_start)).unwrap_or(usize::MAX);
        let bytes = self.chunk.get(from..).unwrap_or_default();
        let most = usize::try_from(most).unwrap_or(usize::MAX);
        Ok(bytes.get(..most).unwrap_or(bytes))
    }

    fn byte(&mut self, offset: u64) -> Result<Option<u8>, InputError> {
        if offset >= self.end {
            return Ok(None);
        }
        let chunk_end = self
            .chunk_start
            .saturating_add(u64::try_from(self.chunk.len()).unwrap_or(u64::MAX));
        if offset < self.chunk_start || offset >= chunk_end {
            self.fill_from(offset)?;
        }
        let index = usize::try_from(offset.saturating_sub(self.chunk_start)).unwrap_or(usize::MAX);
        Ok(self.chunk.get(index).copied())
    }

    fn fill_from(&mut self, offset: u64) -> Result<(), InputError> {
        let wanted = self
            .end
            .saturating_sub(offset)
            .min(u64::try_from(CHUNK_BYTES).unwrap_or(u64::MAX));
        self.chunk
            .resize(usize::try_from(wanted).unwrap_or(CHUNK_BYTES), 0);
        match self.reading {
            Reading::First => self.object.read_at(offset, &mut self.chunk)?,
            Reading::Again => self.object.read_again_at(offset, &mut self.chunk)?,
        }
        self.chunk_start = offset;
        Ok(())
    }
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
}
