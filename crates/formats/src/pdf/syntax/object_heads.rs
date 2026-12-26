use std::cell::OnceCell;

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::pdf::document::DocumentBytes;
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::stream_dictionary::lowest_bits_of;
use crate::pdf::tokens::{is_digit, is_structure_space};

const BEFORE_THE_J_OF_OBJ: &[u8] = b"ob";
const BEFORE_THE_M_OF_STREAM: &[u8] = b"strea";
const BEFORE_THE_M_OF_ENDSTREAM: &[u8] = b"endstrea";
const VERTICAL_TAB: u8 = 0x0b;
const ENDS_OF_THE_KEYWORDS: [[u8; 2]; 2] = [*b"bj", *b"am"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    pub start: u64,
    pub number: u32,
    pub generation: u8,
}

pub struct ObjectHeads {
    heads: ChargedList<Head>,
    keywords_of_streams: ChargedList<u64>,
    by_number: OnceCell<Option<ChargedList<u32>>>,
    memory: BoundedMemory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoRoomForTheHeads;

impl ObjectHeads {
    pub fn found_in(
        text: &DocumentBytes<'_>,
        memory: &BoundedMemory,
    ) -> Result<Self, NoRoomForTheHeads> {
        let mut heads = ChargedList::within(memory);
        let mut keywords_of_streams = ChargedList::within(memory);
        let mut from = 0;
        while let Some(at) = text.find_either(ENDS_OF_THE_KEYWORDS, from, Searchable::length(text))
        {
            from = at.saturating_add(1);
            let last = text.byte(at);
            let had_room = if last == Some(b'j')
                && let Some(keyword_at) = follows(text, at, BEFORE_THE_J_OF_OBJ)
            {
                numbers_before(text, keyword_at).is_none_or(|(number, generation)| {
                    heads.pushed(Head {
                        start: from,
                        number,
                        generation,
                    })
                })
            } else if last == Some(b'm')
                && let Some(keyword_at) = follows(text, at, BEFORE_THE_M_OF_STREAM)
                && begins_data_after_a_dictionary(text, keyword_at, from)
            {
                keywords_of_streams.pushed(keyword_at)
            } else {
                true
            };
            if !had_room {
                return Err(NoRoomForTheHeads);
            }
        }
        Ok(Self {
            heads,
            keywords_of_streams,
            by_number: OnceCell::new(),
            memory: memory.clone(),
        })
    }

    pub fn heads(&self) -> &[Head] {
        self.heads.as_slice()
    }

    pub fn a_stream_begins_within(&self, from: u64, end: u64) -> bool {
        let keywords = self.keywords_of_streams.as_slice();
        keywords
            .get(keywords.partition_point(|at| *at < from))
            .is_some_and(|at| *at < end)
    }

    pub fn whose_value_starts_at(&self, start: u64) -> Option<&Head> {
        let heads = self.heads.as_slice();
        heads
            .get(heads.partition_point(|head| head.start < start))
            .filter(|head| head.start == start)
    }

    pub fn next_after(&self, start: u64) -> Option<&Head> {
        let heads = self.heads.as_slice();
        heads.get(heads.partition_point(|head| head.start <= start))
    }

    pub fn numbered(&self, number: u32) -> Result<impl Iterator<Item = &Head>, NoRoomForTheHeads> {
        let by_number = self
            .by_number
            .get_or_init(|| self.in_the_order_of_their_numbers())
            .as_ref()
            .ok_or(NoRoomForTheHeads)?
            .as_slice();
        let first = by_number
            .partition_point(|index| self.head(*index).is_some_and(|head| head.number < number));
        Ok(by_number
            .get(first..)
            .unwrap_or_default()
            .iter()
            .map_while(|index| self.head(*index))
            .take_while(move |head| head.number == number))
    }

    fn head(&self, index: u32) -> Option<&Head> {
        self.heads.as_slice().get(usize::try_from(index).ok()?)
    }

    fn in_the_order_of_their_numbers(&self) -> Option<ChargedList<u32>> {
        let mut by_number = ChargedList::within(&self.memory);
        for index in 0..self.heads.len() {
            if !by_number.pushed(u32::try_from(index).ok()?) {
                return None;
            }
        }
        by_number.sort_by_key(|index| self.head(*index).map(|head| head.number));
        Some(by_number)
    }
}

fn follows<T: Searchable + ?Sized>(text: &T, at: u64, before: &[u8]) -> Option<u64> {
    let starts = at.checked_sub(Searchable::length(before))?;
    (starts..)
        .zip(before)
        .all(|(at, byte)| text.byte(at) == Some(*byte))
        .then_some(starts)
}

fn begins_data_after_a_dictionary<T: Searchable + ?Sized>(
    text: &T,
    keyword_at: u64,
    keyword_ends: u64,
) -> bool {
    follows(
        text,
        keyword_ends.saturating_sub(1),
        BEFORE_THE_M_OF_ENDSTREAM,
    )
    .is_none()
        && separated_before(text, keyword_at, |ends| {
            ends.checked_sub(1)
                .and_then(|last| text.byte(last))
                .filter(|last| *last == b'>')
        })
        .is_some()
}

const fn separates_numbers(byte: u8) -> bool {
    is_structure_space(byte) || byte == VERTICAL_TAB
}

fn numbers_before<T: Searchable + ?Sized>(text: &T, keyword_at: u64) -> Option<(u32, u8)> {
    separated_before(text, keyword_at, |ends| {
        let (starts, generation) = digits_back(text, ends)?;
        let unsigned = starts
            .checked_sub(1)
            .filter(|before| matches!(text.byte(*before), Some(b'-' | b'+')))
            .unwrap_or(starts);
        let number = separated_before(text, unsigned, |ends| {
            (ends < unsigned)
                .then(|| digits_back(text, ends))
                .flatten()
                .map(|(_, number)| number)
        })?;
        let [lowest, ..] = generation.to_le_bytes();
        Some((lowest_bits_of(number), lowest))
    })
}

fn separated_before<T: Searchable + ?Sized, R>(
    text: &T,
    end: u64,
    read: impl Fn(u64) -> Option<R>,
) -> Option<R> {
    let mut at = end;
    let mut after_a_line = false;
    while let Some(before) = at.checked_sub(1)
        && let Some(byte) = text.byte(before).filter(|byte| separates_numbers(*byte))
    {
        after_a_line |= matches!(byte, b'\r' | b'\n');
        at = before;
    }
    if let Some(found) = read(at) {
        return Some(found);
    }
    if !after_a_line {
        return None;
    }
    let mut line_starts = at;
    while let Some(before) = line_starts.checked_sub(1)
        && text
            .byte(before)
            .is_some_and(|byte| !matches!(byte, b'\r' | b'\n'))
    {
        line_starts = before;
    }
    let mut from = line_starts;
    while let Some(comment) = text.find_byte(b'%', from, at) {
        let mut ends = comment;
        while let Some(before) = ends.checked_sub(1)
            && ends > line_starts
            && text.byte(before).is_some_and(separates_numbers)
        {
            ends = before;
        }
        if let Some(found) = read(ends) {
            return Some(found);
        }
        from = comment.saturating_add(1);
    }
    None
}

fn digits_back<T: Searchable + ?Sized>(text: &T, end: u64) -> Option<(u64, u64)> {
    let mut at = end;
    let mut number = 0u64;
    let mut unit = 1u64;
    while let Some(before) = at.checked_sub(1)
        && let Some(digit) = text.byte(before).filter(|byte| is_digit(*byte))
    {
        let value = u64::from(digit.saturating_sub(b'0'));
        number = number.wrapping_add(value.wrapping_mul(unit));
        unit = unit.wrapping_mul(10);
        at = before;
    }
    (at < end).then_some((at, number))
}
