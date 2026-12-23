use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::pdf::document::DocumentBytes;
use crate::pdf::objects::object_id;
use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::cross_references::{CrossReferences, Place};
use crate::pdf::syntax::stream_dictionary::{CLAIMANTS_TOLD_APART, Claimants};
use crate::pdf::tokens::{is_digit, is_structure_space};

const BEFORE_THE_J_OF_OBJ: &[u8] = b"ob";
const BEFORE_THE_X_OF_STARTXREF: &[u8] = b"start";
const AFTER_THE_X_OF_STARTXREF: &[u8] = b"ref";
const ENDS_OF_THE_KEYWORDS: [[u8; 2]; 2] = [*b"bj", *b"tx"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    pub start: u64,
    pub id: u32,
    pub listed: bool,
}

pub struct HeadsSearchedFor {
    heads: ChargedList<Head>,
    last_startxref_ends: Option<u64>,
}

pub struct ObjectHeads {
    heads: ChargedList<Head>,
    by_number: ChargedList<u32>,
    tables: CrossReferences,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoRoomForTheHeads;

impl HeadsSearchedFor {
    pub fn found_in(
        text: &DocumentBytes<'_>,
        memory: &BoundedMemory,
    ) -> Result<Self, NoRoomForTheHeads> {
        let mut heads = ChargedList::within(memory);
        let mut last_startxref_ends = None;
        let mut from = 0;
        while let Some(at) = text.find_either(ENDS_OF_THE_KEYWORDS, from, Searchable::length(text))
        {
            from = at.saturating_add(1);
            if let Some(keyword_at) = follows(text, at, BEFORE_THE_J_OF_OBJ)
                && text.byte(at) == Some(b'j')
            {
                let head = number_before(text, keyword_at).map(|id| Head {
                    start: from,
                    id,
                    listed: false,
                });
                if head.is_some_and(|head| !heads.pushed(head)) {
                    return Err(NoRoomForTheHeads);
                }
            } else if follows(text, at, BEFORE_THE_X_OF_STARTXREF).is_some()
                && holds_at(text, from, AFTER_THE_X_OF_STARTXREF)
            {
                last_startxref_ends =
                    Some(from.saturating_add(Searchable::length(AFTER_THE_X_OF_STARTXREF)));
            }
        }
        Ok(Self {
            heads,
            last_startxref_ends,
        })
    }

    pub const fn last_startxref_ends(&self) -> Option<u64> {
        self.last_startxref_ends
    }
}

impl ObjectHeads {
    pub fn listed_or_searched_for(
        searched: HeadsSearchedFor,
        tables: CrossReferences,
        memory: &BoundedMemory,
    ) -> Result<Self, NoRoomForTheHeads> {
        let mut heads = searched.heads;
        let found_by_the_search = heads.len();
        for (id, start) in tables.starts() {
            let searched = heads
                .as_slice()
                .get(..found_by_the_search)
                .unwrap_or_default();
            let at = searched.partition_point(|head| head.start < start);
            if let Some(head) = heads.get_mut(at)
                && at < found_by_the_search
                && head.start == start
            {
                head.listed = true;
            } else if !heads.pushed(Head {
                start,
                id,
                listed: true,
            }) {
                return Err(NoRoomForTheHeads);
            }
        }
        if heads.len() > found_by_the_search {
            heads.sort_by_key(|head| head.start);
        }
        let mut by_number = ChargedList::within(memory);
        for index in 0..heads.len() {
            if !u32::try_from(index).is_ok_and(|index| by_number.pushed(index)) {
                return Err(NoRoomForTheHeads);
            }
        }
        let id_of = |index: &u32| {
            usize::try_from(*index)
                .ok()
                .and_then(|index| heads.as_slice().get(index))
                .map(|head| head.id)
        };
        by_number.sort_by_key(id_of);
        Ok(Self {
            heads,
            by_number,
            tables,
        })
    }

    pub fn heads(&self) -> &[Head] {
        self.heads.as_slice()
    }

    pub fn is_listed(&self, start: u64) -> bool {
        self.at_or_after(start)
            .is_some_and(|head| head.start == start && head.listed)
    }

    pub fn next_after(&self, start: u64) -> Option<u64> {
        self.at_or_after(start.saturating_add(1))
            .map(|head| head.start)
    }

    fn at_or_after(&self, start: u64) -> Option<&Head> {
        let heads = self.heads.as_slice();
        heads.get(heads.partition_point(|head| head.start < start))
    }

    pub fn numbered(&self, id: u32) -> Claimants {
        match self.tables.place_of(id) {
            Some(Place::InTheDocument { start }) => Claimants {
                starts: vec![start],
                settled_by_a_table: true,
            },
            Some(Place::Elsewhere) => Claimants {
                starts: Vec::new(),
                settled_by_a_table: true,
            },
            None => Claimants {
                starts: self.last_first(id),
                settled_by_a_table: false,
            },
        }
    }

    fn last_first(&self, id: u32) -> Vec<u64> {
        let numbered = self.by_number.as_slice();
        let head = |index: &u32| {
            usize::try_from(*index)
                .ok()
                .and_then(|index| self.heads.as_slice().get(index))
        };
        let end = numbered.partition_point(|index| head(index).is_some_and(|head| head.id <= id));
        numbered
            .get(..end)
            .unwrap_or_default()
            .iter()
            .rev()
            .filter_map(head)
            .take_while(|head| head.id == id)
            .take(CLAIMANTS_TOLD_APART)
            .map(|head| head.start)
            .collect()
    }
}

fn follows<T: Searchable + ?Sized>(text: &T, at: u64, before: &[u8]) -> Option<u64> {
    let starts = at.checked_sub(Searchable::length(before))?;
    holds_at(text, starts, before).then_some(starts)
}

fn holds_at<T: Searchable + ?Sized>(text: &T, at: u64, wanted: &[u8]) -> bool {
    (at..)
        .zip(wanted)
        .all(|(at, byte)| text.byte(at) == Some(*byte))
}

fn number_before<T: Searchable + ?Sized>(text: &T, keyword_at: u64) -> Option<u32> {
    let generation_ends = white_space_back(text, keyword_at)?;
    let (generation_starts, generation) = digits_back(text, generation_ends)?;
    let number_ends = white_space_back(text, generation_starts)?;
    let (number_starts, number) = digits_back(text, number_ends)?;
    let stands_alone = number_starts
        .checked_sub(1)
        .and_then(|before| text.byte(before))
        .is_none_or(|before| !before.is_ascii_alphanumeric() && before != b'.');
    stands_alone.then(|| object_id(number, generation))
}

fn white_space_back<T: Searchable + ?Sized>(text: &T, end: u64) -> Option<u64> {
    let mut at = end;
    while let Some(before) = at.checked_sub(1)
        && text.byte(before).is_some_and(is_structure_space)
    {
        at = before;
    }
    (at < end).then_some(at)
}

fn digits_back<T: Searchable + ?Sized>(text: &T, end: u64) -> Option<(u64, u64)> {
    let mut at = end;
    let mut number = 0u64;
    let mut unit = 1u64;
    while let Some(before) = at.checked_sub(1)
        && let Some(digit) = text.byte(before).filter(|byte| is_digit(*byte))
    {
        let value = u64::from(digit.saturating_sub(b'0'));
        number = number.saturating_add(value.saturating_mul(unit));
        unit = unit.saturating_mul(10);
        at = before;
    }
    (at < end).then_some((at, number))
}
