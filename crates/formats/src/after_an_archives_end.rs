use std::collections::VecDeque;

use debar_image::ObjectKind;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::Accounts;
use crate::charged_instructions::charge_instructions;
use crate::little_endian::read_within;
use crate::module::ObjectWindow;
use crate::object::Object;

const PIECE: u64 = 64 * 1024;
const INSTRUCTIONS_FOR_A_PIECE: u64 = 600;
const INSTRUCTIONS_FOR_A_BYTE_PASSED_OVER: u64 = 12;
const BYTES_OF_A_FIRST_MARK: u64 = 16;
const FIRST_MARKS_BEHIND_ZEROS: [(&[u8], u64); 6] = [
    (b"\x01CD001", 32_768),
    (b"CD001", 32_769),
    (b"BEA01", 32_769),
    (b"H+\0\x04", 1024),
    (b"HX\0\x05", 1024),
    (b"\xef\xbe\xad\xdeNullsoftInst", 4),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryTheEndCuts {
    pub header_at: u64,
    pub data: ObjectWindow,
}

impl EntryTheEndCuts {
    pub fn with_data_from(archive: &Object<'_>, header_at: u64, data_at: u64) -> Self {
        Self {
            header_at,
            data: ObjectWindow {
                offset: data_at,
                length: archive.length().saturating_sub(data_at),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstHeader {
    pub at: u64,
    pub opened_as: Option<ObjectKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandedOnAfterTheEnd {
    pub window: ObjectWindow,
    pub kind: Option<ObjectKind>,
}

#[derive(Debug, Default)]
pub struct HandedOn(VecDeque<HandedOnAfterTheEnd>);

impl HandedOn {
    pub fn only(window: ObjectWindow) -> Self {
        let mut handed_on = Self::default();
        handed_on.add(window);
        handed_on
    }

    pub fn archives_in(
        rest: ObjectWindow,
        first_header_from: impl Fn(u64) -> Result<Option<FirstHeader>, InputError>,
        entry_the_end_cuts: impl Fn(u64) -> Result<Option<EntryTheEndCuts>, InputError>,
    ) -> Result<Self, InputError> {
        let Some(first) = first_header_from(rest.offset)? else {
            return Ok(Self::only(rest));
        };
        let mut handed_on = Self::default();
        if first.at != rest.offset {
            handed_on.add(rest);
        }
        let mut next = Some(first);
        while let Some(FirstHeader { at, opened_as }) = next.take() {
            let cut = entry_the_end_cuts(at)?;
            let whole_entries_end = cut.map_or(rest.end(), |cut| cut.header_at);
            handed_on.add_of_kind(
                opened_as,
                ObjectWindow {
                    offset: at,
                    length: whole_entries_end.saturating_sub(at),
                },
            );
            if let Some(EntryTheEndCuts { header_at, data }) = cut {
                next = first_header_from(data.offset)?.filter(|found| found.at > header_at);
                handed_on.add(data.up_to(next.map_or(data.end(), |found| found.at)));
            }
        }
        Ok(handed_on)
    }

    pub fn add(&mut self, window: ObjectWindow) {
        self.add_of_kind(None, window);
    }

    fn add_of_kind(&mut self, kind: Option<ObjectKind>, window: ObjectWindow) {
        if window.length > 0 {
            self.0.push_back(HandedOnAfterTheEnd { window, kind });
        }
    }

    pub fn add_all(&mut self, more: Self) {
        self.0.extend(more.0);
    }

    pub fn next(&mut self) -> Option<HandedOnAfterTheEnd> {
        self.0.pop_front()
    }
}

pub fn first_byte_not_zero(object: &Object<'_>, from: u64) -> Result<Option<u64>, InputError> {
    first_byte_where(object, from, |_, byte| byte != 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BehindTheBlanks {
    pub last_white_space_ends_at: Option<u64>,
    pub first_other_byte_at: u64,
}

pub fn behind_the_blanks(
    object: &Object<'_>,
    from: u64,
) -> Result<Option<BehindTheBlanks>, InputError> {
    let mut last_white_space_ends_at = None;
    let first_other = first_byte_where(object, from, |at, byte| {
        let is_white_space = matches!(byte, b'\t' | b'\n' | b'\x0c' | b'\r' | b' ');
        if is_white_space {
            last_white_space_ends_at = Some(at.saturating_add(1));
        }
        !is_white_space && byte != 0
    })?;
    Ok(first_other.map(|first_other_byte_at| BehindTheBlanks {
        last_white_space_ends_at,
        first_other_byte_at,
    }))
}

fn first_byte_where(
    object: &Object<'_>,
    from: u64,
    mut is_sought: impl FnMut(u64, u8) -> bool,
) -> Result<Option<u64>, InputError> {
    let mut at = from;
    let mut piece = Vec::new();
    while at < object.length() {
        let taken = object.length().saturating_sub(at).min(PIECE);
        piece.resize(usize::try_from(taken).unwrap_or(0), 0);
        charge_instructions(
            &object.work(),
            INSTRUCTIONS_FOR_A_PIECE
                .saturating_add(taken.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_PASSED_OVER)),
        )?;
        object.read_at(at, &mut piece)?;
        for (place, byte) in (at..).zip(&piece) {
            if is_sought(place, *byte) {
                return Ok(Some(place));
            }
        }
        at = at.saturating_add(taken);
    }
    Ok(None)
}

pub fn start_of_what_is_marked_at(
    object: &Object<'_>,
    first_not_zero: u64,
    not_before: u64,
) -> Result<Option<u64>, InputError> {
    let present = object
        .length()
        .saturating_sub(first_not_zero)
        .min(BYTES_OF_A_FIRST_MARK);
    let read = read_within(object, first_not_zero, present)?.unwrap_or_default();
    Ok(FIRST_MARKS_BEHIND_ZEROS
        .iter()
        .find(|(mark, _)| read.starts_with(mark))
        .and_then(|(_, zeros)| first_not_zero.checked_sub(*zeros))
        .filter(|start| *start >= not_before))
}

pub fn what_follows_the_end(
    archive: &Object<'_>,
    end: u64,
    in_blocks_of: u64,
    accounts: &Accounts,
) -> Result<Option<ObjectWindow>, InputError> {
    match what_stands_behind(&accounts.read_apart(archive), end, in_blocks_of) {
        Err(InputError::WorkSpent) => Ok(None),
        found => found,
    }
}

pub fn what_stands_behind(
    archive: &Object<'_>,
    end: u64,
    in_blocks_of: u64,
) -> Result<Option<ObjectWindow>, InputError> {
    if end == 0 {
        return Ok(None);
    }
    let Some(found) = first_byte_not_zero(archive, end)? else {
        return Ok(None);
    };
    let into_its_block = found
        .saturating_sub(end)
        .checked_rem(in_blocks_of)
        .unwrap_or(0);
    let offset = start_of_what_is_marked_at(archive, found, end)?
        .unwrap_or_else(|| found.saturating_sub(into_its_block));
    Ok(Some(ObjectWindow {
        offset,
        length: archive.length().saturating_sub(offset),
    }))
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn white_space_and_zeros_are_passed_over_across_pieces() {
        let of = |bytes: Vec<u8>, from: u64| {
            let object = Object::held(bytes, WorkMeter::unlimited());
            behind_the_blanks(&object, from)
                .unwrap()
                .map(|behind| (behind.last_white_space_ends_at, behind.first_other_byte_at))
        };
        assert_eq!(
            of(b"end \0\t\x0c\r\n\0\0x".to_vec(), 3),
            Some((Some(9), 11))
        );
        assert_eq!(of(b"end\0x".to_vec(), 3), Some((None, 4)));
        assert_eq!(of(b"end \0".to_vec(), 3), None);
        let piece = usize::try_from(PIECE).unwrap();
        let long = [vec![0; piece], vec![b' '], vec![0; piece], vec![b'x']].concat();
        assert_eq!(of(long, 0), Some((Some(PIECE + 1), PIECE * 2 + 1)));
    }
}
