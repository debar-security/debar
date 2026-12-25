use std::collections::VecDeque;

use debar_image::ObjectKind;
use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::Accounts;
use crate::module::ObjectWindow;
use crate::object::Object;

const PIECE: u64 = 64 * 1024;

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
    let mut at = from;
    let mut piece = Vec::new();
    while at < object.length() {
        let taken = object.length().saturating_sub(at).min(PIECE);
        piece.resize(usize::try_from(taken).unwrap_or(0), 0);
        object
            .work()
            .charge_bytes_within_the_budget(ByteWork::Decoded, taken)?;
        object.read_at(at, &mut piece)?;
        if let Some(found) = piece.iter().position(|byte| *byte != 0) {
            return Ok(Some(
                at.saturating_add(u64::try_from(found).unwrap_or(u64::MAX)),
            ));
        }
        at = at.saturating_add(taken);
    }
    Ok(None)
}

pub fn what_follows_the_end(
    archive: &Object<'_>,
    end: u64,
    in_blocks_of: u64,
    accounts: &Accounts,
) -> Result<Option<ObjectWindow>, InputError> {
    if end == 0 {
        return Ok(None);
    }
    let found = match first_byte_not_zero(&accounts.read_apart(archive), end) {
        Err(InputError::WorkSpent) => None,
        found => found?,
    };
    Ok(found.map(|found| {
        let into_its_block = found
            .saturating_sub(end)
            .checked_rem(in_blocks_of)
            .unwrap_or(0);
        let offset = found.saturating_sub(into_its_block);
        ObjectWindow {
            offset,
            length: archive.length().saturating_sub(offset),
        }
    }))
}
