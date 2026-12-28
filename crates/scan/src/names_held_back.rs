use debar_formats::{Accounts, BoundedMemory};

use crate::not_scanned::{ContentNotScanned, WhatWasNotScanned};
use crate::peak_memory::{ROOM_A_GROWN_LIST_TAKES, widened};
use crate::readings_of_other_parts::{ReadingId, ReadingsOfOtherParts};
use crate::report::LimitEvent;
use crate::room_for_names::RoomForNames;
use crate::texts_read::{HeldAgainst, PlaceOfAName, TextsRead};

const ROOM_FOR_A_NAME: u64 = ROOM_A_GROWN_LIST_TAKES * widened(size_of::<NameHeldBack>());
const UNITS_FOR_A_NAME: u64 = 48;

pub(crate) enum Name {
    LeftOut(LimitEvent),
    NotScanned(ContentNotScanned),
    ABinHexFileNotOpened(ContentNotScanned),
}

impl Name {
    fn room(&self) -> u64 {
        let of_its_text = match self {
            Self::NotScanned(ContentNotScanned {
                what: WhatWasNotScanned::SignatureProgram(program),
                ..
            }) => widened(program.capacity()),
            Self::LeftOut(_) | Self::NotScanned(_) | Self::ABinHexFileNotOpened(_) => 0,
        };
        ROOM_FOR_A_NAME.saturating_add(of_its_text)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MetIn {
    pub(crate) reading: Option<ReadingId>,
    pub(crate) text: Option<PlaceOfAName>,
}

impl MetIn {
    pub(crate) const fn a_reading_of_other_parts(reading: ReadingId) -> Self {
        Self {
            reading: Some(reading),
            text: None,
        }
    }

    pub(crate) const fn a_text_of_a_message(place: PlaceOfAName) -> Self {
        Self {
            reading: None,
            text: Some(place),
        }
    }
}

struct NameHeldBack {
    met_in: MetIn,
    name: Name,
}

pub(crate) struct NamesHeldBack {
    pub(crate) readings: ReadingsOfOtherParts,
    pub(crate) texts: TextsRead,
    names: Vec<NameHeldBack>,
    room: RoomForNames,
    times_told: u64,
}

impl NamesHeldBack {
    pub(crate) fn kept_in(
        accounts: &Accounts,
        extra_content: &BoundedMemory,
        containers: &BoundedMemory,
    ) -> Self {
        Self {
            readings: ReadingsOfOtherParts::kept_in(accounts, containers),
            texts: TextsRead::kept_in(RoomForNames::within(accounts, extra_content)),
            names: Vec::new(),
            times_told: 0,
            room: RoomForNames::within(accounts, extra_content),
        }
    }

    pub(crate) const fn times_told(&self) -> u64 {
        self.times_told
    }

    pub(crate) fn hold_back(
        &mut self,
        met_in: MetIn,
        name: Name,
        accounts: &Accounts,
    ) -> Result<(), Name> {
        self.times_told = self.times_told.saturating_add(1);
        if let (Some(_), Name::LeftOut(event)) = (met_in.reading, &name)
            && self.names.last().is_some_and(|held| {
                held.met_in == met_in
                    && matches!(&held.name, Name::LeftOut(before) if before == event)
            })
        {
            return Ok(());
        }
        let nothing_can_answer = met_in.reading.is_none()
            && met_in
                .text
                .is_none_or(|place| !self.texts.may_answer(place));
        let is_held =
            !nothing_can_answer && self.room.admits(name.room(), UNITS_FOR_A_NAME, accounts);
        if !is_held {
            return Err(name);
        }
        self.names.push(NameHeldBack { met_in, name });
        Ok(())
    }

    pub(crate) fn never_answered(&mut self) -> Vec<Name> {
        let mut names = std::mem::take(&mut self.names);
        if names.is_empty() {
            return Vec::new();
        }
        let texts = self.texts.weighed();
        let answered = self.readings.answered_by_other_parts();
        names.retain(|held| {
            let against = match &held.name {
                Name::LeftOut(_) => HeldAgainst::StatedDecoding,
                Name::NotScanned(_) => HeldAgainst::DecodedBlock,
                Name::ABinHexFileNotOpened(_) => HeldAgainst::OpenedBinHexFile,
            };
            let is_answered = held
                .met_in
                .reading
                .is_some_and(|reading| answered.holds(reading))
                || held
                    .met_in
                    .text
                    .is_some_and(|place| texts.answer(place, against));
            !is_answered
        });
        names.into_iter().map(|held| held.name).collect()
    }
}

#[cfg(test)]
mod tests;
