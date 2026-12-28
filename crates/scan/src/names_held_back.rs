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
pub(crate) enum MetIn {
    AReadingOfOtherParts(ReadingId),
    ATextOfAMessage(PlaceOfAName),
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
    pub(crate) fn kept_in(accounts: &Accounts, extra_content: &BoundedMemory) -> Self {
        Self {
            readings: ReadingsOfOtherParts::kept_in(accounts),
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
        let nothing_can_answer = match met_in {
            MetIn::AReadingOfOtherParts(_) => false,
            MetIn::ATextOfAMessage(name) => !self.texts.may_answer(name),
        };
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
        names.retain(|held| match (held.met_in, &held.name) {
            (MetIn::AReadingOfOtherParts(reading), _) => {
                !self.readings.all_of_it_was_scanned_by_other_parts(reading)
            }
            (MetIn::ATextOfAMessage(name), Name::LeftOut(_)) => {
                !texts.answer(name, HeldAgainst::StatedDecoding)
            }
            (MetIn::ATextOfAMessage(name), Name::NotScanned(_)) => {
                !texts.answer(name, HeldAgainst::DecodedBlock)
            }
            (MetIn::ATextOfAMessage(name), Name::ABinHexFileNotOpened(_)) => {
                !texts.answer(name, HeldAgainst::OpenedBinHexFile)
            }
        });
        names.into_iter().map(|held| held.name).collect()
    }
}

#[cfg(test)]
mod tests;
