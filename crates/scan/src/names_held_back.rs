use debar_formats::{Accounts, GrowingRoom};

use crate::not_scanned::ContentNotScanned;
use crate::readings_of_other_parts::{ReadingId, ReadingsOfOtherParts};
use crate::report::LimitEvent;
use crate::texts_read::{HeldAgainst, TextId, TextsRead};

const ROOM_FOR_A_NAME: u64 = 128;
const UNITS_FOR_A_NAME: u64 = 48;

pub(crate) enum Name {
    LeftOut(LimitEvent),
    NotScanned(ContentNotScanned),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MetIn {
    AReadingOfOtherParts(ReadingId),
    ATextOfAMessage { text: TextId, place: Option<u64> },
}

struct NameHeldBack {
    met_in: MetIn,
    name: Name,
}

pub(crate) struct NamesHeldBack {
    pub(crate) readings: ReadingsOfOtherParts,
    pub(crate) texts: TextsRead,
    names: Vec<NameHeldBack>,
    room: GrowingRoom,
}

impl NamesHeldBack {
    pub(crate) fn kept_in(accounts: &Accounts) -> Self {
        Self {
            readings: ReadingsOfOtherParts::kept_in(accounts),
            texts: TextsRead::kept_in(accounts),
            names: Vec::new(),
            room: accounts.memory().growing_room(),
        }
    }

    pub(crate) fn hold_back(
        &mut self,
        met_in: MetIn,
        name: Name,
        accounts: &Accounts,
    ) -> Result<(), Name> {
        let nothing_can_answer = match met_in {
            MetIn::AReadingOfOtherParts(_) => false,
            MetIn::ATextOfAMessage { text, place } => !self.texts.may_answer(text, place),
        };
        let is_held = !nothing_can_answer
            && accounts
                .work()
                .charge_within_the_budget(UNITS_FOR_A_NAME)
                .is_ok()
            && self.room.grown_by(ROOM_FOR_A_NAME);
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
            (MetIn::ATextOfAMessage { text, place }, Name::LeftOut(_)) => {
                !texts.answer(text, place, HeldAgainst::ADecodingStated)
            }
            (MetIn::ATextOfAMessage { text, place }, Name::NotScanned(_)) => {
                !texts.answer(text, place, HeldAgainst::ABlockDecoded)
            }
        });
        names.into_iter().map(|held| held.name).collect()
    }
}

#[cfg(test)]
mod tests;
