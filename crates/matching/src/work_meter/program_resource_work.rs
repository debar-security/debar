use super::instructions::{as_count, parts_for_instructions};

const INSTRUCTIONS_FOR_A_READ: u64 = 110;
const BYTES_COPIED_FOR_AN_INSTRUCTION: u64 = 7;
const INSTRUCTIONS_FOR_A_PAGE_LOOKED_AT: u64 = 16;
const INSTRUCTIONS_FOR_READING_PAST_THE_PAGES_KEPT: u64 = 500;
const INSTRUCTIONS_FOR_AN_ADDRESS_LOOKED_UP: u64 = 70;
const INSTRUCTIONS_FOR_ENTRIES_LOOKED_FOR: u64 = 120;
const INSTRUCTIONS_FOR_AN_ENTRY_WALKED: u64 = 18;
const INSTRUCTIONS_FOR_A_PLACE_LOOKED_UP: u64 = 60;
const INSTRUCTIONS_FOR_A_PLACE_MARKED: u64 = 110;
const INSTRUCTIONS_FOR_A_CHARACTER_OF_A_KEY: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramResourceWork {
    Read { bytes: u64 },
    PagesLookedAt { pages: usize },
    ReadPastThePagesKept,
    AddressLookedUp,
    EntriesLookedFor,
    EntriesWalked { entries: usize },
    PlaceLookedUp,
    PlaceMarked,
    KeyRead { characters: usize },
}

impl ProgramResourceWork {
    #[inline]
    pub(super) fn parts(self) -> u64 {
        parts_for_instructions(self.instructions())
    }

    #[inline]
    fn instructions(self) -> u64 {
        match self {
            Self::Read { bytes } => {
                INSTRUCTIONS_FOR_A_READ.saturating_add(bytes / BYTES_COPIED_FOR_AN_INSTRUCTION)
            }
            Self::PagesLookedAt { pages } => {
                as_count(pages).saturating_mul(INSTRUCTIONS_FOR_A_PAGE_LOOKED_AT)
            }
            Self::ReadPastThePagesKept => INSTRUCTIONS_FOR_READING_PAST_THE_PAGES_KEPT,
            Self::AddressLookedUp => INSTRUCTIONS_FOR_AN_ADDRESS_LOOKED_UP,
            Self::EntriesLookedFor => INSTRUCTIONS_FOR_ENTRIES_LOOKED_FOR,
            Self::EntriesWalked { entries } => {
                as_count(entries).saturating_mul(INSTRUCTIONS_FOR_AN_ENTRY_WALKED)
            }
            Self::PlaceLookedUp => INSTRUCTIONS_FOR_A_PLACE_LOOKED_UP,
            Self::PlaceMarked => INSTRUCTIONS_FOR_A_PLACE_MARKED,
            Self::KeyRead { characters } => {
                as_count(characters).saturating_mul(INSTRUCTIONS_FOR_A_CHARACTER_OF_A_KEY)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ProgramResourceWork;

    #[test]
    fn every_step_of_a_walk_through_a_programs_resources_is_charged() {
        for step in [
            ProgramResourceWork::Read { bytes: 0 },
            ProgramResourceWork::PagesLookedAt { pages: 1 },
            ProgramResourceWork::ReadPastThePagesKept,
            ProgramResourceWork::AddressLookedUp,
            ProgramResourceWork::EntriesLookedFor,
            ProgramResourceWork::EntriesWalked { entries: 1 },
            ProgramResourceWork::PlaceLookedUp,
            ProgramResourceWork::PlaceMarked,
            ProgramResourceWork::KeyRead { characters: 1 },
        ] {
            assert!(step.parts() > 0, "{step:?}");
        }
        assert!(
            ProgramResourceWork::Read { bytes: 4096 }.parts()
                > ProgramResourceWork::Read { bytes: 16 }.parts()
        );
    }
}
