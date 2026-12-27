use super::instructions::{as_count, each, parts_for_instructions};

const INSTRUCTIONS_FOR_A_READ: u64 = 110;
const BYTES_COPIED_FOR_AN_INSTRUCTION: u64 = 7;
const INSTRUCTIONS_FOR_A_PAGE_LOOKED_AT: u64 = 6;
const INSTRUCTIONS_FOR_READING_PAST_THE_PAGES_KEPT: u64 = 500;
const INSTRUCTIONS_FOR_AN_ADDRESS_LOOKED_UP: u64 = 70;
const INSTRUCTIONS_FOR_ENTRIES_LOOKED_FOR: u64 = 120;
const INSTRUCTIONS_FOR_AN_ENTRY_WALKED: u64 = 18;
const INSTRUCTIONS_FOR_A_PLACE_LOOKED_UP: u64 = 75;
const INSTRUCTIONS_FOR_A_PLACE_MARKED: u64 = 170;
const INSTRUCTIONS_FOR_A_CHARACTER_OF_A_KEY: u64 = 4;
const INSTRUCTIONS_FOR_A_RUN_LOOKED_FOR: u64 = 260;
const INSTRUCTIONS_FOR_A_RUN_FOLLOWED: u64 = 130;
const INSTRUCTIONS_FOR_A_RUN_BEGUN: u64 = 400;
const INSTRUCTIONS_FOR_A_BLOCK_REMEMBERED: u64 = 100;
const INSTRUCTIONS_FOR_AN_ICON_PIXEL_DECODED: u64 = 80;
const INSTRUCTIONS_FOR_AN_ICON_PIXEL_MEASURED: u64 = 1_000;
const INSTRUCTIONS_FOR_AN_ICON_PIXEL_IN_A_WINDOW: u64 = 44;
const INSTRUCTIONS_FOR_A_COLOUR_WEIGHED: u64 = 62_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceWork {
    Read {
        bytes: u64,
    },
    PagesLookedAt {
        pages: usize,
    },
    ReadPastThePagesKept,
    AddressLookedUp,
    EntriesLookedFor,
    EntriesWalked {
        entries: usize,
    },
    PlaceLookedUp,
    PlaceMarked,
    KeyRead {
        characters: usize,
    },
    RunLookedFor,
    RunFollowed,
    RunBegun,
    BlockRemembered,
    IconDecoded {
        pixels: usize,
    },
    IconMeasured {
        pixels: usize,
        pixels_in_windows: usize,
    },
    ColourWeighed,
}

impl ResourceWork {
    #[inline]
    pub(super) fn parts(self) -> u64 {
        parts_for_instructions(self.instructions())
    }

    #[inline]
    pub(super) fn instructions(self) -> u64 {
        match self {
            Self::Read { bytes } => {
                INSTRUCTIONS_FOR_A_READ.saturating_add(bytes / BYTES_COPIED_FOR_AN_INSTRUCTION)
            }
            Self::PagesLookedAt { pages } => each(pages, INSTRUCTIONS_FOR_A_PAGE_LOOKED_AT),
            Self::ReadPastThePagesKept => INSTRUCTIONS_FOR_READING_PAST_THE_PAGES_KEPT,
            Self::AddressLookedUp => INSTRUCTIONS_FOR_AN_ADDRESS_LOOKED_UP,
            Self::EntriesLookedFor => INSTRUCTIONS_FOR_ENTRIES_LOOKED_FOR,
            Self::EntriesWalked { entries } => each(entries, INSTRUCTIONS_FOR_AN_ENTRY_WALKED),
            Self::PlaceLookedUp => INSTRUCTIONS_FOR_A_PLACE_LOOKED_UP,
            Self::PlaceMarked => INSTRUCTIONS_FOR_A_PLACE_MARKED,
            Self::KeyRead { characters } => each(characters, INSTRUCTIONS_FOR_A_CHARACTER_OF_A_KEY),
            Self::RunLookedFor => INSTRUCTIONS_FOR_A_RUN_LOOKED_FOR,
            Self::RunFollowed => INSTRUCTIONS_FOR_A_RUN_FOLLOWED,
            Self::RunBegun => INSTRUCTIONS_FOR_A_RUN_BEGUN,
            Self::BlockRemembered => INSTRUCTIONS_FOR_A_BLOCK_REMEMBERED,
            Self::IconDecoded { pixels } => each(pixels, INSTRUCTIONS_FOR_AN_ICON_PIXEL_DECODED),
            Self::IconMeasured {
                pixels,
                pixels_in_windows,
            } => as_count(pixels)
                .saturating_mul(INSTRUCTIONS_FOR_AN_ICON_PIXEL_MEASURED)
                .saturating_add(
                    as_count(pixels_in_windows)
                        .saturating_mul(INSTRUCTIONS_FOR_AN_ICON_PIXEL_IN_A_WINDOW),
                ),
            Self::ColourWeighed => INSTRUCTIONS_FOR_A_COLOUR_WEIGHED,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ResourceWork;

    #[test]
    fn every_step_of_a_walk_through_a_programs_resources_is_charged() {
        for step in [
            ResourceWork::Read { bytes: 0 },
            ResourceWork::PagesLookedAt { pages: 1 },
            ResourceWork::ReadPastThePagesKept,
            ResourceWork::AddressLookedUp,
            ResourceWork::EntriesLookedFor,
            ResourceWork::EntriesWalked { entries: 1 },
            ResourceWork::PlaceLookedUp,
            ResourceWork::PlaceMarked,
            ResourceWork::KeyRead { characters: 1 },
            ResourceWork::RunLookedFor,
            ResourceWork::RunFollowed,
            ResourceWork::RunBegun,
            ResourceWork::BlockRemembered,
            ResourceWork::IconDecoded { pixels: 1 },
            ResourceWork::IconMeasured {
                pixels: 1,
                pixels_in_windows: 0,
            },
            ResourceWork::IconMeasured {
                pixels: 0,
                pixels_in_windows: 1,
            },
            ResourceWork::ColourWeighed,
        ] {
            assert!(step.instructions() > 0, "{step:?}");
        }
        assert!(
            ResourceWork::Read { bytes: 4096 }.instructions()
                > ResourceWork::Read { bytes: 16 }.instructions()
        );
    }
}
