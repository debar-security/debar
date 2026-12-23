use std::collections::BTreeSet;

use sha2::{Digest as _, Sha256};

use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::strided_bytes::{BetweenThePieces, Run, RunsInOrder};

const HELD_FOR_A_FILE_BYTES: u64 = 96;

type DigestOfBreaks = [u8; 32];

const NO_BREAKS: DigestOfBreaks = [0; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PlaceOfAFile {
    starts_at: u64,
    lies_in_pieces: bool,
    length: u64,
    ends_at: u64,
    breaks: DigestOfBreaks,
}

pub struct FilesListed {
    places: BTreeSet<PlaceOfAFile>,
    room: GrowingRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listed {
    Now,
    Before,
    NotForWantOfRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Around {
    pub longest_in_one_piece_starting_here: Option<u64>,
    pub next_starts_at: Option<u64>,
}

impl PlaceOfAFile {
    fn of(runs: &(impl RunsInOrder + ?Sized)) -> Option<Self> {
        let mut found: Option<Self> = None;
        let mut length = 0u64;
        let mut stored_up_to = 0u64;
        let mut breaks: Option<Sha256> = None;
        runs.each_run(&mut |run| {
            if let Run::Stored(run) = run {
                let starts_at = run.starts_at();
                let follows_nothing_unstored = length == stored_up_to;
                let goes_on = follows_nothing_unstored
                    && found.is_none_or(|place| place.ends_at == starts_at);
                if !goes_on {
                    let digest = breaks.get_or_insert_with(Sha256::new);
                    digest.update(length.to_le_bytes());
                    digest.update(starts_at.to_le_bytes());
                }
                if run.between_the_pieces == BetweenThePieces::OtherContent
                    && run.as_one_window().is_none()
                {
                    let digest = breaks.get_or_insert_with(Sha256::new);
                    digest.update(run.piece_bytes.to_le_bytes());
                    digest.update(run.stride.to_le_bytes());
                }
                found = Some(Self {
                    starts_at: found.map_or(starts_at, |place| place.starts_at),
                    lies_in_pieces: false,
                    length: 0,
                    ends_at: run.end(),
                    breaks: NO_BREAKS,
                });
                stored_up_to = length.saturating_add(run.length);
            }
            length = length.saturating_add(run.length());
        });
        found.map(|place| Self {
            length,
            lies_in_pieces: breaks.is_some(),
            breaks: breaks.map_or(NO_BREAKS, |digest| digest.finalize().into()),
            ..place
        })
    }
}

impl FilesListed {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            places: BTreeSet::new(),
            room: memory.growing_room(),
        }
    }

    pub fn holds(&self, runs: &(impl RunsInOrder + ?Sized)) -> bool {
        PlaceOfAFile::of(runs).is_some_and(|place| self.places.contains(&place))
    }

    pub fn list(&mut self, runs: &(impl RunsInOrder + ?Sized)) -> Listed {
        let Some(place) = PlaceOfAFile::of(runs) else {
            return Listed::Before;
        };
        if self.places.contains(&place) {
            return Listed::Before;
        }
        if !self.room.grown_by(HELD_FOR_A_FILE_BYTES) {
            return Listed::NotForWantOfRoom;
        }
        self.places.insert(place);
        Listed::Now
    }

    pub fn around(&self, at: u64) -> Around {
        let first_starting_at = |starts_at: u64| PlaceOfAFile {
            starts_at,
            lies_in_pieces: false,
            length: 0,
            ends_at: 0,
            breaks: NO_BREAKS,
        };
        let after = first_starting_at(at.saturating_add(1));
        let in_pieces = PlaceOfAFile {
            lies_in_pieces: true,
            ..first_starting_at(at)
        };
        Around {
            longest_in_one_piece_starting_here: self
                .places
                .range(first_starting_at(at)..in_pieces)
                .next_back()
                .map(|place| place.length),
            next_starts_at: self
                .places
                .range(after..)
                .next()
                .map(|place| place.starts_at),
        }
    }
}
