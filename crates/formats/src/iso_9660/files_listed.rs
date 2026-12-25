use std::cmp::Ordering;
use std::collections::BTreeSet;

use debar_image::FoundBy;
use debar_platform::input::InputError;
use sha2::{Digest as _, Sha256};

use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::places_handed_on::PlaceOfAPart;
use crate::strided_bytes::{BetweenThePieces, Run, RunsInOrder};

const IN_ONE_PIECE: MostHeld = MostHeld {
    beside_the_first: 256,
    for_each: 44,
};
const IN_ANOTHER_WAY: MostHeld = MostHeld {
    beside_the_first: 512,
    for_each: 132,
};

type DigestOfBreaks = [u8; 32];

const NO_BREAKS: DigestOfBreaks = [0; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PlaceOfAFile {
    starts_at: u64,
    length: u64,
    ends_at: u64,
    breaks: DigestOfBreaks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct OnePiece {
    starts_at: u64,
    length: u64,
}

struct MostHeld {
    beside_the_first: u64,
    for_each: u64,
}

pub struct FilesListed {
    in_one_piece: BTreeSet<OnePiece>,
    in_another_way: BTreeSet<PlaceOfAFile>,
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

impl Ord for PlaceOfAFile {
    fn cmp(&self, other: &Self) -> Ordering {
        self.starts_at
            .cmp(&other.starts_at)
            .then_with(|| self.lies_in_pieces().cmp(&other.lies_in_pieces()))
            .then_with(|| self.length.cmp(&other.length))
            .then_with(|| self.ends_at.cmp(&other.ends_at))
            .then_with(|| self.breaks.cmp(&other.breaks))
    }
}

impl PartialOrd for PlaceOfAFile {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PlaceOfAFile {
    const fn first_starting_at(starts_at: u64) -> Self {
        Self {
            starts_at,
            length: 0,
            ends_at: 0,
            breaks: NO_BREAKS,
        }
    }

    fn lies_in_pieces(&self) -> bool {
        self.breaks != NO_BREAKS
    }

    fn as_one_piece(&self) -> Option<OnePiece> {
        let lies_whole_in_it =
            !self.lies_in_pieces() && self.starts_at.checked_add(self.length) == Some(self.ends_at);
        lies_whole_in_it.then_some(OnePiece {
            starts_at: self.starts_at,
            length: self.length,
        })
    }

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
            breaks: breaks.map_or(NO_BREAKS, |digest| digest.finalize().into()),
            ..place
        })
    }
}

impl From<OnePiece> for PlaceOfAFile {
    fn from(piece: OnePiece) -> Self {
        Self {
            starts_at: piece.starts_at,
            length: piece.length,
            ends_at: piece.starts_at.saturating_add(piece.length),
            breaks: NO_BREAKS,
        }
    }
}

impl From<PlaceOfAFile> for PlaceOfAPart {
    fn from(place: PlaceOfAFile) -> Self {
        if let Some(piece) = place.as_one_piece() {
            return Self::Window(ObjectWindow {
                offset: piece.starts_at,
                length: piece.length,
            });
        }
        let mut digest = Sha256::new();
        for stated in [place.starts_at, place.length, place.ends_at] {
            digest.update(stated.to_le_bytes());
        }
        digest.update(place.breaks);
        Self::Scattered {
            told_apart_by: digest.finalize().into(),
        }
    }
}

pub fn place_of_a_part(runs: &(impl RunsInOrder + ?Sized)) -> Option<PlaceOfAPart> {
    PlaceOfAFile::of(runs).map(PlaceOfAPart::from)
}

pub fn an_earlier_run_handed_on(
    file: &(impl RunsInOrder + ?Sized),
    object: &Object<'_>,
) -> Result<bool, InputError> {
    match place_of_a_part(file) {
        Some(place) => object.was_handed_on(&place, FoundBy::DebarAlone),
        None => Ok(false),
    }
}

impl FilesListed {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            in_one_piece: BTreeSet::new(),
            in_another_way: BTreeSet::new(),
            room: memory.growing_room(),
        }
    }

    pub fn holds(&self, runs: &(impl RunsInOrder + ?Sized)) -> bool {
        PlaceOfAFile::of(runs).is_some_and(|place| self.holds_the_place(&place))
    }

    fn holds_the_place(&self, place: &PlaceOfAFile) -> bool {
        place.as_one_piece().map_or_else(
            || self.in_another_way.contains(place),
            |piece| self.in_one_piece.contains(&piece),
        )
    }

    pub fn list(&mut self, runs: &(impl RunsInOrder + ?Sized)) -> Listed {
        let Some(place) = PlaceOfAFile::of(runs) else {
            return Listed::Before;
        };
        if self.holds_the_place(&place) {
            return Listed::Before;
        }
        let piece = place.as_one_piece();
        let (held, is_the_first) = if piece.is_some() {
            (IN_ONE_PIECE, self.in_one_piece.is_empty())
        } else {
            (IN_ANOTHER_WAY, self.in_another_way.is_empty())
        };
        let beside = if is_the_first {
            held.beside_the_first
        } else {
            0
        };
        if !self.room.grown_by(beside.saturating_add(held.for_each)) {
            return Listed::NotForWantOfRoom;
        }
        match piece {
            Some(piece) => self.in_one_piece.insert(piece),
            None => self.in_another_way.insert(place),
        };
        Listed::Now
    }

    pub fn end_of_the_last_starting_before(&self, at: u64) -> Option<u64> {
        let in_one_piece = self
            .in_one_piece
            .range(
                ..OnePiece {
                    starts_at: at,
                    length: 0,
                },
            )
            .next_back()
            .map(|piece| PlaceOfAFile::from(*piece));
        let in_another_way = self
            .in_another_way
            .range(..PlaceOfAFile::first_starting_at(at))
            .next_back()
            .copied();
        in_one_piece.max(in_another_way).map(|place| place.ends_at)
    }

    pub fn around(&self, at: u64) -> Around {
        let after = at.saturating_add(1);
        let longest_piece = self
            .in_one_piece
            .range(
                OnePiece {
                    starts_at: at,
                    length: 0,
                }..=OnePiece {
                    starts_at: at,
                    length: u64::MAX,
                },
            )
            .next_back()
            .map(|piece| piece.length);
        let here = PlaceOfAFile::first_starting_at(at);
        let longest_unbroken = self
            .in_another_way
            .range(
                here..=PlaceOfAFile {
                    length: u64::MAX,
                    ends_at: u64::MAX,
                    ..here
                },
            )
            .next_back()
            .map(|place| place.length);
        let next_piece = self
            .in_one_piece
            .range(
                OnePiece {
                    starts_at: after,
                    length: 0,
                }..,
            )
            .next()
            .map(|piece| piece.starts_at);
        let next_in_another_way = self
            .in_another_way
            .range(PlaceOfAFile::first_starting_at(after)..)
            .next()
            .map(|place| place.starts_at);
        Around {
            longest_in_one_piece_starting_here: longest_piece.max(longest_unbroken),
            next_starts_at: next_piece.into_iter().chain(next_in_another_way).min(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Around, FilesListed, Listed, place_of_a_part};
    use crate::held_bytes::BoundedMemory;
    use crate::module::ObjectWindow;
    use crate::places_handed_on::PlaceOfAPart;
    use crate::strided_bytes::{Run, RunsInOrder, Strided};

    struct Pieces(Vec<Run>);

    impl RunsInOrder for Pieces {
        fn each_run(&self, each: &mut dyn FnMut(Run)) {
            self.0.iter().copied().for_each(each);
        }
    }

    fn stored(offset: u64, length: u64) -> Run {
        Run::Stored(Strided::contiguous(ObjectWindow { offset, length }))
    }

    #[test]
    fn parts_of_other_bytes_lie_in_other_places() {
        let place = |runs: Vec<Run>| place_of_a_part(&Pieces(runs)).unwrap();
        let whole = place(vec![stored(100, 300)]);
        let expected = ObjectWindow {
            offset: 100,
            length: 300,
        };
        assert_eq!(whole, PlaceOfAPart::Window(expected));
        assert_eq!(place(vec![stored(100, 200), stored(300, 100)]), whole);

        let others = [
            whole,
            place(vec![stored(100, 200)]),
            place(vec![stored(100, 200), Run::Zeros(100)]),
            place(vec![stored(100, 100), stored(500, 100), stored(300, 100)]),
            place(vec![stored(100, 100), stored(600, 100), stored(300, 100)]),
            place(vec![stored(100, 100), stored(300, 100), stored(500, 100)]),
            place(vec![stored(100, 100), Run::Zeros(100), stored(300, 100)]),
        ];

        for (nth, one) in others.iter().enumerate() {
            assert!(
                !others.iter().skip(nth + 1).any(|other| other == one),
                "{nth}"
            );
        }
    }

    #[test]
    fn files_in_one_piece_and_in_several_are_found_by_where_they_start() {
        let mut files = FilesListed::within(&BoundedMemory::bounded_by(None));
        let listed = [
            vec![stored(100, 50)],
            vec![stored(100, 40), Run::Zeros(100)],
            vec![stored(100, 100), stored(500, 700)],
            vec![stored(300, 10)],
            vec![stored(200, 10), stored(600, 10)],
        ];
        for runs in listed {
            let file = Pieces(runs);
            assert!(!files.holds(&file));
            assert_eq!(files.list(&file), Listed::Now);
            assert_eq!(files.list(&file), Listed::Before);
        }

        assert_eq!(files.end_of_the_last_starting_before(100), None);
        assert_eq!(files.end_of_the_last_starting_before(200), Some(1200));
        assert_eq!(files.end_of_the_last_starting_before(300), Some(610));
        assert_eq!(files.end_of_the_last_starting_before(301), Some(310));
        for (at, longest, next) in [
            (99, None, Some(100)),
            (100, Some(140), Some(200)),
            (200, None, Some(300)),
            (300, Some(10), None),
        ] {
            let expected = Around {
                longest_in_one_piece_starting_here: longest,
                next_starts_at: next,
            };
            assert_eq!(files.around(at), expected, "{at}");
        }
    }

    #[test]
    fn a_file_there_is_no_room_to_list_is_not_taken_for_listed() {
        let mut files = FilesListed::within(&BoundedMemory::bounded_by(Some(400)));
        let first = Pieces(vec![stored(100, 50)]);
        let scattered = Pieces(vec![stored(100, 50), stored(500, 50)]);

        assert_eq!(files.list(&first), Listed::Now);
        assert_eq!(files.list(&scattered), Listed::NotForWantOfRoom);
        assert!(files.holds(&first));
        assert!(!files.holds(&scattered));
    }
}
