use debar_platform::input::{InputError, ObjectBytes};

use crate::alz::records as alz;
use crate::egg::records as egg;
use crate::module::ObjectWindow;
use crate::object::Object;

const MARK_BYTES: u64 = 4;
const UNITS_FOR_A_SEARCH: u64 = 80;
const BYTES_SEARCHED_FOR_A_UNIT: u64 = 3;
const SMALL_PIECE_BYTES: u64 = 64;
const LARGE_PIECE_BYTES: u64 = 64 * 1024;
const MARKS_COUNTED_AT_ONCE: usize = 64;
const BYTES_OF_THE_MARKS_COUNTED: usize = 67;

const RECORDS_OF_AN_EGG_OR_AN_ALZ: [u32; 17] = [
    egg::ARCHIVE,
    egg::FILE,
    egg::BLOCK,
    egg::END,
    egg::ENCRYPTION,
    egg::WINDOWS_INFORMATION,
    egg::UNIX_INFORMATION,
    egg::FILE_NAME,
    egg::COMMENT,
    egg::SPLIT,
    egg::SOLID,
    egg::DUMMY,
    alz::ARCHIVE,
    alz::MEMBER,
    alz::CENTRAL_PART,
    alz::END,
    alz::END_OF_A_VOLUME,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FoundMark {
    pub at: u64,
    pub mark: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub at: u64,
    unread: ObjectWindow,
    reached: Reached,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reached {
    ByTheRecordBefore,
    ByItsMark,
    WithoutARecord,
    AfterTheEnd,
}

pub enum Ahead {
    ARecord(Position),
    AnUnreadMark {
        found: FoundMark,
        unread: ObjectWindow,
        after_the_end: bool,
    },
    NoRecord {
        unread: ObjectWindow,
        next: Position,
    },
    Nothing,
}

impl Position {
    pub const fn behind_a_record_read_up_to(at: u64) -> Self {
        Self {
            at,
            unread: window_between(at, at),
            reached: Reached::ByTheRecordBefore,
        }
    }

    pub fn behind_a_record(read_up_to: u64, its_data: ObjectWindow) -> Self {
        Self {
            unread: window_between(read_up_to, its_data.offset),
            ..Self::behind_a_record_read_up_to(its_data.end())
        }
    }

    pub fn no_record_from(archive: &Object<'_>, from: u64) -> Self {
        Self {
            at: archive.length(),
            unread: window_between(from, archive.length()),
            reached: Reached::WithoutARecord,
        }
    }

    pub fn after_the_end(archive: &Object<'_>, from: u64) -> Self {
        Self {
            reached: Reached::AfterTheEnd,
            ..Self::no_record_from(archive, from)
        }
    }

    pub const fn read_up_to(&self) -> u64 {
        match self.reached {
            Reached::AfterTheEnd | Reached::WithoutARecord => self.unread.offset,
            Reached::ByTheRecordBefore | Reached::ByItsMark => self.at,
        }
    }

    pub const fn at_a_mark(found: FoundMark) -> Self {
        Self {
            reached: Reached::ByItsMark,
            ..Self::behind_a_record_read_up_to(found.at)
        }
    }

    pub fn no_record_here(self, archive: &Object<'_>) -> Self {
        Self::no_record_from(
            archive,
            match self.reached {
                Reached::ByItsMark => self.at.saturating_add(MARK_BYTES),
                Reached::ByTheRecordBefore | Reached::WithoutARecord | Reached::AfterTheEnd => {
                    self.at.saturating_sub(MARK_BYTES.saturating_sub(1))
                }
            },
        )
    }

    pub const fn is_known_by_the_record_before(self) -> bool {
        matches!(self.reached, Reached::ByTheRecordBefore)
    }

    pub fn ahead(self, archive: &Object<'_>) -> Result<Ahead, InputError> {
        let unread = self.unread;
        if let Some(found) = first_mark_in(archive, unread)? {
            return Ok(Ahead::AnUnreadMark {
                found,
                unread: window_between(unread.offset, found.at),
                after_the_end: self.reached == Reached::AfterTheEnd,
            });
        }
        let searched = Self {
            unread: window_between(self.at, self.at),
            ..self
        };
        Ok(match self.reached {
            Reached::ByTheRecordBefore | Reached::ByItsMark => Ahead::ARecord(searched),
            Reached::WithoutARecord => Ahead::NoRecord {
                unread,
                next: Self {
                    reached: Reached::AfterTheEnd,
                    ..searched
                },
            },
            Reached::AfterTheEnd => Ahead::Nothing,
        })
    }
}

const fn window_between(from: u64, to: u64) -> ObjectWindow {
    ObjectWindow {
        offset: from,
        length: to.saturating_sub(from),
    }
}

fn first_mark_in(
    archive: &Object<'_>,
    window: ObjectWindow,
) -> Result<Option<FoundMark>, InputError> {
    let mut piece = Vec::new();
    let mut at = window.offset;
    let mut searched = SMALL_PIECE_BYTES;
    loop {
        let left = window.end().saturating_sub(at);
        if left < MARK_BYTES {
            return Ok(None);
        }
        let length = left.min(searched);
        archive.work().charge_within_the_budget(
            UNITS_FOR_A_SEARCH.saturating_add(length.div_ceil(BYTES_SEARCHED_FOR_A_UNIT)),
        )?;
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        archive.read_at(at, &mut piece)?;
        if let Some(found) = first_mark_of(&piece, at) {
            return Ok(Some(found));
        }
        if length == left {
            return Ok(None);
        }
        searched = searched.saturating_mul(2).min(LARGE_PIECE_BYTES);
        at = at
            .saturating_add(length)
            .saturating_sub(MARK_BYTES.saturating_sub(1));
    }
}

fn first_mark_of(piece: &[u8], piece_at: u64) -> Option<FoundMark> {
    let (at, marks) = (0..piece.len())
        .step_by(MARKS_COUNTED_AT_ONCE)
        .filter_map(|at| Some((at, piece.get(at..)?)))
        .map(|(at, left)| (at, left.get(..BYTES_OF_THE_MARKS_COUNTED).unwrap_or(left)))
        .find(|(_, bytes)| marks_in(bytes) > 0)?;
    (piece_at..)
        .skip(at)
        .zip(marks.array_windows())
        .map(|(at, mark)| FoundMark {
            at,
            mark: u32::from_le_bytes(*mark),
        })
        .find(|found| RECORDS_OF_AN_EGG_OR_AN_ALZ.contains(&found.mark))
}

fn marks_in(bytes: &[u8]) -> u32 {
    (0..4)
        .filter_map(|skipped| bytes.get(skipped..))
        .map(|from_there| {
            let (words, _) = from_there.as_chunks();
            words.iter().map(|word| marks_equal_to(*word)).sum::<u32>()
        })
        .sum()
}

fn marks_equal_to(word: [u8; 4]) -> u32 {
    let word = u32::from_le_bytes(word);
    RECORDS_OF_AN_EGG_OR_AN_ALZ
        .iter()
        .map(|mark| u32::from(word == *mark))
        .sum()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn a_mark_is_found_wherever_it_lies() {
        for at in [
            0usize, 1, 60, 61, 62, 63, 64, 185, 186, 187, 188, 189, 200_001,
        ] {
            let mut bytes = vec![0u8; 200_100];
            bytes[at..at + 4].copy_from_slice(&egg::FILE.to_le_bytes());
            let archive = Object::held(bytes, WorkMeter::unlimited());
            let at = u64::try_from(at).unwrap();
            let expected = FoundMark {
                at,
                mark: egg::FILE,
            };
            let between = |from, to| first_mark_in(&archive, window_between(from, to)).unwrap();
            assert_eq!(between(0, 200_100), Some(expected));
            assert_eq!(between(0, at + 4), Some(expected));
            assert_eq!(between(0, at + 3), None);
            assert_eq!(between(at + 1, 200_100), None);
        }
    }

    #[test]
    fn every_record_of_an_egg_and_an_alz_is_found_by_its_mark() {
        for mark in [
            *b"EGGA",
            [0xe3, 0x90, 0x85, 0x0a],
            [0x13, 0x0c, 0xb5, 0x02],
            [0x22, 0x82, 0xe2, 0x08],
            [0x0f, 0x47, 0xd1, 0x08],
            [0x0b, 0x95, 0x86, 0x2c],
            [0xe5, 0x22, 0xe9, 0x1e],
            [0xac, 0x91, 0x85, 0x0a],
            [0x72, 0x36, 0xc6, 0x04],
            [0x62, 0xa2, 0xf5, 0x24],
            [0x60, 0xa0, 0xe5, 0x24],
            [0x07, 0x33, 0x46, 0x07],
            *b"ALZ\x01",
            *b"BLZ\x01",
            *b"CLZ\x01",
            *b"CLZ\x02",
            *b"CLZ\x03",
        ] {
            let bytes = [b"words".as_slice(), &mark, b"words"].concat();
            let archive = Object::held(bytes, WorkMeter::unlimited());
            assert_eq!(
                first_mark_in(&archive, window_between(0, 14)).unwrap(),
                Some(FoundMark {
                    at: 5,
                    mark: u32::from_le_bytes(mark),
                }),
                "{mark:x?}"
            );
        }
    }

    #[test]
    fn what_a_record_holds_and_nobody_read_is_searched_before_the_next_record() {
        let bytes = [b"field".as_slice(), b"BLZ\x01", b"data", b"BLZ\x01"].concat();
        let archive = Object::held(bytes, WorkMeter::unlimited());
        let its_data = window_between(9, 13);
        let searched = Position::behind_a_record(2, its_data);
        assert!(matches!(
            searched.ahead(&archive).unwrap(),
            Ahead::AnUnreadMark {
                found: FoundMark { at: 5, .. },
                ..
            }
        ));
        let read = Position::behind_a_record(9, its_data);
        assert!(matches!(
            read.ahead(&archive).unwrap(),
            Ahead::ARecord(Position { at: 13, .. })
        ));
    }
}
