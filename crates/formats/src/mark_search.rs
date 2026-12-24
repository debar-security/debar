use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};
use memchr::memmem::Finder;

use crate::module::ObjectWindow;
use crate::object::Object;

pub const MARK_BYTES: u64 = 4;
const MARK_BYTES_BUT_ONE: usize = 3;
const UNITS_FOR_A_SEARCH: u64 = 64;
const SMALL_PIECE_BYTES: u64 = 256;
const LARGE_PIECE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FoundMark {
    pub at: u64,
    pub mark: u32,
}

pub struct Marks {
    finders: Vec<(u32, Finder<'static>)>,
}

impl Marks {
    pub fn of(marks: &[u32]) -> Self {
        Self {
            finders: marks
                .iter()
                .map(|mark| (*mark, Finder::new(&mark.to_le_bytes()).into_owned()))
                .collect(),
        }
    }

    pub fn next_from(
        &self,
        archive: &Object<'_>,
        from: u64,
    ) -> Result<Option<FoundMark>, InputError> {
        self.next_in(
            archive,
            ObjectWindow {
                offset: from,
                length: archive.length().saturating_sub(from),
            },
        )
    }

    pub fn next_in(
        &self,
        archive: &Object<'_>,
        window: ObjectWindow,
    ) -> Result<Option<FoundMark>, InputError> {
        archive
            .work()
            .charge_within_the_budget(UNITS_FOR_A_SEARCH)?;
        let mut piece = Vec::new();
        let mut at = window.offset;
        let mut searched = SMALL_PIECE_BYTES;
        loop {
            let left = window.end().saturating_sub(at);
            if left < MARK_BYTES {
                return Ok(None);
            }
            let length = left.min(searched);
            piece.resize(usize::try_from(length).unwrap_or(0), 0);
            for _ in &self.finders {
                archive
                    .work()
                    .charge_bytes_within_the_budget(ByteWork::Searched, length)?;
            }
            archive.read_at(at, &mut piece)?;
            if let Some(found) = self.first_in(&piece, at) {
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

    fn first_in(&self, piece: &[u8], piece_at: u64) -> Option<FoundMark> {
        let mut before = piece;
        let mut first = None;
        for (mark, finder) in &self.finders {
            let Some(at) = finder.find(before) else {
                continue;
            };
            first = Some(FoundMark {
                at: piece_at.saturating_add(u64::try_from(at).unwrap_or(0)),
                mark: *mark,
            });
            let may_start_before = at.saturating_add(MARK_BYTES_BUT_ONE);
            before = before.get(..may_start_before).unwrap_or(before);
        }
        first
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use debar_matching::WorkMeter;

    use super::*;

    const FIRST: u32 = 0x0a85_90e3;
    const SECOND: u32 = 0x4147_4745;

    #[test]
    fn a_mark_is_found_wherever_it_lies() {
        let marks = Marks::of(&[FIRST, SECOND]);
        for at in [0usize, 1, 252, 253, 254, 255, 256, 700, 764, 765, 200_001] {
            let mut bytes = vec![0u8; 200_100];
            bytes[at..at + 4].copy_from_slice(&FIRST.to_le_bytes());
            let archive = Object::held(bytes, WorkMeter::unlimited());
            let at = u64::try_from(at).unwrap();
            let expected = FoundMark { at, mark: FIRST };
            assert_eq!(marks.next_from(&archive, 0).unwrap(), Some(expected));
            assert_eq!(marks.next_from(&archive, at + 1).unwrap(), None);
            let up_to = |length| ObjectWindow { offset: 0, length };
            assert_eq!(
                marks.next_in(&archive, up_to(at + 4)).unwrap(),
                Some(expected)
            );
            assert_eq!(marks.next_in(&archive, up_to(at + 3)).unwrap(), None);
        }
    }

    #[test]
    fn the_nearest_of_several_marks_is_found() {
        let mut bytes = vec![0u8; 300];
        bytes[90..94].copy_from_slice(&FIRST.to_le_bytes());
        bytes[40..44].copy_from_slice(&SECOND.to_le_bytes());
        let archive = Object::held(bytes, WorkMeter::unlimited());
        let marks = Marks::of(&[FIRST, SECOND]);
        let found = |from| marks.next_from(&archive, from).unwrap().unwrap().mark;
        assert_eq!(found(0), SECOND);
        assert_eq!(found(41), FIRST);
    }
}
