use debar_platform::input::{InputError, ObjectBytes};

use crate::lha::followed_before::FollowedBefore;
use crate::lha::headers::{Header, METHOD_AT, METHOD_BYTES, Read, header_that_measures_itself_at};
use crate::module::ObjectWindow;
use crate::object::Object;

const BYTES_SEARCHED_AT_FIRST: u64 = 64;
const BYTES_SEARCHED_AT_ONCE: u64 = 4096;
const BYTES_SEARCHED_FOR_A_UNIT: u64 = 8;

pub struct AfterTheWalk {
    pub unread: Option<ObjectWindow>,
    pub next: Option<Header>,
}

pub struct SearchedArchive {
    search: Search,
    followed_before: FollowedBefore,
}

impl SearchedArchive {
    pub fn of(length: u64) -> Self {
        Self {
            search: Search::from(0),
            followed_before: FollowedBefore::in_an_archive_of(length),
        }
    }
}

pub fn after_the_walk(
    archive: &Object<'_>,
    from: u64,
    searched: &mut SearchedArchive,
) -> Result<AfterTheWalk, InputError> {
    let SearchedArchive {
        search,
        followed_before,
    } = searched;
    let mut a_mark_was_seen = false;
    search.go_on_from(from.max(METHOD_AT));
    let next = loop {
        let Some(mark_at) = search.next_mark(archive)? else {
            break None;
        };
        let at = mark_at.saturating_sub(METHOD_AT);
        match header_that_measures_itself_at(archive, at, followed_before)? {
            Read::Header(header) => break Some((at, header)),
            Read::EndOfTheArchive | Read::Broken => a_mark_was_seen = true,
        }
    };
    let ends_at = next.as_ref().map_or(archive.length(), |(at, _)| *at);
    let passed_over = ObjectWindow {
        offset: from,
        length: ends_at.saturating_sub(from),
    };
    let was_damaged = passed_over.length > 0
        && (a_mark_was_seen || begins_like_a_header(archive, from, next.is_some())?);
    Ok(AfterTheWalk {
        unread: was_damaged.then_some(passed_over),
        next: next.map(|(_, header)| header),
    })
}

fn begins_like_a_header(
    archive: &Object<'_>,
    at: u64,
    another_follows: bool,
) -> Result<bool, InputError> {
    const WITH_THE_MARK: usize = 7;
    let mut start = [0u8; WITH_THE_MARK];
    let present = usize::try_from(archive.length().saturating_sub(at))
        .unwrap_or(usize::MAX)
        .min(WITH_THE_MARK);
    if let Some(present) = start.get_mut(..present) {
        archive.read_at(at, present)?;
    }
    let [size, _, dash, family, _, _, last_dash] = start;
    let alike = [
        dash == b'-',
        matches!(family, b'l' | b'p'),
        last_dash == b'-',
    ]
    .into_iter()
    .filter(|alike| *alike)
    .count();
    Ok(alike >= 2 || (another_follows && size != 0))
}

struct Search {
    next_at: u64,
    piece: Vec<u8>,
    piece_at: u64,
    read_next: u64,
}

impl Search {
    const fn from(at: u64) -> Self {
        Self {
            next_at: at,
            piece: Vec::new(),
            piece_at: at,
            read_next: BYTES_SEARCHED_AT_FIRST,
        }
    }

    fn go_on_from(&mut self, at: u64) {
        let held_up_to = self
            .piece_at
            .saturating_add(u64::try_from(self.piece.len()).unwrap_or(0));
        if at >= held_up_to {
            *self = Self::from(at);
        }
        self.next_at = at;
    }

    fn next_mark(&mut self, archive: &Object<'_>) -> Result<Option<u64>, InputError> {
        loop {
            let from =
                usize::try_from(self.next_at.saturating_sub(self.piece_at)).unwrap_or(usize::MAX);
            let found = self
                .piece
                .get(from..)
                .unwrap_or_default()
                .windows(METHOD_BYTES)
                .position(is_a_mark)
                .and_then(|place| u64::try_from(place).ok());
            if let Some(place) = found {
                let mark_at = self.next_at.saturating_add(place);
                self.next_at = mark_at.saturating_add(1);
                return Ok(Some(mark_at));
            }
            let held = u64::try_from(self.piece.len()).unwrap_or(0);
            if held > 0 {
                let kept = u64::try_from(METHOD_BYTES).unwrap_or(0).saturating_sub(1);
                self.next_at = self
                    .piece_at
                    .saturating_add(held.saturating_sub(kept))
                    .max(self.next_at);
            }
            let left = archive.length().saturating_sub(self.next_at);
            if left < u64::try_from(METHOD_BYTES).unwrap_or(0) {
                return Ok(None);
            }
            let read = left.min(self.read_next);
            self.read_next = self.read_next.saturating_mul(2).min(BYTES_SEARCHED_AT_ONCE);
            archive
                .work()
                .charge_within_the_budget(read.div_ceil(BYTES_SEARCHED_FOR_A_UNIT))?;
            self.piece.resize(usize::try_from(read).unwrap_or(0), 0);
            archive.read_at(self.next_at, &mut self.piece)?;
            self.piece_at = self.next_at;
        }
    }
}

fn is_a_mark(bytes: &[u8]) -> bool {
    matches!(
        bytes,
        [b'-', b'l', b'h' | b'z', _, b'-'] | [b'-', b'p', b'm', _, b'-']
    )
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        clippy::unwrap_used
    )]

    use std::collections::BTreeSet;

    use debar_matching::WorkMeter;

    use super::*;
    use crate::lha::crc16::Crc16;
    use crate::lha::headers::header_that_measures_itself_with_nothing_followed_before_at;

    const COMMENT: u8 = 0x3f;
    const FOLDER: u8 = 0x02;
    const COMMON: u8 = 0x00;

    struct Marks {
        level: u8,
        bytes: Vec<u8>,
        at_each: Vec<usize>,
        checked_at: Option<usize>,
    }

    impl Marks {
        fn of(level: u8) -> Self {
            Self {
                level,
                bytes: b"\0no archive".to_vec(),
                at_each: Vec::new(),
                checked_at: None,
            }
        }

        fn size_bytes(&self) -> usize {
            if self.level == 3 { 4 } else { 2 }
        }

        fn size(&mut self, size: usize) {
            let size = u32::try_from(size).unwrap().to_le_bytes();
            self.bytes.extend_from_slice(&size[..self.size_bytes()]);
        }

        fn header_before_an_extension_of(&mut self, next: usize) {
            self.at_each.push(self.bytes.len());
            self.bytes.extend_from_slice(&[27 - 2, 0]);
            self.bytes.extend_from_slice(b"-lh5-");
            self.bytes.extend_from_slice(&[0; 13]);
            self.bytes.push(self.level);
            match self.level {
                1 => self.bytes.extend_from_slice(&[0, 0, 0, b'M']),
                2 => self.bytes.extend_from_slice(&[0, 0, b'M']),
                _ => self.bytes.extend_from_slice(&[0, 0, b'M', 0, 0, 0, 0]),
            }
            self.size(next);
        }

        fn extension(&mut self, kind: u8, contents: &[u8], next: usize) {
            self.bytes.push(kind);
            self.bytes.extend_from_slice(contents);
            self.size(next);
        }

        fn extension_of(&self, contents: usize) -> usize {
            1 + contents + self.size_bytes()
        }

        fn header_bytes(&self) -> usize {
            [27, 26, 32][usize::from(self.level) - 1]
        }

        fn mark_inside_an_extension(&mut self, next: usize) {
            self.bytes.push(COMMENT);
            self.header_before_an_extension_of(next);
        }

        fn state(&mut self, mark: usize, ends_at: usize) {
            let whole = ends_at - mark;
            let header = &mut self.bytes[mark..];
            match self.level {
                1 => {
                    let packed = u32::try_from(whole - 27).unwrap();
                    header[7..11].copy_from_slice(&packed.to_le_bytes());
                    header[1] = header[2..27].iter().fold(0, |sum, b| sum.wrapping_add(*b));
                }
                2 => {
                    let whole = u16::try_from(whole).unwrap_or(u16::MAX);
                    header[..2].copy_from_slice(&whole.to_le_bytes());
                }
                _ => {
                    header[..2].copy_from_slice(&[4, 0]);
                    let whole = u32::try_from(whole).unwrap();
                    header[24..28].copy_from_slice(&whole.to_le_bytes());
                }
            }
        }
    }

    fn work_spent_finding_nothing(bytes: Vec<u8>) -> u64 {
        let work = WorkMeter::unlimited();
        let archive = Object::held(bytes, work.clone());
        let mut searched = SearchedArchive::of(archive.length());
        let after = after_the_walk(&archive, 0, &mut searched).unwrap();
        assert!(after.next.is_none(), "{:?}", after.next);
        assert!(after.unread.is_some());
        work.spent()
    }

    fn a_check_no_mark_has(shape: &Marks, ends_at: usize) -> u16 {
        let whole = Crc16::of(&shape.bytes[..ends_at]);
        let mut before = Crc16::default();
        let mut at = 0;
        let checks: BTreeSet<u16> = shape
            .at_each
            .iter()
            .map(|mark| {
                before.update(&shape.bytes[at..*mark]);
                at = *mark;
                let blanks = u64::try_from(ends_at - at).unwrap();
                whole.without(before.followed_by_blanks(blanks)).value()
            })
            .collect();
        (0..=u16::MAX)
            .find(|check| !checks.contains(check))
            .unwrap()
    }

    fn marks_that_share_one_chain(level: u8, marks: usize, is_whole: bool) -> Vec<u8> {
        let mut shape = Marks::of(level);
        for _ in 0..marks {
            shape.mark_inside_an_extension(shape.header_bytes() + 1);
        }
        let last = shape.bytes.len() - shape.size_bytes();
        shape.bytes.truncate(last);
        let folder = [b'f'; 200];
        shape.size(shape.extension_of(folder.len()));
        shape.extension(FOLDER, &folder, shape.extension_of(2));
        let check_at = shape.bytes.len() + 1;
        shape.bytes.extend_from_slice(&[COMMON, 0, 0]);
        shape.size(usize::from(!is_whole));
        let ends_at = shape.bytes.len();
        for mark in shape.at_each.clone() {
            shape.state(mark, ends_at);
        }
        let check = a_check_no_mark_has(&shape, ends_at);
        shape.bytes[check_at..check_at + 2].copy_from_slice(&check.to_le_bytes());
        shape.bytes.extend_from_slice(&[0; 64]);
        shape.bytes
    }

    #[test]
    fn false_marks_that_share_one_chain_cost_no_more_than_in_step_with_the_file() {
        for level in 1..=3 {
            for is_whole in [true, false] {
                let few = marks_that_share_one_chain(level, 2_000, is_whole);
                let many = marks_that_share_one_chain(level, 16_000, is_whole);
                let bytes = few.len();
                let for_few = work_spent_finding_nothing(few);
                let for_many = work_spent_finding_nothing(many);
                assert!(
                    for_many < for_few * 9,
                    "level {level}, whole {is_whole}: {for_few} units, eight times the marks {for_many}"
                );
                assert!(
                    for_few < u64::try_from(bytes).unwrap() * 80,
                    "level {level}, whole {is_whole}: {for_few} units for {bytes} bytes"
                );
            }
        }
    }

    fn some_marks_over_chains(level: u8, mut random: impl FnMut(usize) -> usize) -> Marks {
        let mut shape = Marks::of(level);
        let first = shape.header_bytes() + 1;
        shape.size(first);
        let mut size = first;
        for _ in 0..700 {
            let next = match random(12) {
                0..3 => first,
                3 if shape.checked_at.is_none() && random(20) == 0 => shape.extension_of(2),
                more => shape.extension_of(more),
            };
            if size == first {
                shape.mark_inside_an_extension(next);
            } else {
                let contents = size - 1 - shape.size_bytes();
                let is_the_check = contents == 2 && shape.checked_at.is_none();
                if is_the_check {
                    shape.checked_at = Some(shape.bytes.len() + 1);
                }
                let kind = if is_the_check || random(2_000) == 0 {
                    COMMON
                } else {
                    COMMENT
                };
                shape.extension(kind, &vec![b'c'; contents], next);
            }
            size = next;
        }
        let size_bytes = shape.size_bytes();
        let last = shape.bytes.len() - size_bytes;
        let ends_with = u8::from(random(4) == 0);
        shape.bytes[last..].fill(0);
        shape.bytes[last] = ends_with;
        let ends_at = shape.bytes.len();
        shape.bytes.extend_from_slice(&[7; 100]);
        for mark in shape.at_each.clone() {
            let from = mark + shape.header_bytes();
            let stated = match random(3) {
                0 => from + random(ends_at - from + 1),
                1 => ends_at + random(60),
                _ => ends_at,
            };
            shape.state(mark, stated);
        }
        if let Some(check) = shape.checked_at
            && let Some(mark) = shape.at_each.iter().rev().find(|mark| **mark + 40 < check)
        {
            shape.bytes[check..check + 2].fill(0);
            let value = Crc16::of(&shape.bytes[*mark..ends_at]).value();
            shape.bytes[check..check + 2].copy_from_slice(&value.to_le_bytes());
        }
        shape
    }

    #[test]
    fn each_mark_is_judged_as_if_no_chain_had_been_followed_before() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut random = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state >> 33).unwrap() % below
        };
        let mut headers = 0;
        let mut broken = 0;
        for round in 0..300 {
            let level = [1, 2, 3][round % 3];
            let shape = some_marks_over_chains(level, &mut random);
            let archive = Object::held(shape.bytes, WorkMeter::unlimited());
            let mut before = FollowedBefore::in_an_archive_of(archive.length());
            for mark in shape.at_each {
                let at = u64::try_from(mark).unwrap();
                let read = header_that_measures_itself_at(&archive, at, &mut before).unwrap();
                let alone =
                    header_that_measures_itself_with_nothing_followed_before_at(&archive, at)
                        .unwrap();
                assert_eq!(
                    format!("{read:?}"),
                    format!("{alone:?}"),
                    "round {round}, mark at {mark}"
                );
                if matches!(read, Read::Header(_)) {
                    headers += 1;
                } else {
                    broken += 1;
                }
            }
        }
        assert!(headers > 1_000 && broken > 1_000, "{headers}, {broken}");
    }
}
