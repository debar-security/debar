use std::ops::Range;

use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::read_within;
use crate::object::Object;
use crate::zip::directories::{
    END_RECORD_MAGIC, LOCAL_HEADER_MAGIC, ZIP64_END_RECORD_MAGIC, as_offset, charge_searched,
};

const SEARCHED_AT_ONCE: u64 = 64 * 1024;
const PAST_THE_START_OF_A_MARK: u64 = 3;
const MOST_PLACES_KEPT: usize = 65_536;

pub struct MarksOf<'a, 'o> {
    object: &'a Object<'o>,
    searched: SearchedForAMark,
}

impl<'a, 'o> MarksOf<'a, 'o> {
    pub const fn of(object: &'a Object<'o>, mark: &'static [u8]) -> Self {
        Self {
            object,
            searched: SearchedForAMark::new(mark),
        }
    }

    const fn mark(&self) -> &'static [u8] {
        self.searched.mark
    }

    pub fn next_from(&mut self, from: u64) -> Result<Option<u64>, InputError> {
        let object = self.object;
        self.searched
            .next_between(object, from..object.length(), &mut |read| {
                charge_searched(object, read)
            })
    }
}

pub struct PlacesOfAMark<'a, 'o> {
    kept: Vec<u64>,
    kept_up_to: u64,
    past_those_kept: MarksOf<'a, 'o>,
}

impl<'a, 'o> PlacesOfAMark<'a, 'o> {
    const fn none_kept(object: &'a Object<'o>, mark: &'static [u8]) -> Self {
        Self {
            kept: Vec::new(),
            kept_up_to: 0,
            past_those_kept: MarksOf::of(object, mark),
        }
    }

    pub fn next_from(&mut self, from: u64) -> Result<Option<u64>, InputError> {
        let before = self.kept.partition_point(|kept| *kept < from);
        match self.kept.get(before) {
            Some(kept) => Ok(Some(*kept)),
            None if self.kept_up_to >= self.past_those_kept.object.length() => Ok(None),
            None => self.past_those_kept.next_from(from.max(self.kept_up_to)),
        }
    }
}

pub struct RecordsMarked<'a, 'o> {
    pub first_header_at: Option<u64>,
    pub end_records: PlacesOfAMark<'a, 'o>,
    pub zip64_records: PlacesOfAMark<'a, 'o>,
}

impl<'a, 'o> RecordsMarked<'a, 'o> {
    pub fn in_one_search_of(object: &'a Object<'o>) -> Result<Self, InputError> {
        let mut marked = Self {
            first_header_at: None,
            end_records: PlacesOfAMark::none_kept(object, END_RECORD_MAGIC),
            zip64_records: PlacesOfAMark::none_kept(object, ZIP64_END_RECORD_MAGIC),
        };
        let mut at = 0u64;
        while object.length().saturating_sub(at) > PAST_THE_START_OF_A_MARK
            && marked.has_room_for_more()
        {
            let read = object.length().saturating_sub(at).min(SEARCHED_AT_ONCE);
            charge_searched(object, read)?;
            let Some(window) = read_within(object, at, read)? else {
                break;
            };
            for places in [&mut marked.end_records, &mut marked.zip64_records] {
                let found = memchr::memmem::find_iter(&window, places.past_those_kept.mark());
                places
                    .kept
                    .extend(found.map(|index| at.saturating_add(as_offset(index))));
            }
            if marked.first_header_at.is_none() {
                marked.first_header_at = memchr::memmem::find(&window, LOCAL_HEADER_MAGIC)
                    .map(|index| at.saturating_add(as_offset(index)));
            }
            at = at.saturating_add(read.saturating_sub(PAST_THE_START_OF_A_MARK));
        }
        let kept_up_to = if marked.has_room_for_more() {
            object.length()
        } else {
            at
        };
        marked.end_records.kept_up_to = kept_up_to;
        marked.zip64_records.kept_up_to = kept_up_to;
        if marked.first_header_at.is_none() && kept_up_to < object.length() {
            marked.first_header_at = MarksOf::of(object, LOCAL_HEADER_MAGIC).next_from(at)?;
        }
        Ok(marked)
    }

    pub fn holds_no_record(&mut self) -> Result<bool, InputError> {
        Ok(self.end_records.next_from(0)?.is_none() && self.zip64_records.next_from(0)?.is_none())
    }

    fn has_room_for_more(&self) -> bool {
        self.end_records.kept.len() < MOST_PLACES_KEPT
            && self.zip64_records.kept.len() < MOST_PLACES_KEPT
    }
}

pub struct SearchedForAMark {
    mark: &'static [u8],
    window: Vec<u8>,
    window_starts_at: u64,
}

impl SearchedForAMark {
    pub const fn new(mark: &'static [u8]) -> Self {
        Self {
            mark,
            window: Vec::new(),
            window_starts_at: 0,
        }
    }

    pub fn next_between(
        &mut self,
        object: &dyn ObjectBytes,
        starts: Range<u64>,
        charge: &mut dyn FnMut(u64) -> Result<(), InputError>,
    ) -> Result<Option<u64>, InputError> {
        let past_a_start = self.mark.length().saturating_sub(1);
        let ends_at = object.length().min(starts.end.saturating_add(past_a_start));
        let mut at = starts.start;
        if at < self.window_starts_at {
            self.window.clear();
            self.window_starts_at = at;
        }
        loop {
            if let Some(found) = self.held_from(at) {
                return Ok((found < starts.end).then_some(found));
            }
            let window_ends_at = self
                .window_starts_at
                .saturating_add(self.window.as_slice().length());
            at = at.max(window_ends_at.saturating_sub(past_a_start));
            let left = ends_at.saturating_sub(at);
            if left <= past_a_start {
                return Ok(None);
            }
            let read = left.min(SEARCHED_AT_ONCE);
            charge(read)?;
            let Some(window) = read_within(object, at, read)? else {
                return Ok(None);
            };
            self.window = window;
            self.window_starts_at = at;
        }
    }

    fn held_from(&self, at: u64) -> Option<u64> {
        let skipped = usize::try_from(at.checked_sub(self.window_starts_at)?).ok()?;
        memchr::memmem::find(self.window.get(skipped..)?, self.mark)
            .map(|index| at.saturating_add(as_offset(index)))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn a_mark_is_found_wherever_it_lies_across_what_is_read_at_once() {
        for before in 65_530..65_541u64 {
            let filling = vec![b'P'; usize::try_from(before).unwrap()];
            let bytes = [&filling[..], b"MARK", &filling, b"MARK"].concat();
            let object = Object::held(bytes, WorkMeter::unlimited());
            let mut marks = MarksOf::of(&object, b"MARK");
            assert_eq!(marks.next_from(0).unwrap(), Some(before));
            assert_eq!(marks.next_from(before).unwrap(), Some(before));
            assert_eq!(marks.next_from(before + 1).unwrap(), Some(2 * before + 4));
            assert_eq!(marks.next_from(2 * before + 5).unwrap(), None);
        }
    }

    #[test]
    fn one_search_finds_each_record_once_however_many_there_are() {
        for records in [0u32, 1, 40_000, 90_000] {
            let mut bytes = b"--PK\x03\x04".to_vec();
            let mut ends = Vec::new();
            let mut wides = Vec::new();
            for record in 0..records {
                ends.push(u64::try_from(bytes.len()).unwrap());
                bytes.extend_from_slice(END_RECORD_MAGIC);
                if record % 3 == 0 {
                    bytes.push(b'P');
                    wides.push(u64::try_from(bytes.len()).unwrap());
                    bytes.extend_from_slice(ZIP64_END_RECORD_MAGIC);
                }
            }
            let object = Object::held(bytes, WorkMeter::unlimited());
            let mut marked = RecordsMarked::in_one_search_of(&object).unwrap();
            assert_eq!(marked.first_header_at, Some(2));
            for (places, expected) in [
                (&mut marked.end_records, ends),
                (&mut marked.zip64_records, wides),
            ] {
                let mut from = 0;
                for at in expected {
                    assert_eq!(places.next_from(from).unwrap(), Some(at));
                    from = at + 1;
                }
                assert_eq!(places.next_from(from).unwrap(), None);
            }
        }
    }

    #[test]
    fn the_first_header_is_found_behind_more_records_than_are_kept() {
        let mut bytes = END_RECORD_MAGIC.repeat(90_000);
        bytes.extend_from_slice(LOCAL_HEADER_MAGIC);
        let object = Object::held(bytes, WorkMeter::unlimited());
        let marked = RecordsMarked::in_one_search_of(&object).unwrap();
        assert_eq!(marked.first_header_at, Some(360_000));
    }

    #[test]
    fn marks_found_one_after_another_are_read_once() {
        let bytes = b"MARK".repeat(50_000);
        let mut read = 0;
        let mut searched = SearchedForAMark::new(b"MARK");
        let mut found = 0u64;
        while let Some(at) = searched
            .next_between(&bytes.as_slice(), found * 4..200_000, &mut |more| {
                read += more;
                Ok(())
            })
            .unwrap()
        {
            assert_eq!(at, found * 4);
            found += 1;
        }
        assert_eq!(found, 50_000);
        assert!(read < 200_100, "{read}");
        let earlier = searched.next_between(&bytes.as_slice(), 5..9, &mut |_| Ok(()));
        assert_eq!(earlier.unwrap(), Some(8));
        let none = searched.next_between(&bytes.as_slice(), 9..12, &mut |_| Ok(()));
        assert_eq!(none.unwrap(), None);
    }
}
