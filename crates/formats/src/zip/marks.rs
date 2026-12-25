use std::ops::Range;

use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::read_within;
use crate::object::Object;
use crate::zip::directories::{as_offset, charge_searched};

const SEARCHED_AT_ONCE: u64 = 64 * 1024;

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

    pub fn next_from(&mut self, from: u64) -> Result<Option<u64>, InputError> {
        let object = self.object;
        self.searched
            .next_between(object, from..object.length(), &mut |read| {
                charge_searched(object, read)
            })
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
