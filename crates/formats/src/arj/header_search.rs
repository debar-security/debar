use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};
use memchr::{memchr, memmem};

use crate::arj::headers::{
    CHECK_BYTES, FIXED_FIELDS, KIND_AT, KIND_OF_AN_ARCHIVE_HEADER, LARGEST_BASIC_HEADER, MARK,
    MARK_BYTES, SIZE_BYTES, ends_in_its_check,
};
use crate::little_endian::Fields;
use crate::module::ObjectWindow;
use crate::object::Object;

const STARTS_JUDGED_AT_ONCE: u64 = 64 * 1024;
const UNITS_FOR_A_STRETCH: u64 = 160;
const UNITS_FOR_A_MARK: u64 = 4;
const UNITS_FOR_A_CHECK: u64 = 12;
const BYTES_CHECKED_FOR_A_UNIT: u64 = 64;

pub struct HeaderThatHolds {
    pub describes_an_archive: bool,
    pub starts_at: u64,
    pub ends_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItsCheck {
    Holds,
    MayFail,
}

pub fn a_header_that_holds_is(
    archive: &Object<'_>,
    stretch: ObjectWindow,
    what_is_sought: impl FnMut(&HeaderThatHolds) -> Result<bool, InputError>,
) -> Result<bool, InputError> {
    a_header_is(archive, stretch, ItsCheck::Holds, what_is_sought)
}

pub fn a_header_stands_whatever_its_check(
    archive: &Object<'_>,
    stretch: ObjectWindow,
) -> Result<bool, InputError> {
    a_header_is(archive, stretch, ItsCheck::MayFail, |_| Ok(true))
}

fn a_header_is(
    archive: &Object<'_>,
    stretch: ObjectWindow,
    its_check: ItsCheck,
    mut what_is_sought: impl FnMut(&HeaderThatHolds) -> Result<bool, InputError>,
) -> Result<bool, InputError> {
    let a_whole_header = MARK_BYTES
        .saturating_add(SIZE_BYTES)
        .saturating_add(u64::from(LARGEST_BASIC_HEADER))
        .saturating_add(CHECK_BYTES);
    archive
        .work()
        .charge_within_the_budget(UNITS_FOR_A_STRETCH)?;
    let mark = memmem::Finder::new(&MARK);
    let mut held = Vec::new();
    let mut at = stretch.offset;
    while at < stretch.end() {
        let starts = stretch.end().saturating_sub(at).min(STARTS_JUDGED_AT_ONCE);
        let length = archive
            .length()
            .saturating_sub(at)
            .min(starts.saturating_add(a_whole_header));
        archive
            .work()
            .charge_bytes_within_the_budget(ByteWork::Searched, length)?;
        held.resize(usize::try_from(length).unwrap_or(0), 0);
        archive.read_at(at, &mut held)?;
        for found in mark.find_iter(&held) {
            let start = u64::try_from(found).unwrap_or(u64::MAX);
            if start >= starts {
                break;
            }
            let header_at = at.saturating_add(start);
            let bytes = held.get(found..).unwrap_or_default();
            if let Some(header) = header_in(archive, header_at, bytes, its_check)?
                && what_is_sought(&header)?
            {
                return Ok(true);
            }
        }
        at = at.saturating_add(starts);
    }
    Ok(false)
}

fn header_in(
    archive: &Object<'_>,
    at: u64,
    mark: &[u8],
    its_check: ItsCheck,
) -> Result<Option<HeaderThatHolds>, InputError> {
    archive.work().charge_within_the_budget(UNITS_FOR_A_MARK)?;
    let Some((mark_and_size, header_and_check)) = mark.split_first_chunk::<4>() else {
        return Ok(None);
    };
    let size = Fields::of(mark_and_size).u16_at(2);
    if size > LARGEST_BASIC_HEADER {
        return Ok(None);
    }
    let Some(header) = header_and_check.get(..usize::from(size)) else {
        return Ok(None);
    };
    let first_part = header.first().copied().map_or(0, usize::from);
    let describes_an_archive = header.get(KIND_AT) == Some(&KIND_OF_AN_ARCHIVE_HEADER);
    if first_part < FIXED_FIELDS && !describes_an_archive {
        return Ok(None);
    }
    archive
        .work()
        .charge_bytes_within_the_budget(ByteWork::Searched, u64::from(size))?;
    let a_name_ends_in_it = header
        .get(first_part..)
        .is_some_and(|texts| memchr(0, texts).is_some());
    if !a_name_ends_in_it && !describes_an_archive {
        return Ok(None);
    }
    archive.work().charge_within_the_budget(
        UNITS_FOR_A_CHECK.saturating_add(u64::from(size).div_ceil(BYTES_CHECKED_FOR_A_UNIT)),
    )?;
    let stands =
        its_check == ItsCheck::MayFail || ends_in_its_check(header_and_check, header.len());
    Ok(stands.then(|| HeaderThatHolds {
        describes_an_archive,
        starts_at: at,
        ends_at: at
            .saturating_add(MARK_BYTES)
            .saturating_add(SIZE_BYTES)
            .saturating_add(u64::from(size))
            .saturating_add(CHECK_BYTES),
    }))
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    const LEAST_UNITS_FOR_EACH_BYTE_SEARCHED: u64 = 16;
    const MOST_UNITS_FOR_EACH_BYTE_SEARCHED: u64 = 18;

    fn dense_marks(length: usize) -> Vec<u8> {
        b"\x60\xea\x00\x0a".repeat(length / 4)
    }

    fn units_spent(object: &Object<'_>, search: impl FnOnce() -> bool) -> u64 {
        let before = object.work().spent();
        assert!(!search());
        object.work().spent().abs_diff(before)
    }

    fn header(first_part: u8, texts: &[u8], size: usize) -> Vec<u8> {
        let mut basic = vec![first_part];
        basic.resize(FIXED_FIELDS, 1);
        basic.extend_from_slice(texts);
        basic.resize(size, b'a');
        with_its_mark_size_and_check(&basic)
    }

    fn archive_header(first_part: u8, size: usize) -> Vec<u8> {
        let mut basic = vec![first_part];
        basic.resize(KIND_AT, 1);
        basic.push(KIND_OF_AN_ARCHIVE_HEADER);
        basic.resize(size, 1);
        with_its_mark_size_and_check(&basic)
    }

    fn with_its_mark_size_and_check(basic: &[u8]) -> Vec<u8> {
        let mut crc = flate2::Crc::new();
        crc.update(basic);
        let mut whole = MARK.to_vec();
        whole.extend_from_slice(&u16::try_from(basic.len()).unwrap().to_le_bytes());
        whole.extend_from_slice(basic);
        whole.extend_from_slice(&crc.sum().to_le_bytes());
        whole
    }

    fn found_in(bytes: Vec<u8>) -> bool {
        let object = Object::held(bytes, WorkMeter::unlimited());
        found_from(&object, 0, object.length())
    }

    fn found_from(object: &Object<'_>, offset: u64, end: u64) -> bool {
        let stretch = ObjectWindow {
            offset,
            length: end.saturating_sub(offset),
        };
        a_header_that_holds_is(object, stretch, |_| Ok(true)).unwrap()
    }

    #[test]
    fn a_header_the_format_allows_is_found_and_no_other() {
        let largest = usize::from(LARGEST_BASIC_HEADER);
        assert!(found_in(header(30, b"a\0\0", 33)));
        assert!(found_in(header(30, b"a\0", largest)));
        assert!(!found_in(header(30, b"a\0", largest + 1)));
        assert!(!found_in(header(29, b"a\0\0", 33)));
        assert!(!found_in(header(30, b"a", 40)));
        assert!(found_in(archive_header(30, FIXED_FIELDS)));
        assert!(found_in(archive_header(29, 33)));
        assert!(found_in(archive_header(20, 21)));
        assert!(!found_in(archive_header(6, KIND_AT)));
        let mut of_another_check = header(30, b"a\0\0", 33);
        of_another_check[10] ^= 1;
        assert!(!found_in(of_another_check));
    }

    #[test]
    fn a_header_belongs_to_the_stretch_it_starts_in() {
        let bytes = [b"words".to_vec(), header(30, b"a\0\0", 33), vec![b' '; 100]].concat();
        let object = Object::held(bytes, WorkMeter::unlimited());
        assert!(found_from(&object, 0, 6));
        assert!(found_from(&object, 5, 6));
        assert!(!found_from(&object, 0, 5));
        assert!(!found_from(&object, 6, object.length()));
    }

    #[test]
    fn a_header_of_the_largest_size_is_found_wherever_it_lies_in_what_is_read_at_once() {
        let largest = header(30, b"a\0", usize::from(LARGEST_BASIC_HEADER));
        let border = usize::try_from(STARTS_JUDGED_AT_ONCE).unwrap();
        for starts_at in [
            border - largest.len(),
            border - 2,
            border - 1,
            border,
            border + 1,
            2 * border - 1,
        ] {
            let bytes = [vec![b' '; starts_at], largest.clone()].concat();
            assert!(found_in(bytes), "at {starts_at}");
        }
    }

    #[test]
    fn every_byte_searched_is_charged_where_no_mark_stands() {
        let spent_on = |length: usize| {
            let object = Object::held(vec![b' '; length], WorkMeter::unlimited());
            units_spent(&object, || found_from(&object, 0, object.length()))
        };
        let searched = WorkMeter::unlimited();
        searched.charge_bytes(ByteWork::Searched, 1 << 20);
        let more = spent_on(3 << 20).abs_diff(spent_on(2 << 20));
        assert!(more >= searched.spent(), "{more}");
    }

    #[test]
    fn every_header_is_shown_with_its_end_until_one_is_the_one_sought() {
        let one = header(30, b"a\0\0", 33);
        let length = u64::try_from(one.len()).unwrap();
        let object = Object::held(one.repeat(3), WorkMeter::unlimited());
        let stretch = ObjectWindow {
            offset: 0,
            length: object.length(),
        };
        for (sought, shown) in [(2 * length, 2), (0, 3)] {
            let mut ends = Vec::new();
            let found = a_header_that_holds_is(&object, stretch, |header| {
                ends.push(header.ends_at);
                Ok(header.ends_at == sought)
            });
            assert_eq!(found.unwrap(), sought != 0);
            let expected: Vec<u64> = (1..=shown).map(|number| number * length).collect();
            assert_eq!(ends, expected);
        }
    }

    #[test]
    fn a_stretch_is_charged_however_short_it_is() {
        let object = Object::held(vec![b' '; 100], WorkMeter::unlimited());
        let spent = units_spent(&object, || found_from(&object, 7, 8));
        assert!(spent > UNITS_FOR_A_STRETCH, "{spent}");
    }

    #[test]
    fn marks_close_together_cost_no_more_for_a_byte_in_a_longer_object() {
        for length in [1 << 18, 1 << 19, 1 << 20] {
            let object = Object::held(dense_marks(length), WorkMeter::unlimited());
            let spent = units_spent(&object, || found_from(&object, 0, object.length()));
            let for_each_byte = spent / u64::try_from(length).unwrap();
            assert!(
                (LEAST_UNITS_FOR_EACH_BYTE_SEARCHED..MOST_UNITS_FOR_EACH_BYTE_SEARCHED)
                    .contains(&for_each_byte),
                "{spent} units for {length} bytes"
            );
        }
    }
}
