use std::collections::BTreeMap;

use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};
use memchr::{memchr, memmem};

use crate::arj::headers::{
    CHECK_BYTES, FIXED_FIELDS, LARGEST_BASIC_HEADER, MARK, MARK_BYTES, SIZE_BYTES,
    ends_in_its_check,
};
use crate::little_endian::Fields;
use crate::object::Object;

const STARTS_JUDGED_AT_ONCE: u64 = 64 * 1024;
const UNITS_FOR_A_MARK: u64 = 4;
const UNITS_FOR_A_CHECK: u64 = 8;
const BYTES_CHECKED_FOR_A_UNIT: u64 = 64;

#[derive(Debug, Default)]
pub struct ArjHeaderSearches {
    archives_judged_by_themselves: Vec<u64>,
    start_of_no_header_before: BTreeMap<u64, u64>,
    header_found_at: Option<u64>,
}

impl ArjHeaderSearches {
    #[must_use]
    pub fn between(archives_judged_by_themselves: Vec<u64>) -> Self {
        Self {
            archives_judged_by_themselves,
            ..Self::default()
        }
    }

    pub(super) fn judged_by_itself(&self, archive_at: u64) -> bool {
        self.archives_judged_by_themselves.contains(&archive_at)
    }

    pub(super) fn a_header_holds_from(
        &mut self,
        archive: &Object<'_>,
        from: u64,
    ) -> Result<bool, InputError> {
        let end = self
            .archives_judged_by_themselves
            .iter()
            .copied()
            .filter(|at| *at >= from)
            .min()
            .unwrap_or_else(|| archive.length());
        if self
            .header_found_at
            .is_some_and(|found| (from..end).contains(&found))
        {
            return Ok(true);
        }
        let not_searched_before = self
            .start_of_no_header_before
            .get(&end)
            .copied()
            .unwrap_or(end);
        if from >= not_searched_before {
            return Ok(false);
        }
        if let Some(found) = first_header_that_holds(archive, from, not_searched_before)? {
            self.header_found_at = Some(found);
            return Ok(true);
        }
        self.start_of_no_header_before.insert(end, from);
        Ok(false)
    }
}

fn first_header_that_holds(
    archive: &Object<'_>,
    from: u64,
    until: u64,
) -> Result<Option<u64>, InputError> {
    let a_whole_header = MARK_BYTES
        .saturating_add(SIZE_BYTES)
        .saturating_add(u64::from(LARGEST_BASIC_HEADER))
        .saturating_add(CHECK_BYTES);
    let mark = memmem::Finder::new(&MARK);
    let mut held = Vec::new();
    let mut at = from;
    while at < until {
        let starts = until.saturating_sub(at).min(STARTS_JUDGED_AT_ONCE);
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
            if a_header_holds_behind(archive, held.get(found..).unwrap_or_default())? {
                return Ok(Some(at.saturating_add(start)));
            }
        }
        at = at.saturating_add(starts);
    }
    Ok(None)
}

fn a_header_holds_behind(archive: &Object<'_>, mark: &[u8]) -> Result<bool, InputError> {
    archive.work().charge_within_the_budget(UNITS_FOR_A_MARK)?;
    let Some((mark_and_size, header_and_check)) = mark.split_first_chunk::<4>() else {
        return Ok(false);
    };
    let size = Fields::of(mark_and_size).u16_at(2);
    if size > LARGEST_BASIC_HEADER {
        return Ok(false);
    }
    let Some(header) = header_and_check.get(..usize::from(size)) else {
        return Ok(false);
    };
    let first_part = header.first().copied().map_or(0, usize::from);
    if first_part < FIXED_FIELDS {
        return Ok(false);
    }
    archive
        .work()
        .charge_bytes_within_the_budget(ByteWork::Searched, u64::from(size))?;
    let a_name_ends_in_it = header
        .get(first_part..)
        .is_some_and(|texts| memchr(0, texts).is_some());
    if !a_name_ends_in_it {
        return Ok(false);
    }
    archive.work().charge_within_the_budget(
        UNITS_FOR_A_CHECK.saturating_add(u64::from(size).div_ceil(BYTES_CHECKED_FOR_A_UNIT)),
    )?;
    Ok(ends_in_its_check(header_and_check, header.len()))
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    const LEAST_UNITS_FOR_EACH_BYTE_SEARCHED: u64 = 15;
    const MOST_UNITS_FOR_EACH_BYTE_SEARCHED: u64 = 17;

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
        let mut crc = flate2::Crc::new();
        crc.update(&basic);
        let mut whole = MARK.to_vec();
        whole.extend_from_slice(&u16::try_from(size).unwrap().to_le_bytes());
        whole.extend_from_slice(&basic);
        whole.extend_from_slice(&crc.sum().to_le_bytes());
        whole
    }

    fn found_in(bytes: Vec<u8>) -> bool {
        let object = Object::held(bytes, WorkMeter::unlimited());
        ArjHeaderSearches::default()
            .a_header_holds_from(&object, 0)
            .unwrap()
    }

    #[test]
    fn a_header_the_format_allows_is_found_and_no_other() {
        let largest = usize::from(LARGEST_BASIC_HEADER);
        assert!(found_in(header(30, b"a\0\0", 33)));
        assert!(found_in(header(30, b"a\0", largest)));
        assert!(!found_in(header(30, b"a\0", largest + 1)));
        assert!(!found_in(header(29, b"a\0\0", 33)));
        assert!(!found_in(header(30, b"a", 40)));
        let mut of_another_check = header(30, b"a\0\0", 33);
        of_another_check[10] ^= 1;
        assert!(!found_in(of_another_check));
    }

    #[test]
    fn a_header_found_is_found_again_only_from_before_it() {
        let bytes = [b"words".to_vec(), header(30, b"a\0\0", 33), vec![b' '; 100]].concat();
        let object = Object::held(bytes, WorkMeter::unlimited());
        let mut searches = ArjHeaderSearches::default();
        let mut found_from = |from| searches.a_header_holds_from(&object, from).unwrap();
        assert!(found_from(0));
        let spent = object.work().spent();
        assert!(found_from(5));
        assert_eq!(object.work().spent(), spent);
        assert!(!found_from(6));
    }

    #[test]
    fn marks_close_together_cost_no_more_for_a_byte_in_a_longer_object() {
        for length in [1 << 18, 1 << 19, 1 << 20] {
            let object = Object::held(dense_marks(length), WorkMeter::unlimited());
            let spent = units_spent(&object, || {
                ArjHeaderSearches::default()
                    .a_header_holds_from(&object, 0)
                    .unwrap()
            });
            let for_each_byte = spent / u64::try_from(length).unwrap();
            assert!(
                (LEAST_UNITS_FOR_EACH_BYTE_SEARCHED..MOST_UNITS_FOR_EACH_BYTE_SEARCHED)
                    .contains(&for_each_byte),
                "{spent} units for {length} bytes"
            );
        }
    }

    #[test]
    fn many_archives_search_no_stretch_twice() {
        let object = Object::held(dense_marks(1 << 18), WorkMeter::unlimited());
        let whole = units_spent(&object, || {
            ArjHeaderSearches::default()
                .a_header_holds_from(&object, 0)
                .unwrap()
        });
        let archives: Vec<u64> = (0..64).map(|number| number * 4_096 + 1).collect();
        let mut searches = ArjHeaderSearches::between(archives.clone());
        let mut each_from = |behind_it: u64| {
            units_spent(&object, || {
                archives.iter().any(|at| {
                    searches
                        .a_header_holds_from(&object, at + behind_it)
                        .unwrap()
                })
            })
        };

        let first = each_from(2_000);
        let the_bytes_before_those = each_from(2);
        let again = each_from(2);

        assert!(first + the_bytes_before_those <= whole + whole / 4);
        assert!(the_bytes_before_those > 0);
        assert_eq!(again, 0);
    }
}
