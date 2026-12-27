use std::collections::{BTreeMap, BTreeSet};

use debar_formats::{Object, ObjectWindow};
use debar_image::ObjectKind;
use debar_platform::input::ObjectBytes as _;

use crate::not_scanned::NotScannedCause;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ItsEnd {
    Stated,
    NotStated,
}

pub(crate) struct OpenedInPlace<'o> {
    bytes: Object<'o>,
}

impl<'o> OpenedInPlace<'o> {
    pub(crate) fn into_bytes(self) -> Object<'o> {
        self.bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FirstFind {
    pub(crate) kind: ObjectKind,
    pub(crate) starts_at: u64,
    pub(crate) cause: NotScannedCause,
}

#[derive(Debug, Default)]
pub(crate) struct OpenedStretches {
    opened: Vec<ObjectWindow>,
    ends_by_start: BTreeMap<u64, u64>,
    first_finds: Vec<FirstFind>,
    named_from: Option<u64>,
    past_the_count: BTreeSet<ObjectKind>,
}

impl OpenedStretches {
    pub(crate) fn opened<'o>(
        &mut self,
        starts_at: u64,
        bytes: Object<'o>,
        its_end: ItsEnd,
    ) -> OpenedInPlace<'o> {
        let end = starts_at.saturating_add(bytes.length());
        self.ends_by_start
            .entry(starts_at)
            .and_modify(|known| *known = end.max(*known))
            .or_insert(end);
        if its_end == ItsEnd::Stated {
            self.opened.push(ObjectWindow {
                offset: starts_at,
                length: bytes.length(),
            });
        }
        OpenedInPlace { bytes }
    }

    pub(crate) fn found(&mut self, find: FirstFind) {
        if !self
            .first_finds
            .iter()
            .any(|earlier| earlier.kind == find.kind)
        {
            self.first_finds.push(find);
        }
    }

    pub(crate) fn end_of_the_one_opened_at(&self, starts_at: u64) -> Option<u64> {
        self.ends_by_start.get(&starts_at).copied()
    }

    pub(crate) fn first_start_from(&self, offset: u64) -> Option<u64> {
        self.ends_by_start.range(offset..).next().map(|(at, _)| *at)
    }

    pub(crate) fn everything_is_named_from(&mut self, offset: u64) {
        self.named_from.get_or_insert(offset);
    }

    pub(crate) fn one_is_past_the_count(&mut self, kind: ObjectKind) {
        self.past_the_count.insert(kind);
    }

    pub(crate) fn kinds_past_the_count(&self) -> BTreeSet<ObjectKind> {
        self.past_the_count.clone()
    }

    pub(crate) fn left_unopened(
        mut self,
        object_length: u64,
    ) -> impl Iterator<Item = (FirstFind, Vec<ObjectWindow>)> {
        self.opened.sort_by_key(|opened| opened.offset);
        let end = self.named_from.unwrap_or(object_length).min(object_length);
        let Self {
            opened,
            first_finds,
            ..
        } = self;
        first_finds
            .into_iter()
            .map(move |find| (find, between(&opened, find.starts_at, end)))
    }
}

fn between(opened: &[ObjectWindow], from: u64, end: u64) -> Vec<ObjectWindow> {
    let mut left = Vec::new();
    let mut at = from;
    let the_end = ObjectWindow {
        offset: end,
        length: 0,
    };
    for next in opened.iter().chain([&the_end]) {
        let until = next.offset.min(end);
        if until > at {
            left.push(ObjectWindow {
                offset: at,
                length: until.saturating_sub(at),
            });
        }
        at = at.max(next.end());
    }
    left
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    const LENGTH: u64 = 100;

    fn found_at(starts_at: u64) -> FirstFind {
        FirstFind {
            kind: ObjectKind::ArjSelfExtracting,
            starts_at,
            cause: NotScannedCause::Damage,
        }
    }

    fn left(first_find: u64, opened: &[(u64, u64)], named_from: Option<u64>) -> Vec<(u64, u64)> {
        let mut stretches = OpenedStretches::default();
        stretches.found(found_at(first_find));
        for (from, to) in opened {
            let bytes = vec![0; usize::try_from(to.saturating_sub(*from)).unwrap()];
            let object = Object::held(bytes, WorkMeter::unlimited());
            stretches.opened(*from, object, ItsEnd::Stated);
        }
        if let Some(offset) = named_from {
            stretches.everything_is_named_from(offset);
        }
        let (_, left) = stretches.left_unopened(LENGTH).next().unwrap();
        left.iter()
            .map(|window| (window.offset, window.end()))
            .collect()
    }

    #[test]
    fn what_no_stretch_holds_is_left_from_the_first_find_to_the_end() {
        assert_eq!(left(7, &[], None), [(7, 100)]);
        assert_eq!(left(0, &[(0, 100)], None), []);
        assert_eq!(left(10, &[(10, 20)], None), [(20, 100)]);
        assert_eq!(left(10, &[(20, 30)], None), [(10, 20), (30, 100)]);
        assert_eq!(left(10, &[(90, 100)], None), [(10, 90)]);
    }

    #[test]
    fn touching_nested_and_overlapping_stretches_leave_each_byte_once() {
        assert_eq!(left(0, &[(10, 20), (20, 30)], None), [(0, 10), (30, 100)]);
        assert_eq!(left(0, &[(10, 40), (20, 30)], None), [(0, 10), (40, 100)]);
        assert_eq!(left(0, &[(10, 30), (20, 40)], None), [(0, 10), (40, 100)]);
        assert_eq!(left(0, &[(10, 10), (10, 30)], None), [(0, 10), (30, 100)]);
        assert_eq!(
            left(0, &[(50, 60), (10, 20), (30, 40)], None),
            [(0, 10), (20, 30), (40, 50), (60, 100)]
        );
    }

    #[test]
    fn a_first_find_within_a_stretch_starts_where_that_stretch_ends() {
        assert_eq!(left(15, &[(10, 20), (12, 14)], None), [(20, 100)]);
        assert_eq!(left(50, &[(10, 20), (30, 40)], None), [(50, 100)]);
    }

    #[test]
    fn nothing_is_left_from_where_everything_is_named() {
        assert_eq!(left(10, &[(20, 30)], Some(50)), [(10, 20), (30, 50)]);
        assert_eq!(left(10, &[(20, 60)], Some(50)), [(10, 20)]);
        assert_eq!(left(60, &[], Some(50)), []);
    }

    #[test]
    fn the_furthest_end_of_what_was_opened_at_a_place_is_known() {
        let mut stretches = OpenedStretches::default();
        for (length, its_end) in [
            (5, ItsEnd::Stated),
            (9, ItsEnd::NotStated),
            (7, ItsEnd::Stated),
        ] {
            let object = Object::held(vec![0; length], WorkMeter::unlimited());
            stretches.opened(20, object, its_end);
        }
        assert_eq!(stretches.end_of_the_one_opened_at(20), Some(29));
        assert_eq!(stretches.end_of_the_one_opened_at(21), None);
    }

    #[test]
    fn an_object_opened_without_a_stated_end_leaves_its_bytes_to_be_asked_about() {
        let mut stretches = OpenedStretches::default();
        stretches.found(found_at(10));
        stretches.found(found_at(20));
        stretches.everything_is_named_from(90);
        stretches.everything_is_named_from(95);
        let object = Object::held(vec![0; 50], WorkMeter::unlimited());
        let opened = stretches.opened(50, object, ItsEnd::NotStated);
        assert_eq!(opened.into_bytes().length(), 50);
        let left: Vec<_> = stretches.left_unopened(LENGTH).collect();
        let whole = ObjectWindow {
            offset: 10,
            length: 80,
        };
        assert_eq!(left, [(found_at(10), vec![whole])]);
    }
}
