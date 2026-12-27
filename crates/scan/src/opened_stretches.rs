use std::collections::BTreeSet;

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
    with_a_stated_end: Vec<ObjectWindow>,
    with_no_stated_end: Vec<ObjectWindow>,
    first_finds: Vec<FirstFind>,
    named_from: Option<u64>,
    past_the_count: BTreeSet<ObjectKind>,
}

#[derive(Debug)]
pub(crate) struct OpenedInOrder(OpenedStretches);

impl OpenedStretches {
    pub(crate) fn opened<'o>(
        &mut self,
        starts_at: u64,
        bytes: Object<'o>,
        its_end: ItsEnd,
    ) -> OpenedInPlace<'o> {
        let opened_alike = match its_end {
            ItsEnd::Stated => &mut self.with_a_stated_end,
            ItsEnd::NotStated => &mut self.with_no_stated_end,
        };
        opened_alike.push(ObjectWindow {
            offset: starts_at,
            length: bytes.length(),
        });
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

    pub(crate) fn everything_is_named_from(&mut self, offset: u64) {
        self.named_from.get_or_insert(offset);
    }

    pub(crate) fn one_is_past_the_count(&mut self, kind: ObjectKind) {
        self.past_the_count.insert(kind);
    }

    pub(crate) fn in_order(mut self) -> OpenedInOrder {
        for opened_alike in [&mut self.with_a_stated_end, &mut self.with_no_stated_end] {
            opened_alike.sort_unstable_by_key(|opened| (opened.offset, opened.length));
        }
        OpenedInOrder(self)
    }
}

impl OpenedInOrder {
    pub(crate) fn kinds_past_the_count(&self) -> BTreeSet<ObjectKind> {
        self.0.past_the_count.clone()
    }

    fn opened_alike(&self) -> [&[ObjectWindow]; 2] {
        [&self.0.with_a_stated_end, &self.0.with_no_stated_end]
    }

    pub(crate) fn end_of_the_one_opened_at(&self, starts_at: u64) -> Option<u64> {
        self.opened_alike()
            .into_iter()
            .filter_map(|opened| {
                let up_to_there = opened.partition_point(|opened| opened.offset <= starts_at);
                opened.get(..up_to_there)?.last()
            })
            .filter(|longest| longest.offset == starts_at)
            .map(ObjectWindow::end)
            .max()
    }

    pub(crate) fn first_start_from(&self, offset: u64) -> Option<u64> {
        self.opened_alike()
            .into_iter()
            .filter_map(|opened| {
                opened
                    .get(opened.partition_point(|opened| opened.offset < offset))
                    .map(|first| first.offset)
            })
            .min()
    }

    pub(crate) fn left_unopened(
        self,
        object_length: u64,
    ) -> impl Iterator<Item = (FirstFind, Vec<ObjectWindow>)> {
        let OpenedStretches {
            with_a_stated_end,
            first_finds,
            named_from,
            ..
        } = self.0;
        let end = named_from.unwrap_or(object_length).min(object_length);
        first_finds
            .into_iter()
            .map(move |find| (find, between(&with_a_stated_end, find.starts_at, end)))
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
        let (_, left) = stretches.in_order().left_unopened(LENGTH).next().unwrap();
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
        let stretches = stretches.in_order();
        assert_eq!(stretches.end_of_the_one_opened_at(19), None);
        assert_eq!(stretches.end_of_the_one_opened_at(20), Some(29));
        assert_eq!(stretches.end_of_the_one_opened_at(21), None);
    }

    #[test]
    fn the_first_start_from_a_place_is_known_in_whatever_order_objects_were_opened() {
        let mut stretches = OpenedStretches::default();
        for (starts_at, its_end) in [
            (40, ItsEnd::Stated),
            (20, ItsEnd::NotStated),
            (30, ItsEnd::NotStated),
            (10, ItsEnd::Stated),
        ] {
            let object = Object::held(vec![0; 5], WorkMeter::unlimited());
            stretches.opened(starts_at, object, its_end);
        }
        let stretches = stretches.in_order();
        for (offset, first) in [
            (0, Some(10)),
            (11, Some(20)),
            (30, Some(30)),
            (31, Some(40)),
            (41, None),
        ] {
            assert_eq!(stretches.first_start_from(offset), first);
        }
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
        let left: Vec<_> = stretches.in_order().left_unopened(LENGTH).collect();
        let whole = ObjectWindow {
            offset: 10,
            length: 80,
        };
        assert_eq!(left, [(found_at(10), vec![whole])]);
    }
}
