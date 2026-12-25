use std::collections::BTreeMap;

use debar_formats::ObjectWindow;

#[derive(Debug, Default)]
pub(crate) struct ReadInTheirPlace {
    ends_by_starts: BTreeMap<u64, u64>,
}

impl ReadInTheirPlace {
    pub(crate) fn add(&mut self, window: ObjectWindow) {
        if window.length == 0 {
            return;
        }
        let (mut start, mut end) = (window.offset, window.end());
        while let Some((&held_from, &held_to)) = self.ends_by_starts.range(..=end).next_back()
            && held_to >= start
        {
            self.ends_by_starts.remove(&held_from);
            start = start.min(held_from);
            end = end.max(held_to);
        }
        self.ends_by_starts.insert(start, end);
    }

    pub(crate) fn add_those_of_a_child_at(&mut self, starts_at: u64, child: Self) {
        for (start, end) in child.ends_by_starts {
            self.add(ObjectWindow {
                offset: starts_at.saturating_add(start),
                length: end.saturating_sub(start),
            });
        }
    }

    pub(crate) fn holds(&self, at: u64) -> bool {
        self.ends_by_starts
            .range(..=at)
            .next_back()
            .is_some_and(|(_, end)| at < *end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holding(windows: &[(u64, u64)]) -> ReadInTheirPlace {
        let mut read = ReadInTheirPlace::default();
        for &(offset, end) in windows {
            read.add(ObjectWindow {
                offset,
                length: end.saturating_sub(offset),
            });
        }
        read
    }

    #[test]
    fn a_place_is_held_by_any_window_whatever_order_they_came_in_and_however_they_overlap() {
        for windows in [
            &[(10, 20), (30, 40), (12, 14)][..],
            &[(30, 40), (12, 14), (10, 20)],
            &[(10, 15), (15, 20), (31, 40), (30, 33), (50, 50)],
        ] {
            let read = holding(windows);
            for at in 0..60 {
                let expected = (10..20).contains(&at) || (30..40).contains(&at);
                assert_eq!(read.holds(at), expected, "{windows:?} {at}");
            }
            assert_eq!(read.ends_by_starts.len(), 2);
        }
    }

    #[test]
    fn what_a_child_read_is_placed_where_the_child_starts() {
        let mut read = holding(&[(0, 5)]);
        read.add_those_of_a_child_at(100, holding(&[(10, 20)]));
        assert!(read.holds(110) && read.holds(119) && read.holds(4));
        assert!(!read.holds(109) && !read.holds(120) && !read.holds(10));
    }
}
