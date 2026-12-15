use debar_formats::ObjectWindow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stretch {
    start: u64,
    end: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BytesPartsCarry {
    stretches: Vec<Stretch>,
}

impl BytesPartsCarry {
    pub(crate) fn add(&mut self, window: ObjectWindow) {
        if window.length == 0 {
            return;
        }
        let start = window.offset;
        let end = window.offset.saturating_add(window.length);
        let first = self
            .stretches
            .partition_point(|stretch| stretch.end < start);
        let after = self
            .stretches
            .partition_point(|stretch| stretch.start <= end);
        let joined = self
            .stretches
            .get(first..after)
            .unwrap_or_default()
            .iter()
            .fold(Stretch { start, end }, |joined, stretch| Stretch {
                start: joined.start.min(stretch.start),
                end: joined.end.max(stretch.end),
            });
        if first <= after && after <= self.stretches.len() {
            self.stretches.splice(first..after, [joined]);
        }
    }

    pub(crate) fn hold(&self, offset: u64) -> bool {
        let at = self
            .stretches
            .partition_point(|stretch| stretch.end <= offset);
        self.stretches
            .get(at)
            .is_some_and(|stretch| stretch.start <= offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn carrying(windows: &[(u64, u64)]) -> BytesPartsCarry {
        let mut carried = BytesPartsCarry::default();
        for &(offset, length) in windows {
            carried.add(ObjectWindow { offset, length });
        }
        carried
    }

    #[test]
    fn an_offset_is_held_only_inside_a_window_added() {
        let carried = carrying(&[(100, 10), (10, 5), (200, 0)]);
        for (offset, held) in [
            (9, false),
            (10, true),
            (14, true),
            (15, false),
            (99, false),
            (100, true),
            (109, true),
            (110, false),
            (200, false),
        ] {
            assert_eq!(carried.hold(offset), held, "{offset}");
        }
    }

    #[test]
    fn overlapping_and_touching_windows_join_whatever_their_order() {
        let joined = carrying(&[(50, 10), (0, 10), (10, 5), (5, 50), (100, 1)]);
        assert_eq!(joined, carrying(&[(0, 60), (100, 1)]));
        assert!((0..60).all(|offset| joined.hold(offset)));
        assert!(!joined.hold(60));
    }

    #[test]
    fn a_window_running_past_the_last_offset_holds_to_the_end() {
        let carried = carrying(&[(u64::MAX - 1, 10)]);
        assert!(carried.hold(u64::MAX - 1));
        assert!(!carried.hold(u64::MAX - 2));
    }
}
