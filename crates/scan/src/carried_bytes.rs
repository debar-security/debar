use debar_formats::ObjectWindow;
use debar_image::ObjectKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArchivesSought {
    AtEveryOffset,
    EndingTheObject { matched_as: ObjectKind },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PartScanned {
    pub(crate) kind: ObjectKind,
    pub(crate) sought: Option<ArchivesSought>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CarriedStretch {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) starts_the_part: bool,
    pub(crate) ends_the_part: bool,
    pub(crate) part: PartScanned,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BytesPartsCarry {
    stretches: Vec<CarriedStretch>,
}

impl BytesPartsCarry {
    pub(crate) fn add(&mut self, windows: &[ObjectWindow], part: PartScanned) {
        let last = windows.len().saturating_sub(1);
        for (at, window) in windows.iter().enumerate() {
            if window.length == 0 {
                continue;
            }
            let stretch = CarriedStretch {
                start: window.offset,
                end: window.offset.saturating_add(window.length),
                starts_the_part: at == 0,
                ends_the_part: at == last,
                part,
            };
            let place = self
                .stretches
                .partition_point(|held| held.start <= stretch.start);
            self.stretches.insert(place, stretch);
        }
    }

    pub(crate) fn holding_whole(&self, start: u64, end: u64) -> Option<CarriedStretch> {
        let after = self.stretches.partition_point(|held| held.start <= start);
        let candidate = self.stretches.get(after.checked_sub(1)?)?;
        (end <= candidate.end).then_some(*candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PART: PartScanned = PartScanned {
        kind: ObjectKind::BinaryData,
        sought: Some(ArchivesSought::AtEveryOffset),
    };

    fn carrying(parts: &[&[(u64, u64)]]) -> BytesPartsCarry {
        let mut carried = BytesPartsCarry::default();
        for windows in parts {
            let windows: Vec<ObjectWindow> = windows
                .iter()
                .map(|&(offset, length)| ObjectWindow { offset, length })
                .collect();
            carried.add(&windows, PART);
        }
        carried
    }

    #[test]
    fn a_span_is_held_only_when_one_window_holds_all_of_it() {
        let carried = carrying(&[&[(100, 10)], &[(10, 5)], &[(15, 5)], &[(200, 0)]]);
        for (start, end, held) in [
            (10, 15, true),
            (11, 14, true),
            (12, 17, false),
            (9, 12, false),
            (100, 110, true),
            (105, 111, false),
            (200, 201, false),
            (50, 51, false),
        ] {
            assert_eq!(
                carried.holding_whole(start, end).is_some(),
                held,
                "{start}..{end}"
            );
        }
    }

    #[test]
    fn only_a_parts_first_window_starts_it_and_only_its_last_ends_it() {
        let carried = carrying(&[&[(0, 10), (20, 10), (40, 10)]]);
        let first = carried.holding_whole(0, 1).unwrap();
        let middle = carried.holding_whole(20, 21).unwrap();
        let last = carried.holding_whole(40, 41).unwrap();
        assert!(first.starts_the_part && !first.ends_the_part);
        assert!(!middle.starts_the_part && !middle.ends_the_part);
        assert!(!last.starts_the_part && last.ends_the_part);
    }
}
