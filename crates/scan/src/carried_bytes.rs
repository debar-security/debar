use debar_formats::{ChargedRoom, ObjectWindow};
use debar_image::ObjectKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArchivesSought {
    AtEveryOffset,
    EndingTheObject { matched_as: ObjectKind },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OwnBytesSearch {
    pub(crate) searched_as: ObjectKind,
    pub(crate) archives: Option<ArchivesSought>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CarriedStretch {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) starts_the_part: bool,
    pub(crate) ends_the_part: bool,
    pub(crate) part: OwnBytesSearch,
}

pub(crate) fn stretches_of(windows: &[ObjectWindow], part: OwnBytesSearch) -> Vec<CarriedStretch> {
    let mut stretches: Vec<CarriedStretch> = Vec::new();
    for window in windows.iter().filter(|window| window.length > 0) {
        let start = window.offset;
        let end = window.offset.saturating_add(window.length);
        match stretches.last_mut() {
            Some(last) if last.end == start => last.end = end,
            Some(_) | None => stretches.push(CarriedStretch {
                start,
                end,
                starts_the_part: stretches.is_empty() && windows.first() == Some(window),
                ends_the_part: false,
                part,
            }),
        }
    }
    let ends_where_the_part_ends = windows
        .iter()
        .rev()
        .find(|window| window.length > 0)
        .zip(windows.last())
        .is_some_and(|(last_held, last)| last_held == last);
    if let Some(last) = stretches.last_mut() {
        last.ends_the_part = ends_where_the_part_ends;
    }
    stretches
}

#[derive(Debug, Default)]
pub(crate) struct BytesPartsCarry {
    stretches: Vec<CarriedStretch>,
    sorted: bool,
    rooms: Vec<ChargedRoom>,
}

impl BytesPartsCarry {
    pub(crate) fn add(&mut self, stretches: Vec<CarriedStretch>, room: ChargedRoom) {
        self.stretches.extend(stretches);
        self.sorted = false;
        self.rooms.push(room);
    }

    pub(crate) fn holding_whole(&mut self, start: u64, end: u64) -> Option<CarriedStretch> {
        if !self.sorted {
            self.stretches.sort_unstable_by_key(|stretch| stretch.start);
            self.sorted = true;
        }
        let after = self.stretches.partition_point(|held| held.start <= start);
        let candidate = self.stretches.get(after.checked_sub(1)?)?;
        (end <= candidate.end).then_some(*candidate)
    }
}

#[cfg(test)]
mod tests {
    use debar_formats::ProducedBytesHeld;

    use super::*;

    const PART: OwnBytesSearch = OwnBytesSearch {
        searched_as: ObjectKind::BinaryData,
        archives: Some(ArchivesSought::AtEveryOffset),
    };

    fn windows(spans: &[(u64, u64)]) -> Vec<ObjectWindow> {
        spans
            .iter()
            .map(|&(offset, length)| ObjectWindow { offset, length })
            .collect()
    }

    fn carrying(parts: &[&[(u64, u64)]]) -> BytesPartsCarry {
        let held = ProducedBytesHeld::default();
        let mut carried = BytesPartsCarry::default();
        for spans in parts {
            carried.add(
                stretches_of(&windows(spans), PART),
                ChargedRoom::charged_to(&held, 0),
            );
        }
        carried
    }

    #[test]
    fn a_span_is_held_only_when_one_stretch_of_one_part_holds_all_of_it() {
        let mut carried = carrying(&[&[(100, 10)], &[(10, 5)], &[(15, 5)], &[(200, 0)]]);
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
    fn touching_windows_of_one_part_join_and_its_first_and_last_mark_its_ends() {
        let stretches = stretches_of(&windows(&[(0, 10), (10, 10), (40, 10), (50, 5)]), PART);
        assert_eq!(
            stretches
                .iter()
                .map(|stretch| (
                    stretch.start,
                    stretch.end,
                    stretch.starts_the_part,
                    stretch.ends_the_part
                ))
                .collect::<Vec<_>>(),
            [(0, 20, true, false), (40, 55, false, true)]
        );
    }
}
