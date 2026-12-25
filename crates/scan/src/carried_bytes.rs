use debar_formats::{ChargedRoom, Object, ObjectWindow};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::peak_memory::{ROOM_A_GROWN_LIST_TAKES, widened};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct EmbeddedObjectFound {
    pub(crate) starts_at: u64,
    pub(crate) scanned_as: ObjectKind,
}

pub(crate) struct LastPart<'o> {
    pub(crate) searched: PartSearched,
    pub(crate) scanned_in_it: ScannedInAPart<'o>,
}

pub(crate) struct PartSearched {
    pub(crate) search: OwnBytesSearch,
    pub(crate) objects_found: Vec<EmbeddedObjectFound>,
}

pub(crate) struct ScannedInAPart<'o> {
    pub(crate) members: Vec<u64>,
    pub(crate) part: Object<'o>,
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

pub(crate) fn where_the_carrier_holds(
    windows: &[ObjectWindow],
    objects_found: &[EmbeddedObjectFound],
    work: &WorkMeter,
) -> Result<Vec<EmbeddedObjectFound>, InputError> {
    let mut window_starts_in_the_part = Vec::with_capacity(windows.len());
    let mut part_offset = 0u64;
    for window in windows {
        work.charge_within_the_budget(1)?;
        window_starts_in_the_part.push(part_offset);
        part_offset = part_offset.saturating_add(window.length);
    }
    let steps_to_find_a_window = u64::from(windows.len().bit_width()).max(1);
    let mut placed = Vec::with_capacity(objects_found.len());
    for found in objects_found {
        work.charge_within_the_budget(steps_to_find_a_window)?;
        let holding = window_starts_in_the_part
            .partition_point(|start| *start <= found.starts_at)
            .checked_sub(1);
        let Some((window, start)) = holding
            .and_then(|index| Some((windows.get(index)?, window_starts_in_the_part.get(index)?)))
        else {
            continue;
        };
        let into = found.starts_at.saturating_sub(*start);
        if into < window.length
            && let Some(starts_at) = window.offset.checked_add(into)
        {
            placed.push(EmbeddedObjectFound {
                starts_at,
                scanned_as: found.scanned_as,
            });
        }
    }
    Ok(placed)
}

#[derive(Debug, Default)]
pub(crate) struct BytesPartsCarry {
    stretches: Vec<CarriedStretch>,
    objects_found: Vec<EmbeddedObjectFound>,
    sorted: bool,
    rooms: Vec<ChargedRoom>,
}

impl BytesPartsCarry {
    pub(crate) fn held_once_added(
        stretches: &[CarriedStretch],
        objects_found: &[EmbeddedObjectFound],
    ) -> u64 {
        widened(size_of_val(stretches))
            .saturating_add(widened(size_of_val(objects_found)))
            .saturating_add(widened(size_of::<ChargedRoom>()))
            .saturating_mul(ROOM_A_GROWN_LIST_TAKES)
    }

    pub(crate) fn add(
        &mut self,
        stretches: Vec<CarriedStretch>,
        objects_found: Vec<EmbeddedObjectFound>,
        room: ChargedRoom,
    ) {
        self.stretches.extend(stretches);
        self.objects_found.extend(objects_found);
        self.sorted = false;
        self.rooms.push(room);
    }

    pub(crate) fn found_by_a_part(&mut self, archive: EmbeddedObjectFound) -> bool {
        self.sort_once();
        self.objects_found.binary_search(&archive).is_ok()
    }

    fn sort_once(&mut self) {
        if !self.sorted {
            self.stretches.sort_unstable_by_key(|stretch| stretch.start);
            self.objects_found.sort_unstable();
            self.sorted = true;
        }
    }

    pub(crate) fn holding_whole(&mut self, start: u64, end: u64) -> Option<CarriedStretch> {
        self.sort_once();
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
                Vec::new(),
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

    #[test]
    fn an_object_a_part_found_is_placed_where_the_carrier_holds_its_start() {
        let found = |starts_at| EmbeddedObjectFound {
            starts_at,
            scanned_as: ObjectKind::Rar,
        };
        let placed = where_the_carrier_holds(
            &windows(&[(100, 10), (300, 0), (500, 10)]),
            &[found(0), found(9), found(10), found(19), found(20)],
            &WorkMeter::unlimited(),
        )
        .unwrap();
        assert_eq!(placed, [found(100), found(109), found(500), found(509)]);

        let mut carried = BytesPartsCarry::default();
        carried.add(
            Vec::new(),
            placed,
            ChargedRoom::charged_to(&ProducedBytesHeld::default(), 0),
        );
        assert!(carried.found_by_a_part(found(500)));
        assert!(!carried.found_by_a_part(found(501)));
        assert!(!carried.found_by_a_part(EmbeddedObjectFound {
            starts_at: 500,
            scanned_as: ObjectKind::Zip,
        }));
    }

    #[test]
    fn placing_what_a_part_found_charges_work_growing_with_its_windows_and_finds_not_their_product()
    {
        let work_to_place = |count: u64| {
            let spans: Vec<(u64, u64)> = (0..count).map(|index| (index * 10, 10)).collect();
            let finds: Vec<EmbeddedObjectFound> = (0..count)
                .map(|index| EmbeddedObjectFound {
                    starts_at: (count - 1) * 10 + index % 10,
                    scanned_as: ObjectKind::Rar,
                })
                .collect();
            let work = WorkMeter::unlimited();
            let placed = where_the_carrier_holds(&windows(&spans), &finds, &work).unwrap();
            assert_eq!(placed.len(), finds.len());
            work.spent()
        };

        let once = work_to_place(2_000);
        let doubled = work_to_place(4_000);

        assert!(doubled < once * 3, "{once} then {doubled}");
    }
}
