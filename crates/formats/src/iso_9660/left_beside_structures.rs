use std::cmp::Reverse;
use std::ops::Range;

use debar_platform::input::{InputError, ObjectBytes as _};

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::iso_9660::structures_used::{LONGEST_LEFT_IN_A_STRUCTURE, are_zeros, written_in};
use crate::iso_9660::volume::{BYTES_OF_A_BLOCK_AS_LONG_AS_A_SECTOR, SECTOR_DATA_BYTES, Volume};
use crate::object::Object;
use crate::strided_bytes::Strided;
use crate::udf::extents::is_one_byte_repeated;

const UNITS_TO_JOIN_A_STRETCH: u64 = 24;
const UNITS_TO_READ_BETWEEN_TWO: u64 = 12;
const UNITS_TO_PLACE_A_STRETCH: u64 = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SectorsRead {
    starts_at: u32,
    sector_bytes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stretch {
    address: u64,
    sectors: SectorsRead,
    length: u32,
    repeats: Option<u8>,
    is_handed_on: bool,
}

pub struct LeftBesideStructures {
    stretches: ChargedList<Stretch>,
    had_room: bool,
    some_are_new: bool,
}

impl Stretch {
    fn end(&self) -> u64 {
        self.address.saturating_add(u64::from(self.length))
    }

    fn volume(&self, object: &Object<'_>) -> Volume {
        Volume {
            starts_at: u64::from(self.sectors.starts_at),
            sectors_before_the_object: 0,
            sector_bytes: u64::from(self.sectors.sector_bytes),
            block_bytes: BYTES_OF_A_BLOCK_AS_LONG_AS_A_SECTOR,
            object_length: object.length(),
        }
    }

    fn in_the_object(&self, object: &Object<'_>) -> Range<u64> {
        let volume = self.volume(object);
        let last = self.end().saturating_sub(1);
        volume.place_of(self.address)..volume.place_of(last).saturating_add(1)
    }

    fn is_content_nobody_took(&self) -> bool {
        !self.is_handed_on
            && self.repeats.is_none()
            && usize::try_from(self.length).is_ok_and(|length| length > LONGEST_LEFT_IN_A_STRUCTURE)
    }

    fn joined_with(self, next: Self) -> Self {
        let end = self.end().max(next.end());
        let whole = Self {
            length: u32::try_from(end.saturating_sub(self.address)).unwrap_or(u32::MAX),
            ..self
        };
        let holds_all = |one: &Self| one.address == whole.address && one.end() == end;
        Self {
            is_handed_on: [self, next]
                .iter()
                .any(|one| one.is_handed_on && holds_all(one)),
            repeats: self
                .repeats
                .filter(|byte| next.repeats == Some(*byte) && next.address <= self.end()),
            ..whole
        }
    }
}

impl LeftBesideStructures {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            stretches: ChargedList::within(memory),
            had_room: true,
            some_are_new: false,
        }
    }

    pub fn note(&mut self, bytes: &[u8], address: u64, volume: &Volume, is_handed_on: bool) {
        let written_at = written_in(bytes);
        let from = written_at.start;
        let written = bytes.get(written_at).unwrap_or_default();
        if written.is_empty() {
            return;
        }
        let sectors_before = volume
            .starts_at
            .checked_div(volume.sector_bytes)
            .unwrap_or(0);
        let into_a_sector = volume
            .starts_at
            .checked_rem(volume.sector_bytes)
            .unwrap_or(0);
        let whole_object_is_data = volume.sector_bytes == SECTOR_DATA_BYTES;
        let (starts_at, ahead) = if whole_object_is_data {
            (0, volume.starts_at)
        } else {
            (
                into_a_sector,
                sectors_before.saturating_mul(SECTOR_DATA_BYTES),
            )
        };
        let as_u32 = |value: u64| u32::try_from(value).unwrap_or(u32::MAX);
        let before_the_object = volume
            .sectors_before_the_object
            .saturating_mul(SECTOR_DATA_BYTES);
        let stretch = Stretch {
            address: address
                .saturating_add(ahead)
                .saturating_sub(before_the_object)
                .saturating_add(u64::try_from(from).unwrap_or(u64::MAX)),
            sectors: SectorsRead {
                starts_at: as_u32(starts_at),
                sector_bytes: as_u32(volume.sector_bytes),
            },
            length: u32::try_from(written.len()).unwrap_or(u32::MAX),
            repeats: written
                .first()
                .copied()
                .filter(|_| is_one_byte_repeated(written)),
            is_handed_on,
        };
        self.had_room &= self.stretches.pushed(stretch);
        self.some_are_new = true;
    }

    pub const fn had_room(&self) -> bool {
        self.had_room
    }

    pub fn join_neighbours(
        &mut self,
        object: &Object<'_>,
        hand_on: &mut dyn FnMut(Strided),
    ) -> Result<(), InputError> {
        if !std::mem::take(&mut self.some_are_new) {
            return Ok(());
        }
        let count = u64::try_from(self.stretches.len()).unwrap_or(u64::MAX);
        object
            .work()
            .charge_within_the_budget(count.saturating_mul(UNITS_TO_JOIN_A_STRETCH))?;
        self.stretches
            .sort_by_key(|stretch| (stretch.sectors, stretch.address));
        let stretches = self.stretches.as_mut_slice();
        let mut kept = 0usize;
        let mut last: Option<Stretch> = None;
        for at in 0..stretches.len() {
            let Some(next) = stretches.get(at).copied() else {
                break;
            };
            let before = match last {
                Some(before) if nothing_separates(&before, &next, object)? => {
                    last = Some(before.joined_with(next));
                    continue;
                }
                before => before,
            };
            last = Some(next);
            if let Some(whole) = before {
                keep(whole, stretches, &mut kept, object, hand_on);
            }
        }
        if let Some(whole) = last {
            keep(whole, stretches, &mut kept, object, hand_on);
        }
        let every = self.stretches.len();
        self.stretches.remove_range(kept, every);
        Ok(())
    }

    pub fn content_lies_across_two_layouts(
        &mut self,
        object: &Object<'_>,
    ) -> Result<bool, InputError> {
        let stretches = self.stretches.as_slice();
        let layouts_are_one = stretches
            .iter()
            .zip(stretches.iter().skip(1))
            .all(|(one, next)| one.sectors == next.sectors);
        if layouts_are_one {
            return Ok(false);
        }
        let count = u64::try_from(self.stretches.len()).unwrap_or(u64::MAX);
        object
            .work()
            .charge_within_the_budget(count.saturating_mul(UNITS_TO_PLACE_A_STRETCH))?;
        self.some_are_new = true;
        self.stretches.sort_by_key(|stretch| {
            let place = stretch.in_the_object(object);
            (place.start, Reverse(place.end), !stretch.is_handed_on)
        });
        let mut before: Option<StretchesTogether> = None;
        for stretch in self.stretches.as_slice() {
            let next = StretchesTogether::of(stretch, object);
            let together = match before {
                Some(before) if before.reaches(&next) => before.and(&next),
                _ => next,
            };
            if together.are_content_across_two_layouts() {
                return Ok(true);
            }
            before = Some(together);
        }
        Ok(false)
    }
}

#[derive(Debug, Clone)]
struct StretchesTogether {
    lie_in: Range<u64>,
    sectors: SectorsRead,
    are_in_two_layouts: bool,
    scanned_to: u64,
    some_was_not_scanned: bool,
    repeats: Option<u8>,
}

impl StretchesTogether {
    fn of(stretch: &Stretch, object: &Object<'_>) -> Self {
        let lie_in = stretch.in_the_object(object);
        let is_unbroken = lie_in.end.saturating_sub(lie_in.start) == u64::from(stretch.length);
        Self {
            scanned_to: if stretch.is_handed_on && is_unbroken {
                lie_in.end
            } else {
                lie_in.start
            },
            some_was_not_scanned: !stretch.is_handed_on,
            sectors: stretch.sectors,
            are_in_two_layouts: false,
            repeats: stretch.repeats,
            lie_in,
        }
    }

    fn reaches(&self, next: &Self) -> bool {
        let frame = u64::from(self.sectors.sector_bytes.max(next.sectors.sector_bytes))
            .saturating_sub(SECTOR_DATA_BYTES);
        let farthest = u64::try_from(LONGEST_LEFT_IN_A_STRUCTURE)
            .unwrap_or(u64::MAX)
            .saturating_add(frame);
        next.lie_in.start.saturating_sub(self.lie_in.end) <= farthest
    }

    fn and(self, next: &Self) -> Self {
        if next.lie_in.end <= self.scanned_to {
            return self;
        }
        Self {
            lie_in: self.lie_in.start..self.lie_in.end.max(next.lie_in.end),
            sectors: next.sectors,
            are_in_two_layouts: self.are_in_two_layouts || self.sectors != next.sectors,
            scanned_to: self.scanned_to.max(next.scanned_to),
            some_was_not_scanned: self.some_was_not_scanned || next.some_was_not_scanned,
            repeats: self.repeats.filter(|byte| next.repeats == Some(*byte)),
        }
    }

    fn are_content_across_two_layouts(&self) -> bool {
        let length = self.lie_in.end.saturating_sub(self.lie_in.start);
        self.are_in_two_layouts
            && self.some_was_not_scanned
            && self.repeats.is_none()
            && usize::try_from(length).is_ok_and(|length| length > LONGEST_LEFT_IN_A_STRUCTURE)
    }
}

fn keep(
    mut whole: Stretch,
    stretches: &mut [Stretch],
    kept: &mut usize,
    object: &Object<'_>,
    hand_on: &mut dyn FnMut(Strided),
) {
    if whole.is_content_nobody_took() {
        whole.is_handed_on = true;
        hand_on(
            whole
                .volume(object)
                .run_from(whole.address, u64::from(whole.length)),
        );
    }
    if let Some(place) = stretches.get_mut(*kept) {
        *place = whole;
        *kept = kept.saturating_add(1);
    }
}

fn nothing_separates(
    before: &Stretch,
    next: &Stretch,
    object: &Object<'_>,
) -> Result<bool, InputError> {
    if before.sectors != next.sectors {
        return Ok(false);
    }
    let between = next.address.saturating_sub(before.end());
    let mut stored = [0u8; LONGEST_LEFT_IN_A_STRUCTURE];
    let Some(stored) = usize::try_from(between)
        .ok()
        .and_then(|between| stored.get_mut(..between))
    else {
        return Ok(false);
    };
    if stored.is_empty() {
        return Ok(true);
    }
    object
        .work()
        .charge_within_the_budget(UNITS_TO_READ_BETWEEN_TWO)?;
    let is_there = before
        .volume(object)
        .read_at_the_address(before.end(), stored, object)?;
    Ok(is_there && are_zeros(stored))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    const RAW_SECTOR_BYTES: u64 = 2_352;

    fn a_volume(starts_at: u64, sector_bytes: u64) -> Volume {
        Volume {
            starts_at,
            sectors_before_the_object: 0,
            sector_bytes,
            block_bytes: 2_048,
            object_length: 20_000,
        }
    }

    fn handed_on_after(
        notes: &[(u64, &[u8], &Volume, bool)],
        object: &Object<'_>,
    ) -> Vec<Vec<(u64, u64)>> {
        let mut left = LeftBesideStructures::within(&BoundedMemory::bounded_by(None));
        for (address, bytes, volume, is_handed_on) in notes {
            left.note(bytes, *address, volume, *is_handed_on);
        }
        let mut handed_on = Vec::new();
        for _ in 0..2 {
            left.join_neighbours(object, &mut |run| {
                let mut windows = Vec::new();
                run.each_window(&mut |window| {
                    windows.push((window.offset, window.length));
                    true
                });
                handed_on.push(windows);
            })
            .unwrap();
        }
        handed_on
    }

    fn an_object(separator: Option<u64>) -> Object<'static> {
        let mut bytes = vec![0u8; 20_000];
        if let Some(at) = separator {
            bytes[usize::try_from(at).unwrap()] = 1;
        }
        Object::held(bytes, WorkMeter::unlimited())
    }

    #[test]
    fn short_stretches_side_by_side_are_one_whoever_left_them_and_in_whatever_order() {
        let stored: Vec<u8> = (1..=60).collect();
        let (whole, inside) = (a_volume(0, 2_048), a_volume(1_000, 2_048));

        let handed_on = handed_on_after(
            &[
                (4_060, &stored, &whole, false),
                (3_000, &stored, &inside, false),
            ],
            &an_object(None),
        );

        assert_eq!(handed_on, [[(4_000, 120)]]);
    }

    #[test]
    fn only_zeros_no_longer_than_a_structure_leaves_join_two_stretches() {
        let stored: Vec<u8> = (1..=60).collect();
        let volume = a_volume(0, 2_048);
        let apart = |between: u64, separator: Option<u64>| {
            let notes = [
                (4_000, stored.as_slice(), &volume, false),
                (4_060 + between, stored.as_slice(), &volume, false),
            ];
            handed_on_after(&notes, &an_object(separator))
        };

        assert_eq!(apart(72, None), [[(4_000, 192)]]);
        assert_eq!(apart(72, Some(4_100)).len(), 0);
        assert_eq!(apart(73, None).len(), 0);
    }

    #[test]
    fn stretches_go_on_over_the_border_of_two_raw_sectors() {
        let stored: Vec<u8> = (1..=60).collect();
        let volume = a_volume(RAW_SECTOR_BYTES + 16, RAW_SECTOR_BYTES);

        let handed_on = handed_on_after(
            &[
                (1_988, &stored, &volume, false),
                (2_048, &stored, &volume, false),
            ],
            &an_object(None),
        );

        assert_eq!(
            handed_on,
            [[(2_368 + 1_988, 60 + (RAW_SECTOR_BYTES - 2_048) + 60)]]
        );
    }

    #[test]
    fn what_was_handed_on_is_handed_on_again_only_with_a_neighbour() {
        let long: Vec<u8> = (1..=100).collect();
        let volume = a_volume(0, 2_048);
        let alone = [(4_000, long.as_slice(), &volume, true)];
        let within = [alone[0], (4_010, &long[10..20], &volume, false)];
        let with_a_neighbour = [alone[0], (4_100, &long[..5], &volume, false)];

        assert_eq!(handed_on_after(&alone, &an_object(None)).len(), 0);
        assert_eq!(handed_on_after(&within, &an_object(None)).len(), 0);
        assert_eq!(
            handed_on_after(&with_a_neighbour, &an_object(None)),
            [[(4_000, 105)]]
        );
    }

    #[test]
    fn one_byte_repeated_is_no_content_and_two_are() {
        let volume = a_volume(0, 2_048);
        let of = |byte: u8| [byte; 60];
        let side_by_side = |second: u8| {
            let (first, second) = (of(b' '), of(second));
            let notes = [
                (4_000, first.as_slice(), &volume, false),
                (4_060, second.as_slice(), &volume, false),
            ];
            handed_on_after(&notes, &an_object(None)).len()
        };

        assert_eq!(side_by_side(b' '), 0);
        assert_eq!(side_by_side(b'.'), 1);
    }

    #[test]
    fn each_stretch_noted_is_charged_when_neighbours_are_joined() {
        let object = an_object(None);
        let mut left = LeftBesideStructures::within(&BoundedMemory::bounded_by(None));
        for nth in 0..10 {
            left.note(b"left", 1_000 * nth, &a_volume(0, 2_048), false);
        }

        left.join_neighbours(&object, &mut |_| {}).unwrap();
        let spent = object.work().spent();
        left.join_neighbours(&object, &mut |_| {}).unwrap();

        assert!(spent >= 10 * 24, "{spent}");
        assert_eq!(object.work().spent(), spent);
    }

    #[test]
    fn content_across_two_layouts_is_told_unless_one_reader_handed_on_all_of_it() {
        let long: Vec<u8> = (1..=100).collect();
        let (plain, raw) = (a_volume(0, 2_048), a_volume(16, RAW_SECTOR_BYTES));
        let raw_beside = 4_060 - RAW_SECTOR_BYTES - 16 + 2_048;
        let told = |notes: &[(u64, &[u8], &Volume, bool)]| {
            let object = an_object(None);
            let mut left = LeftBesideStructures::within(&BoundedMemory::bounded_by(None));
            for (address, bytes, volume, is_handed_on) in notes {
                left.note(bytes, *address, volume, *is_handed_on);
            }
            left.join_neighbours(&object, &mut |_| {}).unwrap();
            let is_told = left.content_lies_across_two_layouts(&object).unwrap();
            (is_told, object.work().spent())
        };
        let short = (4_000, &long[..60], &plain, false);
        let earlier = (3_960, &long[..60], &plain, false);

        let (is_told, spent) = told(&[short, (raw_beside, &long[60..], &raw, false)]);
        assert!(is_told);
        assert!(spent >= 2 * 48);
        for (case, notes) in [
            (
                "one layout",
                vec![short, (4_200, &long[..60], &plain, false)],
            ),
            (
                "far away",
                vec![earlier, (raw_beside + 337, &long[..10], &raw, false)],
            ),
            (
                "the same bytes",
                vec![short, (raw_beside - 60, &long[..60], &raw, false)],
            ),
            (
                "one byte repeated",
                vec![
                    (4_000, &[b' '; 60][..], &plain, false),
                    (raw_beside, &[b' '; 60][..], &raw, false),
                ],
            ),
            (
                "inside what was handed on",
                vec![
                    (4_000, &long[..], &plain, true),
                    (raw_beside, &long[60..], &raw, false),
                ],
            ),
            (
                "both handed on",
                vec![
                    (4_000, &long[..], &plain, true),
                    (raw_beside, &long[..], &raw, true),
                ],
            ),
        ] {
            assert!(!told(&notes).0, "{case}");
        }
        for (case, notes) in [
            (
                "across a frame",
                vec![earlier, (raw_beside + 336, &long[..10], &raw, false)],
            ),
            (
                "beside what was handed on",
                vec![
                    (4_000, &long[..], &plain, true),
                    (raw_beside + 40, &long[..5], &raw, false),
                ],
            ),
        ] {
            assert!(told(&notes).0, "{case}");
        }
    }

    #[test]
    fn it_is_told_when_there_was_no_room_to_note_a_stretch() {
        let mut left = LeftBesideStructures::within(&BoundedMemory::bounded_by(Some(50)));
        assert!(left.had_room());

        left.note(b"left", 0, &a_volume(0, 2_048), false);

        assert!(!left.had_room());
    }
}
