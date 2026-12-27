use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::mail::open_sections::OpenSection;

const BYTES_HELD_FOR_THE_FIRST_BOUNDARY: usize = 32 * size_of::<Vec<u8>>();
const BYTES_HELD_FOR_A_SECTION: usize =
    2 * size_of::<OpenSection>() + BYTES_HELD_FOR_THE_FIRST_BOUNDARY;
const BYTES_HELD_BESIDE_A_BOUNDARY: usize = 12 * size_of::<Vec<u8>>();
const BYTES_HELD_FOR_A_NUMBER_OF_DASHES: u64 = 64;
const COPIES_HELD_OF_A_BOUNDARY: usize = 3;
const BOUNDARIES_ALL_COMPARED: usize = 4;
const WORK_OF_A_COMPARISON_IN_BYTES: usize = 6;
const BYTES_COMPARED_FOR_ONE: usize = 8;

type Place = usize;

#[derive(Debug)]
pub struct Boundaries {
    stated: Vec<Vec<u8>>,
    in_lower_case: BTreeMap<Vec<u8>, Place>,
    written_in_another_case: BTreeMap<Vec<u8>, Place>,
    after_their_dashes: BTreeMap<(Vec<u8>, usize), Place>,
    as_the_header_writes_them: BTreeSet<Vec<u8>>,
    dashes_they_may_be_cut_to: BTreeSet<usize>,
    room: GrowingRoom,
    any_did_not_fit: bool,
    work_in_bytes: Cell<usize>,
}

impl Boundaries {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            stated: Vec::new(),
            in_lower_case: BTreeMap::new(),
            written_in_another_case: BTreeMap::new(),
            after_their_dashes: BTreeMap::new(),
            as_the_header_writes_them: BTreeSet::new(),
            dashes_they_may_be_cut_to: BTreeSet::new(),
            room: memory.growing_room(),
            any_did_not_fit: false,
            work_in_bytes: Cell::new(0),
        }
    }

    #[cfg(test)]
    pub fn all(&self) -> &[Vec<u8>] {
        &self.stated
    }

    pub const fn is_empty(&self) -> bool {
        self.stated.is_empty()
    }

    pub fn hold_an_empty_one(&self) -> bool {
        self.stated.iter().any(Vec::is_empty)
    }

    pub fn none_can_delimit_parts(&self) -> bool {
        self.stated
            .iter()
            .all(|boundary| boundary.iter().all(|byte| *byte == b'-'))
    }

    pub const fn any_did_not_fit(&self) -> bool {
        self.any_did_not_fit
    }

    pub fn get(&self, place: Place) -> &[u8] {
        self.stated.get(place).map_or(&[], Vec::as_slice)
    }

    pub fn take_work_in_bytes(&self) -> usize {
        self.work_in_bytes.take()
    }

    fn looks_up(&self, text: &[u8]) {
        let steps = usize::try_from(self.stated.len().checked_ilog2().unwrap_or(0)).unwrap_or(0);
        self.compares(steps.saturating_add(2), text.len());
    }

    pub fn compares(&self, comparisons: usize, length: usize) {
        let each =
            WORK_OF_A_COMPARISON_IN_BYTES.saturating_add(length.div_euclid(BYTES_COMPARED_FOR_ONE));
        self.work_in_bytes.set(
            self.work_in_bytes
                .get()
                .saturating_add(comparisons.saturating_mul(each)),
        );
    }

    pub fn add(&mut self, boundary: Vec<u8>) {
        if self.any_did_not_fit {
            return;
        }
        let lower = boundary.to_ascii_lowercase();
        self.looks_up(&lower);
        let known = self.in_lower_case.get(&lower).copied();
        if known.is_some_and(|known| self.get(known) == boundary)
            || self.written_in_another_case.contains_key(&boundary)
        {
            return;
        }
        let for_the_section = if self.stated.is_empty() {
            BYTES_HELD_FOR_A_SECTION
        } else {
            0
        };
        let bytes = boundary
            .capacity()
            .saturating_mul(COPIES_HELD_OF_A_BOUNDARY)
            .saturating_add(BYTES_HELD_BESIDE_A_BOUNDARY)
            .saturating_add(for_the_section);
        if !self.room.grown_by(u64::try_from(bytes).unwrap_or(u64::MAX)) {
            self.any_did_not_fit = true;
            return;
        }
        let place = self.stated.len();
        let dashes = dashes_at_the_start_of(&lower);
        if dashes > 0 {
            let after = lower.get(dashes..).unwrap_or_default().to_vec();
            self.after_their_dashes.insert((after, dashes), place);
        }
        if let Some(known) = known {
            self.written_in_another_case
                .insert(self.get(known).to_vec(), known);
        }
        self.in_lower_case.insert(lower, place);
        self.stated.push(boundary);
    }

    pub fn add_as_the_header_writes_it(&mut self, written: &[u8]) {
        let from_what_is_seen = written
            .iter()
            .position(u8::is_ascii_graphic)
            .and_then(|first| written.get(first..))
            .unwrap_or_default();
        let dashes = dashes_at_the_start_of(from_what_is_seen);
        if dashes > 0
            && from_what_is_seen
                .get(dashes)
                .is_some_and(|next| may_end_a_boundary(*next))
            && self.room.grown_by(BYTES_HELD_FOR_A_NUMBER_OF_DASHES)
        {
            self.dashes_they_may_be_cut_to.insert(dashes);
        }
        for start in [from_the_first_letter(written), from_the_first_mark(written)] {
            let without_marks = start
                .iter()
                .any(|byte| is_taken_out_by_readers(*byte))
                .then(|| {
                    let mut without_marks = start.clone();
                    without_marks.retain(|byte| !is_taken_out_by_readers(*byte));
                    without_marks
                });
            self.add_what_may_be_cut(start);
            if let Some(without_marks) = without_marks {
                self.add_what_may_be_cut(without_marks);
            }
        }
    }

    fn add_what_may_be_cut(&mut self, written: Vec<u8>) {
        if self.any_did_not_fit || written.is_empty() {
            return;
        }
        self.looks_up(&written);
        if self.as_the_header_writes_them.contains(&written) {
            return;
        }
        let bytes = written
            .capacity()
            .saturating_add(BYTES_HELD_BESIDE_A_BOUNDARY);
        if !self.room.grown_by(u64::try_from(bytes).unwrap_or(u64::MAX)) {
            self.any_did_not_fit = true;
            return;
        }
        self.as_the_header_writes_them.insert(written);
    }

    pub fn a_reader_may_cut_one_to_dashes(&self, dashes: usize) -> bool {
        self.compares(1, 0);
        self.dashes_they_may_be_cut_to.contains(&dashes)
    }

    pub fn a_reader_may_cut_one_to(&self, CutBoundary(cut): &CutBoundary) -> bool {
        if self.as_the_header_writes_them.is_empty() {
            return false;
        }
        let mut from = cut.clone();
        loop {
            self.looks_up(&from);
            let Some(next) = self
                .as_the_header_writes_them
                .range::<[u8], _>((Bound::Included(from.as_slice()), Bound::Unbounded))
                .next()
            else {
                return false;
            };
            let Some(rest) = next.strip_prefix(cut.as_slice()) else {
                return false;
            };
            let Some(goes_on_with) = rest.first().copied() else {
                return true;
            };
            if may_end_a_boundary(goes_on_with) {
                return true;
            }
            from.truncate(cut.len());
            from.push(goes_on_with.saturating_add(1));
        }
    }

    pub fn that_may_delimit(&self, line: &[u8], cut: bool) -> impl Iterator<Item = Place> {
        let all_are_compared = self.stated.len() <= BOUNDARIES_ALL_COMPARED;
        let every_one = if all_are_compared {
            0..self.stated.len()
        } else {
            0..0
        };
        let looked_up = if all_are_compared {
            Vec::new()
        } else {
            self.looked_up_for(line, cut)
        };
        every_one.chain(looked_up)
    }

    fn looked_up_for(&self, line: &[u8], cut: bool) -> Vec<Place> {
        let lower = line.to_ascii_lowercase();
        let mut found = Vec::new();
        self.written_as(b"", b"", &mut found);
        if let (Some(named), Some(written)) = (lower.strip_prefix(b"--"), line.get(2..)) {
            self.written_as(named, written, &mut found);
            if let (Some(closed), Some(written)) =
                (named.strip_suffix(b"--"), written.strip_suffix(b"--"))
            {
                self.written_as(closed, written, &mut found);
            }
            found.extend(self.longest_that_starts(named));
            if cut {
                self.started_by(named, written, &mut found);
            }
        }
        if lower.first() == Some(&b'-') {
            let after_one = lower.get(1..).unwrap_or_default();
            self.written_as(after_one, line.get(1..).unwrap_or_default(), &mut found);
            let after_two = lower.get(2..).unwrap_or_default();
            let dashes = dashes_at_the_start_of(after_two);
            let after_dashes = after_two.get(dashes..).unwrap_or_default();
            let written = line
                .get(2_usize.saturating_add(dashes)..)
                .unwrap_or_default();
            self.written_as(after_dashes, written, &mut found);
            if dashes > 0 && !self.after_their_dashes.is_empty() {
                self.looks_up(after_dashes);
                let after_dashes = after_dashes.to_vec();
                found.extend(
                    self.after_their_dashes
                        .range((after_dashes.clone(), 0)..=(after_dashes, dashes))
                        .next_back()
                        .map(|(_, place)| *place),
                );
            }
        }
        found
    }

    fn written_as(&self, lower: &[u8], written: &[u8], found: &mut Vec<Place>) {
        self.looks_up(lower);
        found.extend(self.in_lower_case.get(lower).copied());
        if !self.written_in_another_case.is_empty() {
            self.looks_up(written);
            found.extend(self.written_in_another_case.get(written).copied());
        }
    }

    fn longest_that_starts(&self, named: &[u8]) -> Option<Place> {
        let mut start = named;
        loop {
            self.looks_up(start);
            let (last_before, place) = self
                .in_lower_case
                .range::<[u8], _>((Bound::Unbounded, Bound::Included(start)))
                .next_back()?;
            let shared = last_before
                .iter()
                .zip(start)
                .take_while(|(one, other)| one == other)
                .count();
            self.compares(4, shared);
            if shared == last_before.len() {
                return Some(*place);
            }
            start = start.get(..shared)?;
        }
    }

    fn started_by(&self, lower: &[u8], written: &[u8], found: &mut Vec<Place>) {
        for (index, start) in [
            (&self.in_lower_case, lower),
            (&self.written_in_another_case, written),
        ] {
            for (_, place) in index
                .range::<[u8], _>((Bound::Included(start), Bound::Unbounded))
                .take_while(|(boundary, _)| boundary.starts_with(start))
            {
                self.compares(1, start.len());
                found.push(*place);
            }
        }
    }
}

pub struct CutBoundary(Vec<u8>);

impl CutBoundary {
    pub fn named_by(named: &[u8]) -> Option<Self> {
        if named.first().is_none_or(u8::is_ascii_whitespace) {
            return None;
        }
        let cut = from_the_first_letter(named);
        cut.iter().any(|byte| *byte != b'-').then_some(Self(cut))
    }
}

fn from_the_first_letter(text: &[u8]) -> Vec<u8> {
    text.iter()
        .position(u8::is_ascii_alphanumeric)
        .and_then(|first| text.get(first..))
        .map_or_else(|| from_the_first_mark(text), <[u8]>::to_ascii_lowercase)
}

fn from_the_first_mark(text: &[u8]) -> Vec<u8> {
    text.iter()
        .position(|byte| !may_stand_before_a_boundary(*byte))
        .and_then(|first| text.get(first..))
        .unwrap_or_default()
        .to_ascii_lowercase()
}

fn may_stand_before_a_boundary(byte: u8) -> bool {
    !byte.is_ascii_graphic() || b"\"\\'<".contains(&byte)
}

const fn is_taken_out_by_readers(byte: u8) -> bool {
    matches!(byte, b'"' | b'\\')
}

fn may_end_a_boundary(byte: u8) -> bool {
    !byte.is_ascii_graphic() || b"()<>@,;:\\\"/[]?=*'".contains(&byte)
}

fn dashes_at_the_start_of(text: &[u8]) -> usize {
    text.iter().take_while(|byte| **byte == b'-').count()
}
