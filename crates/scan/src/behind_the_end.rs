use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use debar_formats::{
    BehindTheBlanks, BoundedMemory, EndsInARow, Object, ObjectWindow, WhereAVolumeIsSought,
    behind_the_blanks, disk_layouts_of, ends_in_a_row_told_by_the_format_of,
    ends_told_by_the_format_of, formats_marked_away_from_the_first_byte,
    starts_a_compiled_autoit_script, what_stands_behind,
};
use debar_image::{Image, ObjectKind};
use debar_matching::{MatchingBounds, WorkMeter};
use debar_platform::input::ObjectBytes as _;

use crate::format_modules::FormatModules;
use crate::not_scanned::kind_left_unopened;
use crate::opened_stretches::OpenedStretches;
use crate::report::ScanFailure;
use crate::scan::left_unopened_by_its_own_marks;
use crate::typing::{TypingError, kind_from_first_bytes_and_structure};

const NO_BLOCKS: u64 = 1;
const MOST_BLANKS_A_FILE_STARTS_WITH: u64 = 100;

pub(crate) struct Recognised<'a, 'i, 'm, 'r> {
    pub(crate) image: &'i Image<'m>,
    pub(crate) modules: FormatModules<'r>,
    pub(crate) matching: &'a MatchingBounds,
    pub(crate) memory: &'a BoundedMemory,
    pub(crate) most_held: u64,
    pub(crate) work: &'a WorkMeter,
}

struct Row {
    from: u64,
    ends: EndsInARow,
    followed: usize,
}

impl Row {
    fn next_followed_up_to(&mut self, most: Option<u64>) -> Option<[u64; 2]> {
        let places = self
            .ends
            .told_at(self.followed)?
            .places()
            .map(|place| self.from.saturating_add(place));
        if most.is_some_and(|most| places.iter().all(|place| *place > most)) {
            return None;
        }
        self.followed = self.followed.saturating_add(1);
        Some(places)
    }
}

pub(crate) struct BehindTheEnds {
    pub(crate) windows: Vec<ObjectWindow>,
    pub(crate) each_end_is_proved: bool,
}

#[derive(Default)]
struct Asked {
    kinds: BTreeSet<ObjectKind>,
    rows: BTreeMap<ObjectKind, Row>,
    proved_up_to: u64,
    one_has_no_proved_end: bool,
}

impl Asked {
    fn next_end_of(&mut self, ends: &mut BTreeSet<u64>) -> Option<u64> {
        for row in self.rows.values_mut() {
            while let Some(places) = row.next_followed_up_to(ends.first().copied()) {
                ends.extend(places);
            }
        }
        ends.pop_first()
    }
}

fn places_behind(
    object: &Object<'_>,
    end: u64,
    blanks: BehindTheBlanks,
) -> Result<Vec<ObjectWindow>, ScanFailure> {
    let behind_every_blank = ObjectWindow {
        offset: blanks.first_other_byte_at,
        length: object.length().saturating_sub(blanks.first_other_byte_at),
    };
    let behind_white_space = blanks
        .last_white_space_ends_at
        .map(|offset| what_stands_behind(object, offset, NO_BLOCKS))
        .transpose()?;
    let mut places = Vec::new();
    for place in [
        Some(behind_every_blank),
        what_stands_behind(object, end, NO_BLOCKS)?,
        behind_white_space.flatten(),
    ]
    .into_iter()
    .flatten()
    {
        if !places.contains(&place) {
            places.push(place);
        }
    }
    Ok(places)
}

fn kinds_marked_in(
    object: &Object<'_>,
    window: ObjectWindow,
) -> Result<BTreeSet<ObjectKind>, ScanFailure> {
    let Some(rest) = object.window(window.offset, window.length) else {
        return Ok(BTreeSet::new());
    };
    let mut marked = BTreeSet::new();
    for (_, kind_shown_in) in formats_marked_away_from_the_first_byte() {
        marked.extend(kind_shown_in(&rest)?);
    }
    Ok(marked)
}

fn starts_among_the_blanks(
    object: &Object<'_>,
    end: u64,
    blanks: BehindTheBlanks,
) -> Result<Vec<ObjectWindow>, ScanFailure> {
    let first_other = blanks.first_other_byte_at;
    let from = |offset| ObjectWindow {
        offset,
        length: object.length().saturating_sub(offset),
    };
    let first = first_other
        .saturating_sub(MOST_BLANKS_A_FILE_STARTS_WITH)
        .max(end);
    if blanks.last_white_space_ends_at.is_none() {
        return Ok(Vec::new());
    }
    let marked_wherever_it_starts = kinds_marked_in(object, from(first_other))?;
    let mut starts = Vec::new();
    for offset in first..first_other {
        let window = from(offset);
        if !kinds_marked_in(object, window)?.is_subset(&marked_wherever_it_starts) {
            starts.push(window);
        }
    }
    Ok(starts)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shown {
    AsAKind(ObjectKind),
    ByMarksOfItsOwn,
}

impl Recognised<'_, '_, '_, '_> {
    pub(crate) fn behind_the_ends_of(
        &self,
        kind: ObjectKind,
        object: &Object<'_>,
        opened: &OpenedStretches,
    ) -> Result<BehindTheEnds, ScanFailure> {
        let mut ends = self.ends_told(kind, object, 0)?;
        let mut asked = Asked::default();
        let mut known = BTreeMap::new();
        let mut blanks_passed_up_to = 0;
        while let Some(end) = asked.next_end_of(&mut ends) {
            if end <= blanks_passed_up_to {
                continue;
            }
            let Some(blanks) = behind_the_blanks(object, end)? else {
                break;
            };
            blanks_passed_up_to = blanks.first_other_byte_at;
            asked.kinds.insert(kind);
            for window in starts_among_the_blanks(object, end, blanks)? {
                match opened.end_of_the_one_opened_at(window.offset) {
                    Some(opened_until) => {
                        ends.append(&mut self.ends_of_one_opened(
                            object,
                            window,
                            opened_until,
                            &mut asked,
                        )?);
                    }
                    None => {
                        known.insert(window.offset, window);
                    }
                }
            }
            let places = places_behind(object, end, blanks)?;
            let opened_there = places.iter().find_map(|place| {
                let opened_until = opened.end_of_the_one_opened_at(place.offset)?;
                Some((*place, opened_until))
            });
            if let Some((place, opened_until)) = opened_there {
                ends.append(&mut self.ends_of_one_opened(
                    object,
                    place,
                    opened_until,
                    &mut asked,
                )?);
                continue;
            }
            for (window, shown) in self.known_among(object, &places)? {
                let mut told =
                    self.ends_of_one_opened_in_parts(shown, object, window, opened, &mut asked)?;
                if told.is_empty() {
                    known.insert(window.offset, window);
                }
                ends.append(&mut told);
            }
        }
        Ok(BehindTheEnds {
            windows: known.into_values().collect(),
            each_end_is_proved: !asked.one_has_no_proved_end,
        })
    }

    fn ends_of_one_opened(
        &self,
        object: &Object<'_>,
        place: ObjectWindow,
        opened_until: u64,
        asked: &mut Asked,
    ) -> Result<BTreeSet<u64>, ScanFailure> {
        let Some(rest) = object.window(place.offset, place.length) else {
            return Ok(BTreeSet::new());
        };
        let kind = self.kind_of(&rest)?.0;
        let mut told = match self.ends_told_in_a_row(kind, &rest, place.offset, asked)? {
            Some(told) => told,
            None if asked.kinds.insert(kind) => self.ends_told(kind, &rest, place.offset)?,
            None => BTreeSet::new(),
        };
        told.retain(|end| *end > place.offset);
        if told.is_empty() && opened_until > place.offset {
            told.insert(opened_until);
        }
        Ok(told)
    }

    fn ends_told_in_a_row(
        &self,
        kind: ObjectKind,
        rest: &Object<'_>,
        starts_at: u64,
        asked: &mut Asked,
    ) -> Result<Option<BTreeSet<u64>>, ScanFailure> {
        let Some(ends_of) = ends_in_a_row_told_by_the_format_of(kind) else {
            return Ok(None);
        };
        let row = match asked.rows.entry(kind) {
            Entry::Occupied(asked_before) => asked_before.into_mut(),
            Entry::Vacant(not_asked) => {
                let Some(ends) = ends_of(rest, self.memory)? else {
                    return Err(ScanFailure::ProducedBeyondRoom {
                        held: rest.length(),
                        room: self.most_held,
                    });
                };
                not_asked.insert(Row {
                    from: starts_at,
                    ends,
                    followed: 0,
                })
            }
        };
        let start = starts_at.saturating_sub(row.from);
        let told: BTreeSet<u64> = row
            .ends
            .of_the_one_starting_at(start)
            .map(|end| row.from.saturating_add(end))
            .collect();
        if row.ends.one_leads_back_to(start) {
            asked.proved_up_to = asked.proved_up_to.max(told.last().copied().unwrap_or(0));
        } else if starts_at >= asked.proved_up_to {
            asked.one_has_no_proved_end = true;
        }
        Ok(Some(told))
    }

    fn ends_told(
        &self,
        kind: ObjectKind,
        object: &Object<'_>,
        starts_at: u64,
    ) -> Result<BTreeSet<u64>, ScanFailure> {
        let Some(ends_of) = ends_told_by_the_format_of(kind) else {
            return Ok(BTreeSet::new());
        };
        Ok(ends_of(object, self.memory)?
            .into_iter()
            .map(|end| starts_at.saturating_add(end))
            .collect())
    }

    fn known_among(
        &self,
        object: &Object<'_>,
        places: &[ObjectWindow],
    ) -> Result<Vec<(ObjectWindow, Shown)>, ScanFailure> {
        let mut known: Vec<(ObjectWindow, Shown)> = Vec::new();
        for place in places.iter().copied() {
            let Some(shown) = self.shown_at(object, place)? else {
                continue;
            };
            let is_the_same_behind_blanks = matches!(shown, Shown::AsAKind(_))
                && known.iter().any(|(_, earlier)| *earlier == shown);
            if !is_the_same_behind_blanks {
                known.push((place, shown));
            }
        }
        Ok(known)
    }

    fn ends_of_one_opened_in_parts(
        &self,
        shown: Shown,
        object: &Object<'_>,
        at: ObjectWindow,
        opened: &OpenedStretches,
        asked: &mut Asked,
    ) -> Result<BTreeSet<u64>, ScanFailure> {
        let Shown::AsAKind(kind) = shown else {
            return Ok(BTreeSet::new());
        };
        let Some(first_opened_at) = opened.first_start_from(at.offset) else {
            return Ok(BTreeSet::new());
        };
        let Some(rest) = object.window(at.offset, at.length) else {
            return Ok(BTreeSet::new());
        };
        let ends = match self.ends_told_in_a_row(kind, &rest, at.offset, asked)? {
            Some(told) => told,
            None => self.ends_told(kind, &rest, at.offset)?,
        };
        if ends.first().is_none_or(|end| first_opened_at >= *end) {
            return Ok(BTreeSet::new());
        }
        let length = object.length().saturating_sub(first_opened_at);
        let Some(part) = object.window(first_opened_at, length) else {
            return Ok(BTreeSet::new());
        };
        if self.kind_of(&part)?.0 != kind {
            return Ok(BTreeSet::new());
        }
        Ok(ends)
    }

    fn kind_of(&self, rest: &Object<'_>) -> Result<(ObjectKind, Vec<u8>), ScanFailure> {
        let rules = self
            .image
            .object_kinds()
            .map_err(TypingError::from)?
            .ok_or(TypingError::NoKinds)?
            .typing_rules();
        let prefix_length = u64::from(rules.prefix_length).min(rest.length());
        let mut first_bytes = vec![0u8; usize::try_from(prefix_length).unwrap_or(0)];
        rest.read_at(0, &mut first_bytes)?;
        let kind = kind_from_first_bytes_and_structure(
            self.image,
            &first_bytes,
            self.matching,
            self.work,
            &|first_bytes| self.modules.kind_in_binary_data(first_bytes),
        )?
        .kind;
        let is_opened_by_the_one_before_it =
            kind == ObjectKind::AutoIt && !starts_a_compiled_autoit_script(&first_bytes);
        let kind = if is_opened_by_the_one_before_it {
            ObjectKind::BinaryData
        } else {
            kind
        };
        Ok((kind, first_bytes))
    }

    fn shown_at(
        &self,
        object: &Object<'_>,
        at: ObjectWindow,
    ) -> Result<Option<Shown>, ScanFailure> {
        let Some(rest) = object.window(at.offset, at.length) else {
            return Ok(None);
        };
        let layouts = disk_layouts_of(&rest, WhereAVolumeIsSought::AtTheStartAlone)?;
        if layouts.volume.is_some() || !layouts.kinds.is_empty() {
            return Ok(Some(Shown::ByMarksOfItsOwn));
        }
        for (_, kind_shown_in) in formats_marked_away_from_the_first_byte() {
            if kind_shown_in(&rest)?.is_some() {
                return Ok(Some(Shown::ByMarksOfItsOwn));
            }
        }
        let (kind, first_bytes) = self.kind_of(&rest)?;
        if kind_left_unopened(kind).is_some() {
            return Ok(Some(Shown::AsAKind(kind)));
        }
        Ok(
            left_unopened_by_its_own_marks(kind, &first_bytes, &rest)?
                .map(|_| Shown::AsAKind(kind)),
        )
    }
}
