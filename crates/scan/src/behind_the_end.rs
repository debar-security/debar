use std::collections::{BTreeMap, BTreeSet};

use debar_formats::{
    BoundedMemory, Object, ObjectWindow, WhereAVolumeIsSought, behind_the_blanks, disk_layouts_of,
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

pub(crate) struct Recognised<'a, 'i, 'm, 'r> {
    pub(crate) image: &'i Image<'m>,
    pub(crate) modules: FormatModules<'r>,
    pub(crate) matching: &'a MatchingBounds,
    pub(crate) memory: &'a BoundedMemory,
    pub(crate) work: &'a WorkMeter,
}

fn places_behind(object: &Object<'_>, end: u64) -> Result<Vec<ObjectWindow>, ScanFailure> {
    if end == 0 {
        return Ok(Vec::new());
    }
    let Some(blanks) = behind_the_blanks(object, end)? else {
        return Ok(Vec::new());
    };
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
    ) -> Result<Vec<ObjectWindow>, ScanFailure> {
        let mut ends = self.ends_told(kind, object, 0)?;
        let mut kinds_asked = BTreeSet::from([kind]);
        let mut known = BTreeMap::new();
        while let Some(end) = ends.pop_first() {
            let places = places_behind(object, end)?;
            let opened_there = places.iter().find_map(|place| {
                let opened_until = opened.end_of_the_one_opened_at(place.offset)?;
                Some((*place, opened_until))
            });
            let Some((place, opened_until)) = opened_there else {
                for (window, shown) in self.known_among(object, &places)? {
                    let mut told =
                        self.ends_of_one_opened_in_parts(shown, object, window, opened)?;
                    if told.is_empty() {
                        known.insert(window.offset, window);
                    }
                    ends.append(&mut told);
                }
                continue;
            };
            let Some(rest) = object.window(place.offset, place.length) else {
                continue;
            };
            let kind = self.kind_of(&rest)?.0;
            let mut told = if kinds_asked.insert(kind) {
                self.ends_told(kind, &rest, place.offset)?
            } else {
                BTreeSet::new()
            };
            told.retain(|end| *end > place.offset);
            if told.is_empty() && opened_until > place.offset {
                told.insert(opened_until);
            }
            ends.append(&mut told);
        }
        Ok(known.into_values().collect())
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
        let ends = self.ends_told(kind, &rest, at.offset)?;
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
