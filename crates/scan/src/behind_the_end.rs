use std::collections::{BTreeMap, BTreeSet};

use debar_formats::{
    BehindTheBlanks, BoundedMemory, EndsOfAnObject, Object, ObjectWindow, WhereAVolumeIsSought,
    a_program_holds_an_unopened_installer, behind_the_blanks, disk_layouts_of,
    ends_told_by_the_format_of, formats_marked_away_from_the_first_byte,
    is_followed_behind_another, starts_a_compiled_autoit_script, what_stands_behind,
};
use debar_image::{Image, ObjectKind};
use debar_matching::{MatchingBounds, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes as _};

use crate::extra_work::ExtraWork;
use crate::format_modules::FormatModules;
use crate::not_scanned::kind_left_unopened;
use crate::opened_stretches::OpenedInOrder;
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
    pub(crate) work: WorkMeter,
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
        ends_of_the_first: EndsOfAnObject,
        object: &Object<'_>,
        opened: &OpenedInOrder,
        extra_work: &ExtraWork,
    ) -> Result<Vec<ObjectWindow>, ScanFailure> {
        let mut ends = BTreeSet::from_iter(ends_of_the_first(object, self.memory)?);
        let Some(first_end) = ends.iter().copied().find(|end| *end > 0) else {
            return Ok(Vec::new());
        };
        let Some(behind_the_first) = behind_the_blanks(object, first_end)? else {
            return Ok(Vec::new());
        };
        ends.retain(|end| *end >= first_end);
        extra_work.of_a_look(|work| {
            let looking = Recognised {
                image: self.image,
                modules: self.modules,
                matching: self.matching,
                memory: self.memory,
                work,
            };
            looking.behind_each_of(kind, ends.clone(), behind_the_first, object, opened)
        })
    }

    fn behind_each_of(
        &self,
        kind: ObjectKind,
        mut ends: BTreeSet<u64>,
        behind_the_first: BehindTheBlanks,
        object: &Object<'_>,
        opened: &OpenedInOrder,
    ) -> Result<Vec<ObjectWindow>, ScanFailure> {
        let object = &object.clone().metered_by(self.work.clone());
        let mut behind_the_first = Some(behind_the_first);
        let mut asked = BTreeSet::from([kind]);
        let mut known = BTreeMap::new();
        let mut blanks_passed_up_to = 0;
        while let Some(end) = ends.pop_first() {
            if end <= blanks_passed_up_to {
                continue;
            }
            let blanks = match behind_the_first.take() {
                Some(blanks) => blanks,
                None => match behind_the_blanks(object, end)? {
                    Some(blanks) => blanks,
                    None => break,
                },
            };
            blanks_passed_up_to = blanks.first_other_byte_at;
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
                match self.ends_of_one_opened_in_parts(shown, object, window, opened)? {
                    Some(mut told) => ends.append(&mut told),
                    None => {
                        known.insert(window.offset, window);
                    }
                }
            }
        }
        Ok(known.into_values().collect())
    }

    pub(crate) fn a_program_holds_an_unopened_installer(
        &self,
        object: &Object<'_>,
        windows: &[ObjectWindow],
        mut is_answered_for_at: impl FnMut(u64) -> bool,
    ) -> Result<bool, ScanFailure> {
        let object = &object.clone().read_again_and_metered_by(self.work.clone());
        for window in windows {
            let Some(rest) = object.window(window.offset, window.length) else {
                continue;
            };
            if self.kind_of(&rest)?.0 != ObjectKind::WindowsExecutable {
                continue;
            }
            let is_opened_at =
                |starts_at: u64| is_answered_for_at(window.offset.saturating_add(starts_at));
            if a_program_holds_an_unopened_installer(&rest, is_opened_at)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn ends_of_one_opened(
        &self,
        object: &Object<'_>,
        place: ObjectWindow,
        opened_until: u64,
        asked: &mut BTreeSet<ObjectKind>,
    ) -> Result<BTreeSet<u64>, ScanFailure> {
        let Some(rest) = object.window(place.offset, place.length) else {
            return Ok(BTreeSet::new());
        };
        let kind = self.kind_of(&rest)?.0;
        if ends_told_by_the_format_of(kind).is_some() && !is_followed_behind_another(kind) {
            return Ok(BTreeSet::new());
        }
        let mut told = if asked.insert(kind) {
            self.ends_told(kind, &rest, place.offset)?
        } else {
            BTreeSet::new()
        };
        told.retain(|end| *end > place.offset);
        if told.is_empty() && opened_until > place.offset {
            told.insert(opened_until);
        }
        Ok(told)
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
        opened: &OpenedInOrder,
    ) -> Result<Option<BTreeSet<u64>>, ScanFailure> {
        let Shown::AsAKind(kind) = shown else {
            return Ok(None);
        };
        let Some(first_opened_at) = opened.first_start_from(at.offset) else {
            return Ok(None);
        };
        let Some(rest) = object.window(at.offset, at.length) else {
            return Ok(None);
        };
        let ends = self.ends_told(kind, &rest, at.offset)?;
        if ends.first().is_none_or(|end| first_opened_at >= *end) {
            return Ok(None);
        }
        let length = object.length().saturating_sub(first_opened_at);
        let Some(part) = object.window(first_opened_at, length) else {
            return Ok(None);
        };
        if self.kind_of(&part)?.0 != kind {
            return Ok(None);
        }
        if is_followed_behind_another(kind) {
            Ok(Some(ends))
        } else {
            Ok(Some(BTreeSet::new()))
        }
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
            &self.work,
            &|first_bytes| self.modules.kind_in_binary_data(first_bytes),
        )?
        .kind;
        if self.work.ran_out() {
            return Err(ScanFailure::Input(InputError::WorkSpent));
        }
        let is_opened_by_the_one_before_it =
            kind == ObjectKind::AutoIt && !starts_a_compiled_autoit_script(&first_bytes);
        let kind = if is_opened_by_the_one_before_it {
            ObjectKind::BinaryData
        } else {
            kind
        };
        let kind = if kind == ObjectKind::BinaryData {
            self.kind_no_first_bytes_tell(rest)?.unwrap_or(kind)
        } else {
            kind
        };
        Ok((kind, first_bytes))
    }

    fn kind_no_first_bytes_tell(
        &self,
        rest: &Object<'_>,
    ) -> Result<Option<ObjectKind>, ScanFailure> {
        for kind in ObjectKind::all_that_may_start_the_object_they_are_found_in() {
            if self.modules.starts_as(kind, rest)? {
                return Ok(Some(kind));
            }
        }
        Ok(None)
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
        if self.modules.starts_with_a_mark_of_no_kind(&rest)? {
            return Ok(Some(Shown::ByMarksOfItsOwn));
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
