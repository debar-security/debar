use debar_formats::{
    Object, ObjectWindow, WhereAVolumeIsSought, disk_layouts_of,
    first_byte_neither_zero_nor_white_space, what_stands_behind,
};
use debar_image::Image;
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
    pub(crate) work: &'a WorkMeter,
}

impl Recognised<'_, '_, '_, '_> {
    pub(crate) fn first_behind_any_of(
        &self,
        ends: &[u64],
        object: &Object<'_>,
        opened: &OpenedStretches,
    ) -> Result<Option<ObjectWindow>, ScanFailure> {
        for end in ends {
            if let Some(window) = self.behind(*end, object, opened)? {
                return Ok(Some(window));
            }
        }
        Ok(None)
    }

    fn behind(
        &self,
        end: u64,
        object: &Object<'_>,
        opened: &OpenedStretches,
    ) -> Result<Option<ObjectWindow>, ScanFailure> {
        let mut behind = what_stands_behind(object, end, NO_BLOCKS)?;
        while let Some(window) = behind {
            let Some(opened_until) = opened.end_of_the_one_opened_at(window.offset) else {
                return self.known_from(object, window);
            };
            if opened_until <= window.offset {
                return Ok(None);
            }
            behind = what_stands_behind(object, opened_until, NO_BLOCKS)?;
        }
        Ok(None)
    }

    fn known_from(
        &self,
        object: &Object<'_>,
        window: ObjectWindow,
    ) -> Result<Option<ObjectWindow>, ScanFailure> {
        if self.is_known_in(object, window)? {
            return Ok(Some(window));
        }
        let behind_white_space = first_byte_neither_zero_nor_white_space(object, window.offset)?
            .filter(|offset| *offset > window.offset)
            .map(|offset| ObjectWindow {
                offset,
                length: window.end().saturating_sub(offset),
            });
        match behind_white_space {
            Some(window) if self.is_known_in(object, window)? => Ok(Some(window)),
            Some(_) | None => Ok(None),
        }
    }

    fn is_known_in(&self, object: &Object<'_>, at: ObjectWindow) -> Result<bool, ScanFailure> {
        let Some(rest) = object.window(at.offset, at.length) else {
            return Ok(false);
        };
        let layouts = disk_layouts_of(&rest, WhereAVolumeIsSought::AtTheStartAlone)?;
        if layouts.volume.is_some() || !layouts.kinds.is_empty() {
            return Ok(true);
        }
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
        Ok(kind_left_unopened(kind).is_some()
            || left_unopened_by_its_own_marks(kind, &first_bytes, &rest)?.is_some())
    }
}
