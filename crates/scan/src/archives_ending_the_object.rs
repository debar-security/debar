use std::cell::{Cell, RefCell};

use debar_formats::{ExtentFound, Limit, ModuleError, Object, StoreError};
use debar_image::{Image, ObjectKind, OffsetAction};
use debar_matching::AdmitsBeyondTheReference;
use debar_platform::input::InputError;

use crate::format_modules::FormatModules;
use crate::report::ScanFailure;
use crate::scan::{extra_content_left_out_by, kind_described};

#[derive(Default)]
pub(crate) struct EndingArchiveSearch {
    proved: Cell<bool>,
    cut_short: RefCell<Option<Result<Limit, ScanFailure>>>,
}

impl EndingArchiveSearch {
    pub(crate) fn left_unproved_by(self) -> Result<Option<Limit>, ScanFailure> {
        let cut_short = self.cut_short.into_inner().transpose()?;
        if self.proved.into_inner() {
            return Ok(None);
        }
        Ok(cut_short)
    }

    fn failed(&self) -> bool {
        matches!(*self.cut_short.borrow(), Some(Err(_)))
    }

    fn cut_short_by(&self, cause: Result<Limit, ScanFailure>) {
        if !self.failed() {
            self.cut_short.replace(Some(cause));
        }
    }

    fn ending_archive_proved(&self, extent: Result<ExtentFound, ModuleError>) -> bool {
        match extent {
            Ok(ExtentFound::ToTheEnd) => {
                self.proved.set(true);
                true
            }
            Ok(
                ExtentFound::EndsBefore { .. }
                | ExtentFound::Unestablished { .. }
                | ExtentFound::OpenedByNoOtherExtractor { .. }
                | ExtentFound::NoArchive,
            )
            | Err(ModuleError::Damaged { .. }) => false,
            Err(ModuleError::Input(error)) => {
                self.cut_short_by(extra_content_left_out_by(ScanFailure::Input(error)));
                false
            }
            Err(ModuleError::Store(StoreError::WorkSpent)) => {
                self.cut_short_by(extra_content_left_out_by(ScanFailure::Input(
                    InputError::WorkSpent,
                )));
                false
            }
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                self.cut_short_by(Ok(limit));
                false
            }
            Err(ModuleError::Store(StoreError::Fault(fault))) => {
                self.cut_short_by(Err(ScanFailure::Store(fault)));
                false
            }
        }
    }
}

pub(crate) fn admitting_only_archives_ending<'a>(
    image: &'a Image<'a>,
    modules: FormatModules<'a>,
    host_kind: ObjectKind,
    object: Object<'a>,
    search: &'a EndingArchiveSearch,
) -> Box<AdmitsBeyondTheReference<'a>> {
    Box::new(move |kind, offset| {
        if search.failed() {
            return false;
        }
        let description = match kind_described(image, kind) {
            Ok(description) => description,
            Err(failure) => {
                search.cut_short_by(Err(failure));
                return false;
            }
        };
        let Some(OffsetAction::Embedded(embedded)) = description.offset_action else {
            return false;
        };
        let before = u64::from(embedded.starts_before_the_match);
        if !description.acts_in(host_kind) || offset <= before {
            return false;
        }
        let Some(from) = object.onward_from(offset.saturating_sub(before)) else {
            return false;
        };
        search.ending_archive_proved(
            modules.extent_found_beyond_the_reference(embedded.scanned_as, &from),
        )
    })
}

pub(crate) fn admitting_only_kinds_acting_in<'a>(
    image: &'a Image<'a>,
    host_kind: ObjectKind,
    search: &'a EndingArchiveSearch,
) -> Box<AdmitsBeyondTheReference<'a>> {
    Box::new(move |kind, _offset| {
        if search.failed() {
            return false;
        }
        match kind_described(image, kind) {
            Ok(description) => description.acts_in(host_kind),
            Err(failure) => {
                search.cut_short_by(Err(failure));
                false
            }
        }
    })
}
