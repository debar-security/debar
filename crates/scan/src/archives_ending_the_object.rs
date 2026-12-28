use std::cell::{Cell, RefCell};

use debar_formats::{
    EncodedDataInAText, EncodedText, ExtentFound, GrowingRoom, Limit, ModuleError, Object,
    StoreError,
};
use debar_image::{Image, ObjectKind, OffsetAction};
use debar_matching::AdmitsBeyondTheReference;
use debar_platform::input::InputError;

use crate::format_modules::FormatModules;
use crate::report::ScanFailure;
use crate::scan::{KINDS_OF_PLAIN_TEXT, extra_content_left_out_by, kind_described};

const ROOM_FOR_A_PLACE: u64 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MarkLeftUnopened {
    pub(crate) kind: ObjectKind,
    pub(crate) at: Option<u64>,
}

struct PlacesFound {
    at: Vec<u64>,
    room: GrowingRoom,
}

#[derive(Default)]
pub(crate) struct EndingArchiveSearch {
    proved: Cell<bool>,
    cut_short: RefCell<Option<Result<Limit, ScanFailure>>>,
    kinds_left_unopened: RefCell<Vec<ObjectKind>>,
    places_of_uuencoded_data: RefCell<Option<PlacesFound>>,
    a_shell_archive_holds_uuencoded_data: Cell<bool>,
}

impl EndingArchiveSearch {
    pub(crate) fn keeping_each_place_of_uuencoded_data(room: Option<GrowingRoom>) -> Self {
        Self {
            places_of_uuencoded_data: RefCell::new(room.map(|room| PlacesFound {
                at: Vec::new(),
                room,
            })),
            ..Self::default()
        }
    }

    pub(crate) fn left_unproved_by(self) -> Result<Option<Limit>, ScanFailure> {
        let cut_short = self.cut_short.into_inner().transpose()?;
        if self.proved.into_inner() {
            return Ok(None);
        }
        Ok(cut_short)
    }

    pub(crate) const fn a_shell_archive_holds_uuencoded_data(&self) -> bool {
        self.a_shell_archive_holds_uuencoded_data.get()
    }

    pub(crate) fn marks_left_unopened(&self) -> Vec<MarkLeftUnopened> {
        let of_a_kind = self.kinds_left_unopened.take().into_iter();
        let at_a_place = self
            .places_of_uuencoded_data
            .take()
            .map_or_else(Vec::new, |places| places.at);
        of_a_kind
            .map(|kind| MarkLeftUnopened { kind, at: None })
            .chain(at_a_place.into_iter().map(|at| MarkLeftUnopened {
                kind: ObjectKind::UuencodedDataInAText,
                at: Some(at),
            }))
            .collect()
    }

    fn shown_by_its_mark(&self, kind: ObjectKind, at: u64, shown: Result<bool, InputError>) {
        match shown {
            Ok(true) => self.mark_left_unopened(kind, at),
            Ok(false) => {}
            Err(error) => self.cut_short_by(extra_content_left_out_by(ScanFailure::Input(error))),
        }
    }

    fn shown_in_a_shell_archive(&self, shown: Result<bool, InputError>) {
        match shown {
            Ok(shown) => self.a_shell_archive_holds_uuencoded_data.set(shown),
            Err(error) => self.cut_short_by(extra_content_left_out_by(ScanFailure::Input(error))),
        }
    }

    fn mark_left_unopened(&self, kind: ObjectKind, at: u64) {
        if kind == ObjectKind::UuencodedDataInAText
            && let Some(places) = &mut *self.places_of_uuencoded_data.borrow_mut()
            && places.room.grown_by(ROOM_FOR_A_PLACE)
        {
            places.at.push(at);
        } else {
            self.kinds_left_unopened.borrow_mut().push(kind);
        }
    }

    fn is_named(&self, kind: ObjectKind) -> bool {
        self.kinds_left_unopened.borrow().contains(&kind)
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

pub(crate) fn admitting_only_archives_ending<'a, 'm: 'a>(
    image: &'a Image<'m>,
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

#[derive(Clone, Copy)]
pub(crate) enum MarkNaming {
    EncodedData(EncodedText),
    AVolume,
}

pub(crate) const MARKS_NAMING_WHAT_IS_LEFT_UNOPENED: [(ObjectKind, MarkNaming); 4] = [
    (
        ObjectKind::UuencodedDataInAText,
        MarkNaming::EncodedData(EncodedText::Uuencoded),
    ),
    (
        ObjectKind::BinHexDataInAText,
        MarkNaming::EncodedData(EncodedText::BinHex),
    ),
    (
        ObjectKind::EncodedScriptInAText,
        MarkNaming::EncodedData(EncodedText::Script),
    ),
    (ObjectKind::BtrfsVolume, MarkNaming::AVolume),
];

impl MarkNaming {
    fn of(kind: ObjectKind) -> Option<Self> {
        MARKS_NAMING_WHAT_IS_LEFT_UNOPENED
            .iter()
            .find(|(named, _)| *named == kind)
            .map(|(_, mark)| *mark)
    }
}

pub(crate) fn holds_encoded_data(kind: ObjectKind) -> bool {
    kind == ObjectKind::Uuencoded || KINDS_OF_PLAIN_TEXT.contains(&kind)
}

pub(crate) struct MarksNamedIn<'o> {
    may_be_a_volume: bool,
    text: Option<EncodedDataInAText<'o>>,
    shell_archive: Option<EncodedDataInAText<'o>>,
}

impl<'o> MarksNamedIn<'o> {
    pub(crate) fn an_object(kind: ObjectKind, text: Option<Object<'o>>) -> Self {
        Self {
            may_be_a_volume: matches!(kind, ObjectKind::BinaryData | ObjectKind::MasterBootRecord),
            text: text.map(EncodedDataInAText::new),
            shell_archive: None,
        }
    }

    pub(crate) fn that_may_be_a_shell_archive(self, text: Option<Object<'o>>) -> Self {
        Self {
            shell_archive: text.map(|text| EncodedDataInAText::new(text).in_a_shell_archive_too()),
            ..self
        }
    }

    fn shows_data_of_a_shell_archive(&mut self, at: u64) -> Result<bool, InputError> {
        self.shell_archive
            .as_mut()
            .map_or(Ok(false), |text| text.starts_at(EncodedText::Uuencoded, at))
    }

    fn shows(&mut self, mark: MarkNaming, at: u64) -> Result<bool, InputError> {
        match (mark, &mut self.text) {
            (MarkNaming::EncodedData(encoded), Some(text)) => text.starts_at(encoded, at),
            (MarkNaming::EncodedData(_), None) => Ok(false),
            (MarkNaming::AVolume, _) => Ok(self.may_be_a_volume),
        }
    }
}

pub(crate) fn admitting_only_kinds_acting_in<'a, 'm: 'a>(
    image: &'a Image<'m>,
    host_kind: ObjectKind,
    mut named_in_the_object: MarksNamedIn<'a>,
    search: &'a EndingArchiveSearch,
) -> Box<AdmitsBeyondTheReference<'a>> {
    Box::new(move |kind, offset| {
        if search.failed() {
            return false;
        }
        if let Some(mark) = MarkNaming::of(kind) {
            if !search.is_named(kind) {
                search.shown_by_its_mark(kind, offset, named_in_the_object.shows(mark, offset));
                if kind == ObjectKind::UuencodedDataInAText
                    && !search.is_named(kind)
                    && !search.a_shell_archive_holds_uuencoded_data()
                {
                    search.shown_in_a_shell_archive(
                        named_in_the_object.shows_data_of_a_shell_archive(offset),
                    );
                }
            }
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
