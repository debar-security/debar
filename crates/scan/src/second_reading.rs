use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

use debar_formats::{EncryptedArchives, Limit, ListedPasswords, PasswordsTried, ScannedFor};
use debar_image::{EngineFeature, Image};
use debar_matching::ScanStop;
use debar_platform::input::{InputError, ObjectBytes};

use crate::detection_name::DetectionName;
use crate::format_modules::FormatModules;
use crate::layers::PlaceInTheTree;
use crate::limits_reached::LimitsReached;
use crate::not_scanned::{ContentNotScanned, is_an_encrypted_archive_member};
use crate::report::{
    Completion, LayerId, LimitEvent, MadeOrder, ObjectFact, OmittedContent, Reported, ScanReport,
    Verdict,
};
use crate::scan::{FinishedObject, ObjectObserver, read_once};
use crate::scan_time::ScanTime;
use crate::settings::{ExtraContentLimits, Limits, Matching, NotScannedRecords, ScanSettings};
use crate::sightings::Sighting;

#[derive(Clone, Copy, Default)]
pub(crate) struct OpeningWithPasswords<'s> {
    pub(crate) listed: Option<ListedPasswords<'s>>,
    pub(crate) opened: Option<&'s OpenedByPasswords>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SpentByAReading {
    pub(crate) scanning: u64,
    pub(crate) programs: u64,
    pub(crate) extra_content: u64,
}

pub(crate) struct ReadOnce {
    pub(crate) report: ScanReport,
    pub(crate) detections_made: usize,
    pub(crate) objects_pushed: u64,
    pub(crate) room_left_for_results: Option<u64>,
    pub(crate) spent: SpentByAReading,
}

#[derive(Clone, Copy)]
pub(crate) struct AskedOfAScan<'a, 'm> {
    pub(crate) image: &'a Image<'m>,
    pub(crate) settings: &'a ScanSettings<'a>,
    pub(crate) modules: FormatModules<'a>,
    pub(crate) stop: Option<&'a ScanStop>,
    pub(crate) scanned_for: ScannedFor,
}

pub(crate) fn scan_every_reading(
    image: &Image<'_>,
    object: &dyn ObjectBytes,
    settings: &ScanSettings<'_>,
    modules: FormatModules<'_>,
    stop: Option<&ScanStop>,
    scanned_for: ScannedFor,
    observer: &mut dyn ObjectObserver,
) -> ScanReport {
    let asked = AskedOfAScan {
        image,
        settings,
        modules,
        stop,
        scanned_for,
    };
    let Some(passwords) = image.archive_passwords() else {
        return read_once(asked, object, OpeningWithPasswords::default(), observer).report;
    };
    if encrypted_members_are_left_out(image) {
        return read_once(asked, object, OpeningWithPasswords::default(), observer).report;
    }
    let met = EncryptedArchives::default();
    let first = read_once(
        asked,
        object,
        OpeningWithPasswords {
            listed: Some(ListedPasswords::TriedInAFurtherReading(&met)),
            opened: None,
        },
        observer,
    );
    let leaves_them_out = settings.not_scanned == NotScannedRecords::Dropped
        || first
            .report
            .not_scanned
            .iter()
            .any(is_an_encrypted_archive_member);
    if !met.some_were_met() || !leaves_them_out || is_answered(&first.report, settings.matching) {
        return first.report;
    }
    let Some(limits) = what_the_first_reading_left(&settings.limits, &first) else {
        return first.report;
    };
    let tried = PasswordsTried::each_of(passwords);
    let opened = OpenedByPasswords::beside(first.objects_pushed);
    let second = read_once(
        AskedOfAScan {
            settings: &ScanSettings {
                limits,
                ..*settings
            },
            ..asked
        },
        &ReadAgain(object),
        OpeningWithPasswords {
            listed: Some(ListedPasswords::TriedInThisReading(&tried)),
            opened: Some(&opened),
        },
        &mut ObserverOfWhatWasOpened {
            observer,
            opened: &opened,
        },
    );
    joined(first, second, &opened, tried.archives())
}

fn encrypted_members_are_left_out(image: &Image<'_>) -> bool {
    image
        .engine_features()
        .ok()
        .flatten()
        .is_some_and(|features| !features.contains(EngineFeature::ArchiveEncrypted))
}

const fn is_answered(report: &ScanReport, matching: Matching) -> bool {
    match (&report.completion, report.verdict, matching) {
        (Completion::Incomplete(_), _, _)
        | (_, Verdict::Trusted, _)
        | (_, Verdict::StrongIndicator, Matching::FirstMatch) => true,
        (Completion::Complete | Completion::LimitReached, _, _) => false,
    }
}

fn what_the_first_reading_left(limits: &Limits, first: &ReadOnce) -> Option<Limits> {
    let SpentByAReading {
        scanning,
        programs,
        extra_content,
    } = first.spent;
    let longest_scan = match limits.longest_scan {
        None => None,
        Some(longest) => Some(longest.left_after(scanning)?),
    };
    let nothing = ScanTime::from_milliseconds(0);
    Some(Limits {
        longest_scan,
        longest_program_time: limits
            .longest_program_time
            .map(|longest| longest.left_after(programs).unwrap_or(nothing)),
        extra_content: ExtraContentLimits {
            longest_added_scan: limits
                .extra_content
                .longest_added_scan
                .left_after(extra_content)
                .unwrap_or(nothing),
            ..limits.extra_content
        },
        most_held_for_results: first.room_left_for_results,
        ..*limits
    })
}

struct ReadAgain<'o>(&'o dyn ObjectBytes);

impl ObjectBytes for ReadAgain<'_> {
    fn length(&self) -> u64 {
        self.0.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_again_at(offset, into)
    }

    fn pieces_a_read_crosses(&self, offset: u64, length: u64) -> u64 {
        self.0.pieces_a_read_crosses(offset, length)
    }

    fn bytes_held_to_join_it(&self) -> u64 {
        self.0.bytes_held_to_join_it()
    }

    fn start_over(&self) {
        self.0.start_over();
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        self.0.bytes_in_memory()
    }

    fn as_stated_when_opened(&self) -> Result<(), InputError> {
        self.0.as_stated_when_opened()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OpenedObjects {
    first: u64,
    last: u64,
    before_them: u64,
}

pub(crate) struct OpenedByPasswords {
    pushed_by_the_first_reading: u64,
    being_opened_since: Cell<Option<u64>>,
    opened: RefCell<Vec<OpenedObjects>>,
    waiting: RefCell<VecDeque<Rc<PlaceInTheTree>>>,
}

impl OpenedByPasswords {
    pub(crate) const fn beside(pushed_by_the_first_reading: u64) -> Self {
        Self {
            pushed_by_the_first_reading,
            being_opened_since: Cell::new(None),
            opened: RefCell::new(Vec::new()),
            waiting: RefCell::new(VecDeque::new()),
        }
    }

    pub(crate) fn begins_after(&self, pushed: u64) -> bool {
        let is_outermost = self.being_opened_since.get().is_none();
        if is_outermost {
            self.being_opened_since.set(Some(pushed.saturating_add(1)));
        }
        is_outermost
    }

    pub(crate) fn ends_with(&self, pushed: u64) {
        if let Some(first) = self.being_opened_since.take()
            && first <= pushed
        {
            let before_them = self.count();
            self.opened.borrow_mut().push(OpenedObjects {
                first,
                last: pushed,
                before_them,
            });
        }
    }

    pub(crate) fn waits_at(&self, place: &Rc<PlaceInTheTree>) {
        self.waiting.borrow_mut().push_back(Rc::clone(place));
    }

    pub(crate) fn holds_what_waits_at(&self, place: &Rc<PlaceInTheTree>) -> bool {
        let mut waiting = self.waiting.borrow_mut();
        let was_opened = waiting
            .front()
            .is_some_and(|waiting| Rc::ptr_eq(waiting, place));
        if was_opened {
            waiting.pop_front();
        }
        was_opened || self.holds(place.parent())
    }

    fn count(&self) -> u64 {
        self.opened.borrow().last().map_or(0, |last| {
            last.before_them
                .saturating_add(last.last.saturating_sub(last.first))
                .saturating_add(1)
        })
    }

    fn last_starting_up_to(&self, LayerId(at): LayerId) -> Option<OpenedObjects> {
        let opened = self.opened.borrow();
        let after = opened.partition_point(|objects| objects.first <= at);
        opened.get(after.checked_sub(1)?).copied()
    }

    fn holds(&self, layer: LayerId) -> bool {
        let LayerId(at) = layer;
        self.being_opened_since
            .get()
            .is_some_and(|since| since <= at)
            || self
                .last_starting_up_to(layer)
                .is_some_and(|objects| at <= objects.last)
    }

    fn as_reported(&self, layer: LayerId) -> LayerId {
        let LayerId(at) = layer;
        if self.holds(layer) {
            return LayerId(at.saturating_add(self.pushed_by_the_first_reading));
        }
        let opened_before = self.last_starting_up_to(layer).map_or(0, |objects| {
            objects
                .before_them
                .saturating_add(objects.last.saturating_sub(objects.first))
                .saturating_add(1)
        });
        LayerId(at.saturating_sub(opened_before))
    }
}

struct ObserverOfWhatWasOpened<'a> {
    observer: &'a mut dyn ObjectObserver,
    opened: &'a OpenedByPasswords,
}

impl ObjectObserver for ObserverOfWhatWasOpened<'_> {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        if self.opened.holds(object.layer) {
            self.observer.object_finished(&FinishedObject {
                layer: self.opened.as_reported(object.layer),
                parent: object.parent.map(|parent| self.opened.as_reported(parent)),
                ..*object
            });
        }
    }

    fn view_pushed(&mut self, view: LayerId, of: LayerId) {
        if self.opened.holds(view) {
            self.observer
                .view_pushed(self.opened.as_reported(view), self.opened.as_reported(of));
        }
    }

    fn records_sightings(&self) -> bool {
        self.observer.records_sightings()
    }

    fn sighted(&mut self, sighting: Sighting) {
        if self.opened.holds(sighting.object) {
            self.observer.sighted(Sighting {
                object: self.opened.as_reported(sighting.object),
                parent: sighting
                    .parent
                    .map(|parent| self.opened.as_reported(parent)),
                ..sighting
            });
        }
    }

    fn extra_content_waiting(&mut self, waiting: usize) {
        self.observer.extra_content_waiting(waiting);
    }
}

fn joined(
    first: ReadOnce,
    second: ReadOnce,
    opened: &OpenedByPasswords,
    archives: &EncryptedArchives,
) -> ScanReport {
    let reads_the_same_objects =
        second.objects_pushed.saturating_sub(opened.count()) == first.objects_pushed;
    let made_first = first.detections_made;
    let mut report = first.report;
    let added = second.report;
    report.reported.extend(detections_added(
        &report.reported,
        added.reported,
        made_first,
        opened,
    ));
    let every_member_was_opened = matches!(report.completion, Completion::Complete)
        && matches!(added.completion, Completion::Complete)
        && reads_the_same_objects
        && archives.each_was_opened()
        && report
            .limits
            .iter()
            .chain(&added.limits)
            .all(|reached| reached.limit == Limit::DamagedStructure)
        && !added.not_scanned.iter().any(is_an_encrypted_archive_member);
    let limits = limits_added(&report.limits, added.limits, opened);
    report.limits.extend(limits);
    report.facts.extend(
        added
            .facts
            .into_iter()
            .filter(|found| opened.holds(found.layer))
            .map(|found| ObjectFact {
                layer: opened.as_reported(found.layer),
                ..found
            }),
    );
    for left in added.not_scanned {
        let is_named = report
            .not_scanned
            .iter()
            .any(|named| named.what == left.what && named.cause == left.cause);
        if !is_named {
            report.not_scanned.push(ContentNotScanned {
                first: opened.as_reported(left.first),
                ..left
            });
        }
    }
    if every_member_was_opened {
        report
            .not_scanned
            .retain(|left| !is_an_encrypted_archive_member(left));
    }
    report.completion = match (report.completion, added.completion) {
        (Completion::Complete, Completion::LimitReached) => Completion::LimitReached,
        (Completion::Complete | Completion::LimitReached, Completion::Incomplete(_)) => {
            report.limits.push(LimitEvent {
                limit: Limit::ExtraContentFailed,
                layer: LayerId(0),
                declined_trust_only: false,
                omitted: OmittedContent::Extra,
            });
            Completion::LimitReached
        }
        (completion, _) => completion,
    };
    report.verdict = match (report.verdict, added.verdict) {
        (Verdict::StrongIndicator, _) | (_, Verdict::StrongIndicator) => Verdict::StrongIndicator,
        (Verdict::PotentiallyUnwanted, _) | (_, Verdict::PotentiallyUnwanted) => {
            Verdict::PotentiallyUnwanted
        }
        (Verdict::Trusted, _) => Verdict::Trusted,
        (Verdict::NothingFound | Verdict::NotWhollyScanned, _)
            if matches!(report.completion, Completion::Complete)
                && report.not_scanned.is_empty() =>
        {
            Verdict::NothingFound
        }
        (Verdict::NothingFound | Verdict::NotWhollyScanned, _) => Verdict::NotWhollyScanned,
    };
    report.work_spent = report.work_spent.saturating_add(added.work_spent);
    report.work_spent_on_extra_content = report
        .work_spent_on_extra_content
        .saturating_add(added.work_spent_on_extra_content);
    report.pages_opened_from_the_spill = report
        .pages_opened_from_the_spill
        .saturating_add(added.pages_opened_from_the_spill);
    report.most_bytes_kept = report.most_bytes_kept.max(added.most_bytes_kept);
    report.most_extra_bytes_held = report
        .most_extra_bytes_held
        .max(added.most_extra_bytes_held);
    report
}

fn detections_added(
    named: &[Reported],
    read_again: Vec<Reported>,
    made_first: usize,
    opened: &OpenedByPasswords,
) -> Vec<Reported> {
    let mut named_before: BTreeMap<(DetectionName, LayerId), usize> = BTreeMap::new();
    for reported in named {
        let times = named_before
            .entry((reported.name.clone(), reported.layer))
            .or_default();
        *times = times.saturating_add(1);
    }
    read_again
        .into_iter()
        .filter_map(|reported| {
            let layer = opened.as_reported(reported.layer);
            if let Some(times) = named_before.get_mut(&(reported.name.clone(), layer))
                && *times > 0
            {
                *times = times.saturating_sub(1);
                return None;
            }
            let MadeOrder(made) = reported.made;
            Some(Reported {
                name: reported.name,
                layer,
                object: opened.as_reported(reported.object),
                made: MadeOrder(made_first.saturating_add(made)),
            })
        })
        .collect()
}

fn limits_added(
    named: &[LimitEvent],
    read_again: Vec<LimitEvent>,
    opened: &OpenedByPasswords,
) -> Vec<LimitEvent> {
    let mut named_before = LimitsReached::default();
    for reached in named {
        named_before.add(*reached);
    }
    read_again
        .into_iter()
        .map(|reached| LimitEvent {
            layer: opened.as_reported(reached.layer),
            ..reached
        })
        .filter(|reached| !named_before.holds(*reached))
        .collect()
}
