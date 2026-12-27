use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use debar_image::{Image, ImageError};
use debar_platform::input::{InputError, ScannedFile};
use debar_platform::spill::Shortage;
use debar_platform::terminal::{self, acted_on_by_a_terminal};
use debar_platform::threads::{self, ThreadCount, each_as_it_finishes};
use debar_platform::walk::{ScansOwnDirectory, Walk, WalkFailure, WalkRules, Walked, walk};
use debar_scan::{
    Completion, LayerId, Limit, OmittedContent, ScanFailure, ScanReport, ScanSettings, StopReason,
    StoreFault, SwitchedOff, Unobserved, Verdict, scan, scan_unless_stopped,
};
use serde_json::{Map, Value, json};

use crate::admission::{Admission, AdmittedPeak};
use crate::comparison_report::{self, lowercase_hex};
use crate::confinement::ConfinementInForce;
use crate::detection_name::DetectionName;
use crate::scan_stop::{ScanStop, StopReason as LibraryStopReason, stop_that_ended_the_read};
use crate::settings_table::{Setting, SettingId, settings_table};
use crate::walking::{Continue, SkipReason, ThreadsError};
use crate::written_enum::written_enum;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    Clean,
    Skipped,
    Incomplete,
    Error,
    Detected,
}

written_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FileVerdict {
        Clean => "clean",
        Incomplete => "incomplete",
        Detected => "detected",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectInTheScan(LayerId);

written_enum! {
    #[derive(Debug, Clone, Copy)]
    enum CauseWord {
        NotBuilt => "not-built",
        Encrypted => "encrypted",
        Limit => "limit",
        ProgramFault => "program-fault",
        ProgramStop => "program-stop",
        Damage => "damage",
        Unsupported => "unsupported",
        Setting => "setting",
        NotAccountedFor => "not-accounted-for",
        DatabaseSwitch => "database-switch",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotScannedCause {
    NotBuilt,
    Encrypted,
    Limit,
    ProgramFault,
    ProgramStop,
    Damage,
    Unsupported,
    SwitchedOff(SettingId),
    NotAccountedFor,
    SwitchedOffByTheDatabases(&'static str),
}

impl NotScannedCause {
    const fn of(cause: debar_scan::NotScannedCause) -> Self {
        match cause {
            debar_scan::NotScannedCause::NotBuilt => Self::NotBuilt,
            debar_scan::NotScannedCause::Encrypted => Self::Encrypted,
            debar_scan::NotScannedCause::Limit => Self::Limit,
            debar_scan::NotScannedCause::ProgramFault => Self::ProgramFault,
            debar_scan::NotScannedCause::ProgramStop => Self::ProgramStop,
            debar_scan::NotScannedCause::Damage => Self::Damage,
            debar_scan::NotScannedCause::Unsupported => Self::Unsupported,
            debar_scan::NotScannedCause::NotAccountedFor => Self::NotAccountedFor,
            debar_scan::NotScannedCause::SwitchedOff(switch) => {
                Self::SwitchedOff(setting_switching_off(switch))
            }
            debar_scan::NotScannedCause::SwitchedOffByTheDatabases(feature) => {
                Self::SwitchedOffByTheDatabases(feature.name())
            }
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotBuilt => CauseWord::NotBuilt,
            Self::Encrypted => CauseWord::Encrypted,
            Self::Limit => CauseWord::Limit,
            Self::ProgramFault => CauseWord::ProgramFault,
            Self::ProgramStop => CauseWord::ProgramStop,
            Self::Damage => CauseWord::Damage,
            Self::Unsupported => CauseWord::Unsupported,
            Self::SwitchedOff(_) => CauseWord::Setting,
            Self::NotAccountedFor => CauseWord::NotAccountedFor,
            Self::SwitchedOffByTheDatabases(_) => CauseWord::DatabaseSwitch,
        }
        .name()
    }

    fn setting(self) -> Option<String> {
        match self {
            Self::SwitchedOff(id) => setting_named(id),
            Self::NotBuilt
            | Self::Encrypted
            | Self::Limit
            | Self::ProgramFault
            | Self::ProgramStop
            | Self::Damage
            | Self::Unsupported
            | Self::NotAccountedFor
            | Self::SwitchedOffByTheDatabases(_) => None,
        }
    }

    const fn database_switch(self) -> Option<&'static str> {
        match self {
            Self::SwitchedOffByTheDatabases(switch) => Some(switch),
            Self::NotBuilt
            | Self::Encrypted
            | Self::Limit
            | Self::ProgramFault
            | Self::ProgramStop
            | Self::NotAccountedFor
            | Self::Damage
            | Self::Unsupported
            | Self::SwitchedOff(_) => None,
        }
    }
}

const fn setting_switching_off(switch: SwitchedOff) -> SettingId {
    match switch {
        SwitchedOff::PictureHashes => SettingId::PictureHashes,
        SwitchedOff::SignaturePrograms => SettingId::Programs,
        SwitchedOff::UnsignedPrograms => SettingId::UnsignedPrograms,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WhatWasNotScanned {
    Content(&'static str),
    SignatureProgram(String),
    Fact(&'static str),
}

impl WhatWasNotScanned {
    fn of(what: &debar_scan::WhatWasNotScanned) -> Self {
        match what {
            debar_scan::WhatWasNotScanned::Content(content) => Self::Content(content),
            debar_scan::WhatWasNotScanned::SignatureProgram(program) => {
                Self::SignatureProgram(program.clone())
            }
            debar_scan::WhatWasNotScanned::Fact(fact) => Self::Fact(fact),
        }
    }

    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Content(what) => what,
            Self::SignatureProgram(_) => "signature-program",
            Self::Fact(_) => "fact",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotScanned {
    Limit {
        limit: &'static str,
        setting: Option<String>,
        content: Content,
        part: Option<ObjectInTheScan>,
    },
    Content {
        what: WhatWasNotScanned,
        cause: NotScannedCause,
    },
}

impl NotScanned {
    const fn tells_only_of_the_listing(&self) -> bool {
        match self {
            Self::Limit { content, .. } => match content {
                Content::Listing => true,
                Content::Required | Content::Extra => false,
            },
            Self::Content { .. } => false,
        }
    }
}

written_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Content {
        Required => "not-scanned",
        Extra => "extra-not-scanned",
        Listing => "not-listed",
    }
}

written_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum FileErrorKind {
        Unopenable => "unopenable",
        UnreadableDirectory => "unreadable-directory",
        DeeperThanWalkDepth => "deeper-than-walk-depth",
        MoreThanWalkEntries => "more-than-walk-entries",
        NotAFile => "not-a-file",
        Unreadable => "unreadable",
        ChangedWhileScanned => "changed-while-scanned",
        LongerThanStated => "longer-than-stated",
        SpillDiskFull => "spill-disk-full",
        SpillShort => "spill-short",
        SpillWriteFailed => "spill-write-failed",
        SpillUnreadable => "spill-unreadable",
        StoreBoundExceeded => "store-bound-exceeded",
        StreamTooLarge => "stream-too-large",
        StreamCutShort => "stream-cut-short",
        StreamLongerThanAnnounced => "stream-longer-than-announced",
        ShuttingDown => StopReason::ShuttingDown.name(),
        ScanWallTime => StopReason::ScanWallTime.name(),
        ScanFailed => "scan-failed",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileResult {
    Scanned {
        path: PathBuf,
        verdict: FileVerdict,
        detections: Vec<DetectionName>,
        not_scanned: Vec<NotScanned>,
    },
    Failed {
        path: PathBuf,
        kind: FileErrorKind,
        message: String,
        retryable: bool,
        detected: bool,
        detections: Vec<DetectionName>,
        not_scanned: Vec<NotScanned>,
    },
    Skipped {
        path: PathBuf,
        reason: SkipReason,
    },
}

impl FileResult {
    #[must_use]
    pub fn outcome(&self) -> Outcome {
        match self {
            Self::Scanned { verdict, .. } => match verdict {
                FileVerdict::Clean => Outcome::Clean,
                FileVerdict::Incomplete => Outcome::Incomplete,
                FileVerdict::Detected => Outcome::Detected,
            },
            Self::Failed {
                detected: true,
                retryable: false,
                ..
            } => Outcome::Detected,
            Self::Failed { .. } => Outcome::Error,
            Self::Skipped { .. } => Outcome::Skipped,
        }
    }

    #[must_use]
    pub fn detections(&self) -> Vec<&str> {
        names_once_each(self.detections_as_made()).collect()
    }

    #[must_use]
    pub fn detections_as_made(&self) -> &[DetectionName] {
        match self {
            Self::Scanned { detections, .. } | Self::Failed { detections, .. } => detections,
            Self::Skipped { .. } => &[],
        }
    }

    #[must_use]
    pub const fn path(&self) -> &PathBuf {
        match self {
            Self::Scanned { path, .. } | Self::Failed { path, .. } | Self::Skipped { path, .. } => {
                path
            }
        }
    }
}

pub(crate) struct PathsWalk<'scanner> {
    pub(crate) walk_rules: WalkRules,
    pub(crate) scan_threads: ThreadCount,
    pub(crate) admission: &'scanner Admission,
    pub(crate) peak: AdmittedPeak,
    pub(crate) stop: Option<&'scanner ScanStop>,
    pub(crate) scans_own_directory: Option<ScansOwnDirectory>,
}

#[derive(Debug)]
#[non_exhaustive]
pub enum PathsScanError {
    ThreadsFailed(ThreadsError),
    StoppedBeforeEveryFileWasScanned(LibraryStopReason),
    WalkExcludeLeftNoFile,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PathsScanned {
    pub walk_exclude_left_no_file_under: Vec<PathBuf>,
}

impl std::fmt::Display for PathsScanError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ThreadsFailed(error) => write!(formatter, "{error}"),
            Self::StoppedBeforeEveryFileWasScanned(reason) => write!(
                formatter,
                "the scan was stopped ({}) before every file under the paths named was scanned",
                reason.name()
            ),
            Self::WalkExcludeLeftNoFile => write!(
                formatter,
                "no file was scanned: walk.exclude left entries out and the walk reached no file, so nothing is known of the paths named; write one that matches less, or none to leave out nothing"
            ),
        }
    }
}

impl std::error::Error for PathsScanError {}

pub(crate) fn scan_paths<Finished: Send>(
    paths: Vec<PathBuf>,
    settings: &ScanSettings<'_>,
    mut paths_walk: PathsWalk<'_>,
    scan_file: impl Fn(Result<ScannedFile, InputError>, PathBuf) -> Finished + Sync,
    not_scanned: impl Fn(FileResult) -> Finished + Sync,
    mut finished: impl FnMut(Finished) -> Continue,
    mut finished_after_the_stop: impl FnMut(Finished),
) -> Result<PathsScanned, PathsScanError> {
    let paths = Mutex::new(walk(
        paths,
        paths_walk.walk_rules.clone(),
        paths_walk.scans_own_directory.take(),
    ));
    let walk_ended = AtomicBool::new(false);
    let a_located_file_met_the_stop = AtomicBool::new(false);
    let stop_requested = || paths_walk.stop.and_then(ScanStop::requested);
    let more_to_walk = || !walk_ended.load(Ordering::Acquire) && stop_requested().is_none();
    each_as_it_finishes(
        std::iter::from_fn(|| more_to_walk().then_some(())),
        paths_walk.scan_threads,
        |()| {
            if !more_to_walk() {
                return None;
            }
            let walked = {
                let mut walking = paths.lock().unwrap_or_else(PoisonError::into_inner);
                if stop_requested().is_some() {
                    return None;
                }
                walking.next()
            };
            let Some(walked) = walked else {
                walk_ended.store(true, Ordering::Release);
                return None;
            };
            Some(match walked {
                Walked::File(located) => {
                    let _admitted = match paths_walk
                        .admission
                        .admit_unless_stopped(paths_walk.stop, paths_walk.peak)
                    {
                        Ok(admitted) => admitted,
                        Err(reason) => {
                            a_located_file_met_the_stop.store(true, Ordering::Release);
                            return Some(not_scanned(stopped_before_its_scan(
                                located.path().to_path_buf(),
                                reason,
                            )));
                        }
                    };
                    let scanned = match located.open_for_reading() {
                        Ok(opened) => {
                            let path = opened.path().to_path_buf();
                            scan_file(
                                ScannedFile::from_walk(opened, settings.read_allowance()),
                                path,
                            )
                        }
                        Err(unwalked) => {
                            not_scanned(unwalked_result(unwalked.path, &unwalked.failure))
                        }
                    };
                    if stop_requested().is_some() {
                        a_located_file_met_the_stop.store(true, Ordering::Release);
                    }
                    scanned
                }
                Walked::Skipped { path, reason } => not_scanned(FileResult::Skipped {
                    path,
                    reason: SkipReason::from_the_walk(reason),
                }),
                Walked::Unwalked(unwalked) => {
                    not_scanned(unwalked_result(unwalked.path, &unwalked.failure))
                }
            })
        },
        |result| {
            result.map_or(threads::Continue::Next, |result| {
                finished(result).for_the_walk()
            })
        },
        |result| {
            if let Some(result) = result {
                finished_after_the_stop(result);
            }
        },
    )
    .map_err(|error| PathsScanError::ThreadsFailed(ThreadsError::from_the_gate(error)))?;
    match stop_requested() {
        Some(reason)
            if !walk_ended.load(Ordering::Acquire)
                || a_located_file_met_the_stop.load(Ordering::Acquire) =>
        {
            Err(PathsScanError::StoppedBeforeEveryFileWasScanned(reason))
        }
        Some(_) | None if walk_ended.load(Ordering::Acquire) => {
            what_a_whole_walk_scanned(&paths.into_inner().unwrap_or_else(PoisonError::into_inner))
        }
        Some(_) | None => Ok(PathsScanned::default()),
    }
}

fn what_a_whole_walk_scanned(walk: &Walk) -> Result<PathsScanned, PathsScanError> {
    let walk_exclude_left_no_file_under = walk.named_paths_exclusion_left_no_file_under();
    if !walk.reached_a_file() && !walk_exclude_left_no_file_under.is_empty() {
        return Err(PathsScanError::WalkExcludeLeftNoFile);
    }
    Ok(PathsScanned {
        walk_exclude_left_no_file_under,
    })
}

pub(crate) fn scan_one(
    image: &Image<'_>,
    file: Result<ScannedFile, InputError>,
    path: PathBuf,
    settings: &ScanSettings<'_>,
    stop: Option<&ScanStop>,
) -> FileResult {
    if let Some(reason) = file.as_ref().err().and_then(stop_that_ended_the_read) {
        return stopped_before_its_scan(path, reason);
    }
    match file {
        Ok(file) if over_the_file_size(&file, settings) => refused_for_its_size(path),
        Err(InputError::StreamTooLarge { length_read, .. })
            if settings
                .limits
                .largest_file
                .is_some_and(|largest| length_read > largest) =>
        {
            refused_for_its_size(path)
        }
        Ok(file) => file_result(
            path,
            match stop {
                Some(stop) => scan_unless_stopped(
                    image,
                    &file,
                    settings,
                    stop.for_the_scan_core(),
                    &mut Unobserved,
                ),
                None => scan(image, &file, settings, &mut Unobserved),
            },
        ),
        Err(error) => match input_bound_that_ended(&error).and_then(row_of) {
            Some(setting) => FileResult::Scanned {
                path,
                verdict: FileVerdict::Incomplete,
                detections: Vec::new(),
                not_scanned: vec![NotScanned::Limit {
                    limit: setting.setting,
                    setting: Some(setting.name()),
                    content: Content::Required,
                    part: None,
                }],
            },
            None => failed_by_input(path, &error, BeforeTheFailure::default()),
        },
    }
}

pub(crate) fn stopped_before_its_scan(path: PathBuf, reason: LibraryStopReason) -> FileResult {
    stopped(path, reason.in_the_scan_core(), BeforeTheFailure::default())
}

fn over_the_file_size(file: &ScannedFile, settings: &ScanSettings<'_>) -> bool {
    settings
        .limits
        .largest_file
        .is_some_and(|largest| file.length() > largest)
}

fn refused_for_its_size(path: PathBuf) -> FileResult {
    FileResult::Scanned {
        path,
        verdict: FileVerdict::Incomplete,
        detections: Vec::new(),
        not_scanned: vec![NotScanned::Limit {
            limit: limit_name(Limit::LargestFile),
            setting: setting_bounding(Limit::LargestFile),
            content: Content::Required,
            part: None,
        }],
    }
}

#[must_use]
pub fn file_result(path: PathBuf, report: ScanReport) -> FileResult {
    let detected = match report.verdict {
        Verdict::StrongIndicator | Verdict::PotentiallyUnwanted => true,
        Verdict::NotWhollyScanned | Verdict::NothingFound | Verdict::Trusted => false,
    };
    let mut as_made = report.reported;
    as_made.sort_by_key(|reported| reported.made);
    let detections: Vec<DetectionName> = as_made
        .into_iter()
        .map(|reported| DetectionName::shared_with(reported.name))
        .collect();
    let mut not_scanned: Vec<NotScanned> = Vec::new();
    for content in &report.not_scanned {
        let finding = NotScanned::Content {
            what: WhatWasNotScanned::of(&content.what),
            cause: NotScannedCause::of(content.cause),
        };
        if !not_scanned.contains(&finding) {
            not_scanned.push(finding);
        }
    }
    let mut add = |limit: &'static str,
                   setting: Option<String>,
                   content: Content,
                   part: Option<ObjectInTheScan>| {
        let finding = NotScanned::Limit {
            limit,
            setting,
            content,
            part,
        };
        if !not_scanned.contains(&finding) {
            not_scanned.push(finding);
        }
    };
    for reached in &report.limits {
        add(
            limit_name(reached.limit),
            setting_bounding(reached.limit),
            match reached.omitted {
                OmittedContent::Extra => Content::Extra,
                OmittedContent::Required => Content::Required,
                OmittedContent::Listing => Content::Listing,
            },
            Some(ObjectInTheScan(reached.layer)),
        );
    }
    if let Completion::Incomplete(failure) = report.completion {
        let Some(setting) = bound_that_ended(&failure).and_then(row_of) else {
            let before = BeforeTheFailure {
                detected,
                detections,
                not_scanned,
            };
            return match failure {
                ScanFailure::Input(error) => failed_by_input(path, &error, before),
                ScanFailure::Store(fault) => failed_in_the_store(path, &fault, before),
                ScanFailure::Stopped(reason) => stopped(path, reason, before),
                failure => {
                    before.failed_at(path, FileErrorKind::ScanFailed, failure.to_string(), false)
                }
            };
        };
        add(
            setting.setting,
            Some(setting.name()),
            Content::Required,
            None,
        );
    }
    let verdict = match report.verdict {
        Verdict::StrongIndicator | Verdict::PotentiallyUnwanted => FileVerdict::Detected,
        Verdict::NotWhollyScanned => FileVerdict::Incomplete,
        Verdict::NothingFound | Verdict::Trusted => FileVerdict::Clean,
    };
    FileResult::Scanned {
        path,
        verdict,
        detections,
        not_scanned,
    }
}

#[derive(Default)]
struct BeforeTheFailure {
    detected: bool,
    detections: Vec<DetectionName>,
    not_scanned: Vec<NotScanned>,
}

impl BeforeTheFailure {
    fn failed_at(
        self,
        path: PathBuf,
        kind: FileErrorKind,
        message: String,
        retryable: bool,
    ) -> FileResult {
        FileResult::Failed {
            path,
            kind,
            message,
            retryable,
            detected: self.detected,
            detections: self.detections,
            not_scanned: self.not_scanned,
        }
    }
}

fn bound_that_ended(failure: &ScanFailure) -> Option<SettingId> {
    match failure {
        ScanFailure::Input(error) => input_bound_that_ended(error),
        ScanFailure::ModuleOutputsBeyondBound { .. } => Some(SettingId::ExcessContainerRecords),
        ScanFailure::Image(_)
        | ScanFailure::Patterns(_)
        | ScanFailure::Typing(_)
        | ScanFailure::KindNotDescribed(_)
        | ScanFailure::ContainerEntries(_)
        | ScanFailure::PartOutsideItsObject { .. }
        | ScanFailure::ProducedBeyondRoom { .. }
        | ScanFailure::Store(_)
        | ScanFailure::Stopped(_) => None,
    }
}

fn stopped(path: PathBuf, reason: StopReason, before: BeforeTheFailure) -> FileResult {
    let (kind, retryable) = match reason {
        StopReason::ShuttingDown => (FileErrorKind::ShuttingDown, true),
        StopReason::ScanWallTime => (FileErrorKind::ScanWallTime, false),
    };
    before.failed_at(
        path,
        kind,
        ScanFailure::Stopped(reason).to_string(),
        retryable,
    )
}

fn input_bound_that_ended(error: &InputError) -> Option<SettingId> {
    match error {
        InputError::AllowanceSpent { .. } => Some(SettingId::ReadsPerScannedByte),
        InputError::WorkSpent => Some(SettingId::ScanWork),
        InputError::Unopenable { .. }
        | InputError::Directory { .. }
        | InputError::NotARegularFile { .. }
        | InputError::StreamTooLarge { .. }
        | InputError::StreamCutShort { .. }
        | InputError::StreamLongerThanAnnounced { .. }
        | InputError::Unreadable { .. }
        | InputError::ChangedWhileScanned(_)
        | InputError::LongerThanStated { .. }
        | InputError::StateUnreadable { .. }
        | InputError::BeyondTheEnd { .. }
        | InputError::SpillUnreadable(_) => None,
    }
}

fn limit_name(limit: Limit) -> &'static str {
    match limit {
        Limit::PictureMemory => "picture",
        Limit::ScriptMemory => "script",
        Limit::SpillSpace => "spill-space",
        _ => id_of_the_setting_bounding(limit)
            .and_then(row_of)
            .map_or_else(
                || comparison_report::limit_name(limit),
                |setting| setting.setting,
            ),
    }
}

fn setting_bounding(limit: Limit) -> Option<String> {
    id_of_the_setting_bounding(limit).and_then(setting_named)
}

const fn id_of_the_setting_bounding(limit: Limit) -> Option<SettingId> {
    Some(match limit {
        Limit::ScanTime => SettingId::ScanWork,
        Limit::LargestFile => SettingId::FileSize,
        Limit::LargestScan => SettingId::ScanSize,
        Limit::MostFiles => SettingId::Objects,
        Limit::DeepestLevel | Limit::ExtraDepth => SettingId::Depth,
        Limit::MostDecodedScriptBytes => SettingId::DecodedScriptSize,
        Limit::LargestNormalisedPage => SettingId::NormalisedPageSize,
        Limit::LargestPageWithoutTags => SettingId::PageWithoutTagsSize,
        Limit::LargestNormalisedText => SettingId::NormalisedTextSize,
        Limit::MostProducedBytesHeld => SettingId::ProducedBytes,
        Limit::SignatureTrustMemory => SettingId::CertificateTrustMemory,
        Limit::RegeneratedReadingMemory => SettingId::ContainerReading,
        Limit::SpillSpace => SettingId::SpillSpace,
        Limit::LargestDecoderHistory => SettingId::Decoder,
        Limit::ExtraSize => SettingId::ExtraContent,
        Limit::ExtraFiles => SettingId::ExtraContentObjects,
        Limit::AddedScanTime => SettingId::ExtraContentWork,
        Limit::LargestSolidBlocks => SettingId::DecodedSolidArchiveSize,
        Limit::SectionHashBytesPerObjectByte => SettingId::SectionHashBytesPerObjectByte,
        Limit::IconGroupEntries => SettingId::IconGroupEntries,
        Limit::ExecutableImports => SettingId::ExecutableImports,
        Limit::RtfObjectDataDepth => SettingId::RtfObjectDataDepth,
        Limit::LargestRegularExpressionObject => SettingId::RegularExpressionObjectSize,
        Limit::RegularExpressionSteps => SettingId::RegularExpressionSteps,
        Limit::RegularExpressionChoices => SettingId::RegularExpressionChoices,
        Limit::RegularExpressionStack => SettingId::RegularExpressionStack,
        Limit::WaitingCandidates => SettingId::WaitingCandidates,
        Limit::HeldTypeFinds => SettingId::HeldTypeFinds,
        Limit::ResultsMemory => SettingId::ResultsMemory,
        Limit::ProgramWork => SettingId::ProgramWork,
        Limit::ProgramTime => SettingId::AllProgramsWork,
        Limit::ProgramState => SettingId::ProgramState,
        Limit::ProgramBuffers => SettingId::ProgramBuffers,
        Limit::PictureMemory | Limit::ScriptMemory => SettingId::PictureOrScript,
        Limit::LargestEmbeddedExecutable => SettingId::EmbeddedExecutableSize,
        Limit::LargestDecodedFolder
        | Limit::UndecodedCompression
        | Limit::NotBuilt
        | Limit::DamagedStructure
        | Limit::MissingVolume
        | Limit::AlternateDataStream
        | Limit::ServiceData
        | Limit::Encrypted
        | Limit::ExtraContentFailed
        | Limit::EncryptedExtraContent
        | Limit::LargestVbaModule
        | Limit::LargestHashedSection
        | Limit::EmailLineFolds
        | Limit::EmailHeaderBytes
        | Limit::EmailHeaders
        | Limit::EmailMimeArguments
        | Limit::EmailMimeParts
        | Limit::TypeFindsLeftOut => return None,
    })
}

fn setting_named(id: SettingId) -> Option<String> {
    row_of(id).map(|setting| setting.name())
}

fn row_of(id: SettingId) -> Option<Setting> {
    settings_table()
        .into_iter()
        .find(|setting| setting.id == id)
}

fn failed_by_input(path: PathBuf, error: &InputError, before: BeforeTheFailure) -> FileResult {
    let kind = match error {
        InputError::Unopenable { .. } | InputError::Directory { .. } => FileErrorKind::Unopenable,
        InputError::NotARegularFile { .. } => FileErrorKind::NotAFile,
        InputError::ChangedWhileScanned(_) => FileErrorKind::ChangedWhileScanned,
        InputError::LongerThanStated { .. } => FileErrorKind::LongerThanStated,
        InputError::SpillUnreadable(_) => FileErrorKind::SpillUnreadable,
        InputError::StreamTooLarge { .. } => FileErrorKind::StreamTooLarge,
        InputError::StreamCutShort { .. } => FileErrorKind::StreamCutShort,
        InputError::StreamLongerThanAnnounced { .. } => FileErrorKind::StreamLongerThanAnnounced,
        InputError::Unreadable { .. }
        | InputError::StateUnreadable { .. }
        | InputError::BeyondTheEnd { .. }
        | InputError::AllowanceSpent { .. }
        | InputError::WorkSpent => FileErrorKind::Unreadable,
    };
    let retryable = kind == FileErrorKind::ChangedWhileScanned && !before.detected;
    before.failed_at(path, kind, error.to_string(), retryable)
}

fn failed_in_the_store(path: PathBuf, fault: &StoreFault, before: BeforeTheFailure) -> FileResult {
    let kind = match (fault.shortage(), fault) {
        (Some(Shortage::Disk), _) => FileErrorKind::SpillDiskFull,
        (Some(Shortage::FileDescriptors | Shortage::LockedMemory | Shortage::SpillKeys), _) => {
            FileErrorKind::SpillShort
        }
        (None, StoreFault::SpillNotSetUp(_) | StoreFault::SpillNotWritten(_)) => {
            FileErrorKind::SpillWriteFailed
        }
        (None, StoreFault::SpillUnreadable(_)) => FileErrorKind::SpillUnreadable,
        (None, StoreFault::BoundExceeded { .. }) => FileErrorKind::StoreBoundExceeded,
        (
            None,
            StoreFault::ProducedWhileProducing
            | StoreFault::BufferNotHeld
            | StoreFault::KeptTextReadOutOfPlace,
        ) => FileErrorKind::ScanFailed,
    };
    before.failed_at(path, kind, fault.to_string(), fault.shortage().is_some())
}

fn unwalked_result(path: PathBuf, failure: &WalkFailure) -> FileResult {
    let (kind, message) = match failure {
        WalkFailure::Unopenable(_) => (FileErrorKind::Unopenable, failure.to_string()),
        WalkFailure::UnreadableDirectory(_) => {
            (FileErrorKind::UnreadableDirectory, failure.to_string())
        }
        WalkFailure::NotAFile => (FileErrorKind::NotAFile, failure.to_string()),
        WalkFailure::DeeperThanAllowed { .. } => (
            FileErrorKind::DeeperThanWalkDepth,
            format!("{failure}; walk.depth bounds how deep a walk goes"),
        ),
        WalkFailure::MoreEntriesThanAllowed { .. } => (
            FileErrorKind::MoreThanWalkEntries,
            format!("{failure}; walk.entries bounds how many entries a walk lists"),
        ),
    };
    BeforeTheFailure::default().failed_at(path, kind, message, false)
}

const MOST_FILES_LEFT_OUT_NAMED: usize = 3;
const WHERE_EVERY_FILE_LEFT_OUT_IS_LISTED: &str = "the account written when the image was compiled";

written_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum LeftOutBecause {
        NotSupported => "not-supported",
        SwitchedOff => "database-switch",
        Damaged => "damaged",
    }
}

impl LeftOutBecause {
    const fn of(because: debar_image::LeftOutBecause) -> Self {
        match because {
            debar_image::LeftOutBecause::NotSupported => Self::NotSupported,
            debar_image::LeftOutBecause::SwitchedOff => Self::SwitchedOff,
            debar_image::LeftOutBecause::Damaged => Self::Damaged,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLeftOut {
    pub file: String,
    pub holds: String,
    pub lines: u64,
    pub because: LeftOutBecause,
}

impl fmt::Display for FileLeftOut {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let because = match self.because {
            LeftOutBecause::NotSupported => "",
            LeftOutBecause::SwitchedOff => ", switched off by the databases",
            LeftOutBecause::Damaged => ", not read past the damage",
        };
        write!(formatter, "{} ({}{because})", self.file, self.holds)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignaturesLeftOut {
    pub files: usize,
    pub lines: u64,
    pub first: Vec<FileLeftOut>,
}

impl SignaturesLeftOut {
    pub(crate) fn recorded_in(image: &Image<'_>) -> Result<Option<Self>, ImageError> {
        let recorded = image.signatures_left_out()?;
        if recorded.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            files: recorded
                .iter()
                .map(|left_out| (&left_out.file, &left_out.member))
                .collect::<BTreeSet<_>>()
                .len(),
            lines: recorded
                .iter()
                .map(|left_out| left_out.lines)
                .fold(0, u64::saturating_add),
            first: recorded
                .into_iter()
                .take(MOST_FILES_LEFT_OUT_NAMED)
                .map(|left_out| FileLeftOut {
                    file: match left_out.member {
                        Some(member) => format!("{}:{member}", left_out.file),
                        None => left_out.file,
                    },
                    holds: left_out.holds,
                    lines: left_out.lines,
                    because: LeftOutBecause::of(left_out.because),
                })
                .collect(),
        }))
    }

    fn record(&self) -> Value {
        let first: Vec<Value> = self
            .first
            .iter()
            .map(|left_out| {
                json!({
                    "file": left_out.file,
                    "holds": left_out.holds,
                    "lines": left_out.lines,
                    "cause": left_out.because.name(),
                })
            })
            .collect();
        json!({
            "files": self.files,
            "lines": self.lines,
            "first": first,
            "every_file_is_listed_in": WHERE_EVERY_FILE_LEFT_OUT_IS_LISTED,
        })
    }

    fn text(&self) -> String {
        let first: Vec<String> = self
            .first
            .iter()
            .map(|left_out| escaped_for_text(&left_out.to_string()))
            .collect();
        let more = match self.files.saturating_sub(first.len()) {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        let files = if self.files == 1 { "file" } else { "files" };
        let lines = if self.lines == 1 { "line" } else { "lines" };
        format!(
            "{}{more}; {} {files}, {} {lines}, listed in {WHERE_EVERY_FILE_LEFT_OUT_IS_LISTED}",
            first.join(", "),
            self.files,
            self.lines
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    pub image: String,
    pub image_from_a_shared_folder: bool,
    pub settings: String,
    pub confinement: ConfinementInForce,
    pub newer_image_refused: Option<String>,
    pub signatures_left_out: Option<SignaturesLeftOut>,
}

#[must_use]
pub fn json_line(result: &FileResult, provenance: &Provenance) -> String {
    let mut record = Map::new();
    let path = result.path();
    record.insert("path".to_owned(), json!(path.to_string_lossy()));
    if path.to_str().is_none() {
        record.insert(
            "path_bytes".to_owned(),
            json!(lowercase_hex(path.as_os_str().as_bytes())),
        );
    }
    let mut listed: BTreeMap<&str, Listed<'_>> = BTreeMap::new();
    match result {
        FileResult::Scanned {
            verdict,
            detections,
            not_scanned,
            ..
        } => {
            record.insert("verdict".to_owned(), json!(verdict.name()));
            listed.insert("detections", Listed::Detections(detections));
            listed.insert("findings", Listed::Findings(not_scanned));
        }
        FileResult::Failed {
            kind,
            message,
            retryable,
            detected,
            detections,
            not_scanned,
            ..
        } => {
            if *retryable {
                record.insert("partial".to_owned(), json!(true));
            } else if *detected {
                record.insert("verdict".to_owned(), json!(FileVerdict::Detected.name()));
            }
            record.insert(
                "error".to_owned(),
                json!({ "kind": kind.name(), "message": message, "retryable": retryable }),
            );
            listed.insert("detections", Listed::Detections(detections));
            listed.insert("findings", Listed::Findings(not_scanned));
        }
        FileResult::Skipped { reason, .. } => {
            record.insert("skipped".to_owned(), json!({ "reason": reason.name() }));
        }
    }
    record.insert("image".to_owned(), json!(provenance.image));
    if provenance.image_from_a_shared_folder {
        record.insert("image_from_a_shared_folder".to_owned(), json!(true));
    }
    record.insert("settings".to_owned(), json!(provenance.settings));
    record.insert(
        "confinement".to_owned(),
        json!(provenance.confinement.name()),
    );
    if let Some(refused) = &provenance.newer_image_refused {
        record.insert("newer_image_refused".to_owned(), json!(refused));
    }
    if let Some(left_out) = &provenance.signatures_left_out {
        record.insert("signatures_left_out".to_owned(), left_out.record());
    }
    record.extend(listed.keys().map(|name| ((*name).to_owned(), Value::Null)));
    let mut line = String::from("{");
    for (position, (name, value)) in record.iter().enumerate() {
        write_separator(&mut line, position);
        let _ = write!(line, "\"{name}\":");
        match listed.get(name.as_str()) {
            Some(Listed::Detections(detections)) => write_records(
                &mut line,
                names_once_each(detections).map(|name| json!({ "name": name })),
            ),
            Some(Listed::Findings(not_scanned)) => {
                write_records(&mut line, not_scanned.iter().map(finding_record));
            }
            None => write_value(&mut line, value),
        }
    }
    line.push('}');
    line
}

pub(crate) fn json_text_safe_for_a_terminal(document: &Value) -> String {
    let mut line = String::new();
    write_value(&mut line, document);
    line
}

enum Listed<'r> {
    Detections(&'r [DetectionName]),
    Findings(&'r [NotScanned]),
}

fn write_separator(line: &mut String, position: usize) {
    if position > 0 {
        line.push(',');
    }
}

fn write_records(line: &mut String, records: impl Iterator<Item = Value>) {
    line.push('[');
    for (position, record) in records.enumerate() {
        write_separator(line, position);
        write_value(line, &record);
    }
    line.push(']');
}

fn write_value(line: &mut String, value: &Value) {
    for character in value.to_string().chars() {
        if acted_on_by_a_terminal(character) {
            let mut units = [0_u16; 2];
            for unit in character.encode_utf16(&mut units) {
                let _ = write!(line, "\\u{unit:04x}");
            }
        } else {
            line.push(character);
        }
    }
}

#[must_use]
pub fn terminal_safe(text: &str) -> String {
    terminal::terminal_safe(text)
}

#[must_use]
pub fn text_line(result: &FileResult, provenance: &Provenance) -> String {
    terminal_safe(&text_line_of_its_fields(result, provenance))
}

fn text_line_of_its_fields(result: &FileResult, provenance: &Provenance) -> String {
    let mut line = format!("{}: ", text_of_path(result.path()));
    match result {
        FileResult::Scanned {
            verdict,
            detections,
            not_scanned,
            ..
        } => {
            line.push_str(verdict.name());
            write_detections(&mut line, detections);
            write_not_scanned(&mut line, not_scanned);
        }
        FileResult::Failed {
            message,
            retryable,
            detected,
            detections,
            not_scanned,
            ..
        } => {
            if *retryable {
                let _ = write!(line, "error: {}", escaped_for_text(message));
                if !detections.is_empty() {
                    line.push_str(" (partial:");
                    write_detections(&mut line, detections);
                    line.push(')');
                }
            } else if !detected {
                let _ = write!(line, "error: {}", escaped_for_text(message));
            } else {
                line.push_str(FileVerdict::Detected.name());
                write_detections(&mut line, detections);
                let _ = write!(line, " (error: {})", escaped_for_text(message));
            }
            write_not_scanned(&mut line, not_scanned);
        }
        FileResult::Skipped { reason, .. } => {
            let _ = write!(line, "skipped: {}", reason.name());
        }
    }
    let _ = write!(
        line,
        " [image {}, settings {}, {}]",
        escaped_for_text(&provenance.image),
        escaped_for_text(&provenance.settings),
        provenance.confinement.name()
    );
    if provenance.image_from_a_shared_folder {
        line.push_str(" [image mapped in place from a shared folder]");
    }
    if let Some(refused) = &provenance.newer_image_refused {
        let _ = write!(
            line,
            " [newer image refused: {}]",
            escaped_for_text(refused)
        );
    }
    if let Some(left_out) = &provenance.signatures_left_out {
        let _ = write!(line, " [signatures left out: {}]", left_out.text());
    }
    line
}

fn write_not_scanned(line: &mut String, not_scanned: &[NotScanned]) {
    write_between(
        line,
        " (not scanned: ",
        not_scanned
            .iter()
            .filter(|finding| !finding.tells_only_of_the_listing())
            .map(text_of_finding),
        ")",
    );
    write_between(
        line,
        " (not listed: ",
        not_scanned
            .iter()
            .filter(|finding| finding.tells_only_of_the_listing())
            .map(text_of_finding),
        ")",
    );
}

fn write_between<T: fmt::Display>(
    line: &mut String,
    before: &str,
    parts: impl Iterator<Item = T>,
    after: &str,
) {
    let mut separator = before;
    for part in parts {
        let _ = write!(line, "{separator}{part}");
        separator = ", ";
    }
    if separator != before {
        line.push_str(after);
    }
}

fn text_of_finding(finding: &NotScanned) -> Cow<'_, str> {
    match finding {
        NotScanned::Limit { limit, setting, .. } => {
            Cow::Borrowed(setting.as_deref().unwrap_or(limit))
        }
        NotScanned::Content { what, cause } => {
            let named = match what {
                WhatWasNotScanned::Content(content) | WhatWasNotScanned::Fact(content) => {
                    (*content).to_owned()
                }
                WhatWasNotScanned::SignatureProgram(program) => {
                    format!("{} {}", what.name(), escaped_for_text(program))
                }
            };
            Cow::Owned(match (cause.setting(), cause.database_switch()) {
                (Some(setting), _) => format!("{named} by {setting}"),
                (None, Some(switch)) => {
                    format!("{named} by the databases' switch {switch}")
                }
                (None, None) => named,
            })
        }
    }
}

fn finding_record(finding: &NotScanned) -> Value {
    let mut entry = Map::new();
    match finding {
        NotScanned::Limit {
            limit,
            setting,
            content,
            ..
        } => {
            entry.insert("kind".to_owned(), json!(content.name()));
            entry.insert("limit".to_owned(), json!(limit));
            if let Some(setting) = setting {
                entry.insert("setting".to_owned(), json!(setting));
            }
        }
        NotScanned::Content { what, cause } => {
            entry.insert("kind".to_owned(), json!("not-scanned"));
            entry.insert("what".to_owned(), json!(what.name()));
            match what {
                WhatWasNotScanned::Content(_) => {}
                WhatWasNotScanned::SignatureProgram(program) => {
                    entry.insert("program".to_owned(), json!(program));
                }
                WhatWasNotScanned::Fact(fact) => {
                    entry.insert("fact".to_owned(), json!(fact));
                }
            }
            entry.insert("cause".to_owned(), json!(cause.name()));
            if let Some(setting) = cause.setting() {
                entry.insert("setting".to_owned(), json!(setting));
            }
            if let Some(switch) = cause.database_switch() {
                entry.insert("switch".to_owned(), json!(switch));
            }
        }
    }
    Value::Object(entry)
}

fn names_once_each(detections: &[DetectionName]) -> impl Iterator<Item = &str> {
    let mut seen = BTreeSet::new();
    detections
        .iter()
        .map(DetectionName::as_str)
        .filter(move |name| seen.insert(*name))
}

fn write_detections(line: &mut String, detections: &[DetectionName]) {
    write_between(
        line,
        " ",
        names_once_each(detections).map(escaped_for_text),
        "",
    );
}

fn escaped_for_text(text: &str) -> String {
    text.chars().fold(String::new(), |mut escaped, character| {
        if character == '\\' || character == '"' {
            escaped.push('\\');
            escaped.push(character);
        } else if acted_on_by_a_terminal(character) {
            let _ = write!(escaped, "\\u{{{:x}}}", u32::from(character));
        } else {
            escaped.push(character);
        }
        escaped
    })
}

fn text_of_path(path: &Path) -> String {
    let mut text =
        path.as_os_str()
            .as_bytes()
            .utf8_chunks()
            .fold(String::from('"'), |mut text, chunk| {
                text.push_str(&escaped_for_text(chunk.valid()));
                for byte in chunk.invalid() {
                    let _ = write!(text, "\\x{byte:02x}");
                }
                text
            });
    text.push('"');
    text
}

#[must_use]
pub fn image_digest(image: &Image<'_>) -> String {
    lowercase_hex(image.digest())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::collections::BTreeMap;

    use debar_platform::input::{FileChange, PartOfTheFileState};
    use debar_platform::spill::{SpillSetupError, SpillWriteError};

    use super::*;

    const HOSTILE: &str = "a\nb\u{1b}[31m\u{202e}\u{9b}\u{7f}\u{2028}\u{2029}\"c";

    fn choices_of_the_schema(
        schema: &Value,
        pointer: &str,
        found: &mut BTreeMap<String, BTreeSet<String>>,
    ) {
        match schema {
            Value::Object(fields) => {
                if let Some(choices) = fields.get("enum").and_then(Value::as_array) {
                    let words = choices.iter().filter_map(Value::as_str);
                    found.insert(pointer.to_owned(), words.map(str::to_owned).collect());
                }
                for (field, held) in fields {
                    choices_of_the_schema(held, &format!("{pointer}/{field}"), found);
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    choices_of_the_schema(item, &format!("{pointer}/{index}"), found);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn the_result_line_schema_lists_exactly_the_values_each_enumerated_field_is_written_with() {
        let schema: Value =
            serde_json::from_str(include_str!("../../../specs/scan-result-line.schema.json"))
                .unwrap();
        let mut listed = BTreeMap::new();
        choices_of_the_schema(&schema, "", &mut listed);
        let written: BTreeMap<String, BTreeSet<String>> = [
            ("/properties/verdict", FileVerdict::WRITTEN),
            ("/properties/confinement", ConfinementInForce::WRITTEN),
            ("/$defs/finding/properties/kind", Content::WRITTEN),
            ("/$defs/finding/properties/cause", CauseWord::WRITTEN),
            ("/$defs/error/properties/kind", FileErrorKind::WRITTEN),
            (
                "/$defs/file_left_out/properties/cause",
                LeftOutBecause::WRITTEN,
            ),
            ("/$defs/skipped/properties/reason", SkipReason::WRITTEN),
        ]
        .into_iter()
        .map(|(field, words)| {
            let words = words.iter().map(|word| (*word).to_owned());
            (field.to_owned(), words.collect())
        })
        .collect();
        assert_eq!(listed, written);
    }

    fn provenance() -> Provenance {
        Provenance {
            image: String::new(),
            image_from_a_shared_folder: false,
            settings: String::new(),
            confinement: ConfinementInForce::Confined,
            newer_image_refused: None,
            signatures_left_out: None,
        }
    }

    fn left_out_of(files: u64) -> SignaturesLeftOut {
        let mut image = debar_image::ImageBuilder::new();
        image.record_signatures_left_out(
            (0..files)
                .map(|file| debar_image::SignaturesLeftOut {
                    file: format!("{file}\n.cud"),
                    member: (file == 1).then(|| "own.ldb".to_owned()),
                    holds: "YARA rules".to_owned(),
                    needs: Vec::new(),
                    lines: 2,
                    signed_by_the_publisher: false,
                    because: debar_image::LeftOutBecause::NotSupported,
                })
                .collect(),
        );
        let image = image.finish().unwrap();
        SignaturesLeftOut::recorded_in(&Image::open(&image).unwrap())
            .unwrap()
            .unwrap()
    }

    fn written(left_out: SignaturesLeftOut) -> (Value, String) {
        let provenance = Provenance {
            signatures_left_out: Some(left_out),
            ..provenance()
        };
        let result = FileResult::Scanned {
            path: PathBuf::from("a"),
            verdict: FileVerdict::Clean,
            detections: Vec::new(),
            not_scanned: Vec::new(),
        };
        (
            serde_json::from_str(&json_line(&result, &provenance)).unwrap(),
            text_line(&result, &provenance),
        )
    }

    #[test]
    fn a_result_counts_every_file_left_out_and_names_the_first_three() {
        let (record, text) = written(left_out_of(5_000));

        let left_out = &record["signatures_left_out"];
        assert_eq!(
            (&left_out["files"], &left_out["lines"]),
            (&json!(5_000), &json!(10_000))
        );
        assert_eq!(
            left_out["first"],
            json!([
                { "file": "0\n.cud", "holds": "YARA rules", "lines": 2, "cause": "not-supported" },
                { "file": "1\n.cud:own.ldb", "holds": "YARA rules", "lines": 2, "cause": "not-supported" },
                { "file": "2\n.cud", "holds": "YARA rules", "lines": 2, "cause": "not-supported" },
            ])
        );
        assert!(record.to_string().len() < 1_000, "{record}");
        assert!(
            text.ends_with(
                "[signatures left out: 0\\u{a}.cud (YARA rules), 1\\u{a}.cud:own.ldb (YARA rules), 2\\u{a}.cud (YARA rules) and 4997 more; 5000 files, 10000 lines, listed in the account written when the image was compiled]"
            ),
            "{text}"
        );
    }

    #[test]
    fn a_result_names_every_file_left_out_when_there_are_few() {
        let (record, text) = written(left_out_of(1));

        assert_eq!(record["signatures_left_out"]["files"], 1);
        assert!(
            text.ends_with(
                "[signatures left out: 0\\u{a}.cud (YARA rules); 1 file, 2 lines, listed in the account written when the image was compiled]"
            ),
            "{text}"
        );
    }

    #[test]
    fn each_cause_the_scan_core_gives_is_written_under_the_name_the_records_carry() {
        use debar_scan::NotScannedCause as Given;

        let written: Vec<(&str, Option<String>)> = [
            Given::NotBuilt,
            Given::Encrypted,
            Given::Limit,
            Given::ProgramFault,
            Given::ProgramStop,
            Given::Damage,
            Given::Unsupported,
            Given::SwitchedOff(SwitchedOff::PictureHashes),
            Given::SwitchedOff(SwitchedOff::SignaturePrograms),
            Given::SwitchedOff(SwitchedOff::UnsignedPrograms),
        ]
        .into_iter()
        .map(NotScannedCause::of)
        .map(|cause| (cause.name(), cause.setting()))
        .collect();

        assert_eq!(
            written,
            [
                ("not-built", None),
                ("encrypted", None),
                ("limit", None),
                ("program-fault", None),
                ("program-stop", None),
                ("damage", None),
                ("unsupported", None),
                ("setting", setting_named(SettingId::PictureHashes)),
                ("setting", setting_named(SettingId::Programs)),
                ("setting", setting_named(SettingId::UnsignedPrograms)),
            ]
        );
    }

    #[test]
    fn each_content_the_scan_core_leaves_unscanned_is_written_under_the_name_the_records_carry() {
        use debar_scan::WhatWasNotScanned as Given;

        let named: Vec<&str> = [
            Given::Content("rar-archive"),
            Given::SignatureProgram("program".to_owned()),
            Given::Fact("picture-fingerprint"),
        ]
        .iter()
        .map(|what| WhatWasNotScanned::of(what).name())
        .collect();

        assert_eq!(named, ["rar-archive", "signature-program", "fact"]);
    }

    #[test]
    fn a_result_names_a_newer_image_refused_beside_the_image_in_use() {
        let result = FileResult::Skipped {
            path: PathBuf::from("p"),
            reason: SkipReason::Link,
        };
        let refused = Provenance {
            image: "in-use".to_owned(),
            newer_image_refused: Some(HOSTILE.to_owned()),
            ..provenance()
        };
        let parsed: Value = serde_json::from_str(&json_line(&result, &refused)).unwrap();
        assert_eq!(parsed["image"], "in-use");
        assert_eq!(parsed["newer_image_refused"], HOSTILE);
        let text = text_line(&result, &refused);
        assert!(text.contains("[image in-use, "), "{text}");
        assert!(text.contains("[newer image refused: "), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
        let unrefused: Value = serde_json::from_str(&json_line(&result, &provenance())).unwrap();
        assert!(unrefused.get("newer_image_refused").is_none());
    }

    #[test]
    fn a_result_says_when_its_image_is_mapped_in_place_from_a_shared_folder() {
        let result = FileResult::Skipped {
            path: PathBuf::from("p"),
            reason: SkipReason::Link,
        };
        let shared = Provenance {
            image_from_a_shared_folder: true,
            ..provenance()
        };
        let parsed: Value = serde_json::from_str(&json_line(&result, &shared)).unwrap();
        assert_eq!(parsed["image_from_a_shared_folder"], true);
        assert!(
            text_line(&result, &shared).contains("[image mapped in place from a shared folder]")
        );
        let local: Value = serde_json::from_str(&json_line(&result, &provenance())).unwrap();
        assert!(local.get("image_from_a_shared_folder").is_none());
        assert!(!text_line(&result, &provenance()).contains("shared folder"));
    }

    #[test]
    fn a_json_line_escapes_every_character_a_terminal_acts_on() {
        let result = FileResult::Failed {
            path: PathBuf::from(HOSTILE),
            kind: FileErrorKind::Unopenable,
            message: HOSTILE.to_owned(),
            retryable: false,
            detected: false,
            detections: Vec::new(),
            not_scanned: Vec::new(),
        };
        let line = json_line(&result, &provenance());
        assert!(!line.chars().any(acted_on_by_a_terminal), "{line}");
        let parsed: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["path"], HOSTILE);
        assert_eq!(parsed["error"]["message"], HOSTILE);
    }

    #[test]
    fn a_text_line_quotes_its_path_and_escapes_what_could_mislead() {
        use std::ffi::OsStr;
        let path = PathBuf::from(OsStr::from_bytes(b"a\\b\n\"x: detected\xff"));
        assert_eq!(text_of_path(&path), "\"a\\\\b\\u{a}\\\"x: detected\\xff\"");
        let result = FileResult::Failed {
            path: PathBuf::from("p"),
            kind: FileErrorKind::Unopenable,
            message: HOSTILE.to_owned(),
            retryable: false,
            detected: false,
            detections: Vec::new(),
            not_scanned: Vec::new(),
        };
        assert!(
            !text_line(&result, &provenance())
                .chars()
                .any(acted_on_by_a_terminal)
        );
    }

    #[test]
    fn no_field_of_a_text_line_carries_a_character_a_terminal_acts_on() {
        let result = FileResult::Failed {
            path: PathBuf::from(HOSTILE),
            kind: FileErrorKind::ScanFailed,
            message: HOSTILE.to_owned(),
            retryable: true,
            detected: true,
            detections: vec![HOSTILE.into()],
            not_scanned: vec![
                NotScanned::Limit {
                    limit: "file-size",
                    setting: Some(HOSTILE.to_owned()),
                    content: Content::Required,
                    part: None,
                },
                NotScanned::Content {
                    what: WhatWasNotScanned::SignatureProgram(HOSTILE.to_owned()),
                    cause: NotScannedCause::ProgramFault,
                },
            ],
        };
        let hostile = Provenance {
            image: HOSTILE.to_owned(),
            settings: HOSTILE.to_owned(),
            newer_image_refused: Some(HOSTILE.to_owned()),
            ..provenance()
        };
        let line = text_line(&result, &hostile);
        assert!(!line.chars().any(acted_on_by_a_terminal), "{line}");
    }

    #[test]
    fn a_scan_that_failed_after_a_detection_is_detected_and_keeps_its_error_and_limits_reached() {
        let result = FileResult::Failed {
            path: PathBuf::from("p"),
            kind: FileErrorKind::ScanFailed,
            message: "failed".to_owned(),
            retryable: false,
            detected: true,
            detections: vec!["Found".into()],
            not_scanned: vec![NotScanned::Limit {
                limit: "file-size",
                setting: Some("limits.file-size".to_owned()),
                content: Content::Required,
                part: None,
            }],
        };
        assert_eq!(result.outcome(), Outcome::Detected);
        let parsed: Value = serde_json::from_str(&json_line(&result, &provenance())).unwrap();
        assert_eq!(parsed["verdict"], "detected");
        assert_eq!(parsed["error"]["kind"], "scan-failed");
        assert_eq!(parsed["detections"][0]["name"], "Found");
        assert_eq!(parsed["findings"][0]["limit"], "file-size");
        assert_eq!(parsed["findings"][0]["setting"], "limits.file-size");
        assert_eq!(
            text_line(&result, &provenance()),
            "\"p\": detected Found (error: failed) (not scanned: limits.file-size) [image , settings , confined]"
        );
    }

    #[test]
    fn a_scan_that_failed_after_detections_no_room_held_is_detected_and_names_the_setting() {
        let changed =
            InputError::ChangedWhileScanned(FileChange::StateDiffers(PartOfTheFileState::Size));

        let result = failed_by_input(
            PathBuf::from("p"),
            &changed,
            BeforeTheFailure {
                detected: true,
                detections: Vec::new(),
                not_scanned: vec![NotScanned::Limit {
                    limit: "results",
                    setting: Some("memory.results".to_owned()),
                    content: Content::Listing,
                    part: None,
                }],
            },
        );

        assert_eq!(result.outcome(), Outcome::Detected);
        assert_eq!(
            json_line(&result, &provenance()),
            format!(
                "{{\"confinement\":\"confined\",\"detections\":[],\"error\":{{\"kind\":\"changed-while-scanned\",\"message\":\"{changed}\",\"retryable\":false}},\"findings\":[{{\"kind\":\"not-listed\",\"limit\":\"results\",\"setting\":\"memory.results\"}}],\"image\":\"\",\"path\":\"p\",\"settings\":\"\",\"verdict\":\"detected\"}}"
            )
        );
        assert_eq!(
            text_line(&result, &provenance()),
            format!(
                "\"p\": detected (error: {changed}) (not listed: memory.results) [image , settings , confined]"
            )
        );
    }

    #[test]
    fn a_spill_the_disk_has_no_room_for_is_a_retryable_spill_disk_full_failure() {
        let fault = StoreFault::SpillNotWritten(SpillWriteError::DiskFull {
            reason: std::io::Error::from(std::io::ErrorKind::StorageFull),
        });

        let result = failed_in_the_store(PathBuf::from("p"), &fault, BeforeTheFailure::default());

        let parsed: Value = serde_json::from_str(&json_line(&result, &provenance())).unwrap();
        assert_eq!(parsed["error"]["kind"], "spill-disk-full");
        assert_eq!(parsed["error"]["retryable"], true);
    }

    #[test]
    fn a_file_changed_while_it_was_scanned_is_a_retryable_failure() {
        let changed =
            InputError::ChangedWhileScanned(FileChange::StateDiffers(PartOfTheFileState::Size));

        let result = failed_by_input(PathBuf::from("p"), &changed, BeforeTheFailure::default());

        let parsed: Value = serde_json::from_str(&json_line(&result, &provenance())).unwrap();
        assert_eq!(parsed["error"]["kind"], "changed-while-scanned");
        assert_eq!(parsed["error"]["retryable"], true);
    }

    #[test]
    fn a_file_detected_and_then_changed_is_detected_naming_the_change() {
        let changed =
            InputError::ChangedWhileScanned(FileChange::StateDiffers(PartOfTheFileState::Size));

        let result = failed_by_input(
            PathBuf::from("p"),
            &changed,
            BeforeTheFailure {
                detected: true,
                detections: vec!["Found".into()],
                not_scanned: Vec::new(),
            },
        );

        assert_eq!(result.outcome(), Outcome::Detected);
        assert_eq!(result.detections(), vec!["Found"]);
        let parsed: Value = serde_json::from_str(&json_line(&result, &provenance())).unwrap();
        assert_eq!(parsed["verdict"], "detected");
        assert_eq!(parsed["detections"][0]["name"], "Found");
        assert_eq!(parsed["error"]["kind"], "changed-while-scanned");
        assert_eq!(parsed["error"]["retryable"], false);
    }

    const TOO_MANY_FILES_OPEN_IN_THE_SYSTEM: i32 = 23;
    const TOO_MANY_FILES_OPEN_IN_THE_PROCESS: i32 = 24;

    #[test]
    fn a_spill_file_the_process_has_no_descriptor_left_for_is_a_retryable_spill_short_failure() {
        for limit in [
            TOO_MANY_FILES_OPEN_IN_THE_PROCESS,
            TOO_MANY_FILES_OPEN_IN_THE_SYSTEM,
        ] {
            let fault = StoreFault::SpillNotSetUp(SpillSetupError::SpillFile {
                path: PathBuf::from("spill"),
                reason: std::io::Error::from_raw_os_error(limit),
            });

            let result =
                failed_in_the_store(PathBuf::from("p"), &fault, BeforeTheFailure::default());

            let parsed: Value = serde_json::from_str(&json_line(&result, &provenance())).unwrap();
            assert_eq!(parsed["error"]["kind"], "spill-short");
            assert_eq!(parsed["error"]["retryable"], true);
        }
    }

    #[test]
    fn a_retryable_failure_after_a_detection_has_no_verdict_and_marks_its_detections_partial() {
        let result = FileResult::Failed {
            path: PathBuf::from("p"),
            kind: FileErrorKind::SpillDiskFull,
            message: "full".to_owned(),
            retryable: true,
            detected: true,
            detections: vec!["Found".into()],
            not_scanned: Vec::new(),
        };
        assert_eq!(result.outcome(), Outcome::Error);
        let parsed: Value = serde_json::from_str(&json_line(&result, &provenance())).unwrap();
        assert!(parsed.get("verdict").is_none(), "{parsed}");
        assert_eq!(parsed["partial"], true);
        assert_eq!(parsed["error"]["kind"], "spill-disk-full");
        assert_eq!(parsed["error"]["retryable"], true);
        assert_eq!(parsed["detections"][0]["name"], "Found");
        assert_eq!(
            text_line(&result, &provenance()),
            "\"p\": error: full (partial: Found) [image , settings , confined]"
        );
    }

    #[test]
    fn detected_outranks_an_error_which_outranks_incomplete() {
        assert!(Outcome::Detected > Outcome::Error);
        assert!(Outcome::Error > Outcome::Incomplete);
        assert!(Outcome::Incomplete > Outcome::Skipped);
        assert!(Outcome::Skipped > Outcome::Clean);
    }
}
