use std::fmt;

use debar_formats::{Fact, Limit, StoreFault};
use debar_image::{ImageError, ObjectKind};
use debar_matching::{ContainerEntryError, LinkCheckError, PatternScanError, StopReason};
use debar_platform::input::InputError;

use crate::detection_name::DetectionName;
use crate::not_scanned::ContentNotScanned;
use crate::typing::TypingError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LayerId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    NothingFound,
    NotWhollyScanned,
    Trusted,
    StrongIndicator,
    PotentiallyUnwanted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reported {
    pub name: DetectionName,
    pub layer: LayerId,
    pub object: LayerId,
    pub made: MadeOrder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MadeOrder(pub(crate) usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitEvent {
    pub limit: Limit,
    pub layer: LayerId,
    pub declined_trust_only: bool,
    pub omitted: OmittedContent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OmittedContent {
    Required,
    Extra,
    Listing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectFact {
    pub layer: LayerId,
    pub fact: Fact,
}

#[derive(Debug)]
pub enum ScanFailure {
    Input(InputError),
    Image(ImageError),
    Patterns(PatternScanError),
    Typing(TypingError),
    KindNotDescribed(ObjectKind),
    ContainerEntries(ContainerEntryError),
    PartOutsideItsObject {
        offset: u64,
        length: u64,
        object_length: u64,
    },
    ProducedBeyondRoom {
        held: u64,
        room: u64,
    },
    ModuleOutputsBeyondBound {
        most: u64,
    },
    Store(StoreFault),
    Stopped(StopReason),
}

impl fmt::Display for ScanFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(error) => write!(formatter, "{error}"),
            Self::Image(error) => write!(formatter, "cannot use the image: {error}"),
            Self::Patterns(error) => write!(formatter, "cannot match the patterns: {error}"),
            Self::Typing(error) => write!(formatter, "cannot type the object: {error}"),
            Self::KindNotDescribed(kind) => {
                write!(formatter, "the image does not describe the kind {kind:?}")
            }
            Self::ContainerEntries(error) => {
                write!(formatter, "cannot test a container entry: {error}")
            }
            Self::PartOutsideItsObject {
                offset,
                length,
                object_length,
            } => write!(
                formatter,
                "a format module gave a part of {length} bytes at {offset}, beyond the {object_length} bytes of its object"
            ),
            Self::ProducedBeyondRoom { held, room } => write!(
                formatter,
                "a format module produced a buffer holding {held} bytes where {room} bytes were left to it"
            ),
            Self::ModuleOutputsBeyondBound { most } => write!(
                formatter,
                "the containers of one scan gave more than {most} records"
            ),
            Self::Store(fault) => write!(formatter, "{fault}"),
            Self::Stopped(StopReason::ShuttingDown) => {
                write!(
                    formatter,
                    "the scan was stopped because Debar is shutting down"
                )
            }
            Self::Stopped(StopReason::ScanWallTime) => {
                write!(formatter, "the scan was stopped past its wall-clock time")
            }
        }
    }
}

impl std::error::Error for ScanFailure {}

impl ScanFailure {
    pub(crate) const fn leaves_out_only_what_was_to_be_kept(&self) -> bool {
        matches!(
            self,
            Self::Store(StoreFault::SpillNotSetUp(_) | StoreFault::SpillNotWritten(_))
        )
    }

    pub(crate) const fn ends_only_the_object_it_came_from(&self) -> bool {
        match self {
            Self::PartOutsideItsObject { .. }
            | Self::ProducedBeyondRoom { .. }
            | Self::ModuleOutputsBeyondBound { .. } => true,
            Self::Input(error) | Self::Patterns(PatternScanError::Input(error)) => {
                error.ends_only_the_object_read()
            }
            Self::Patterns(
                PatternScanError::Image(_)
                | PatternScanError::Group(_)
                | PatternScanError::Kinds(_)
                | PatternScanError::KindNotDescribed(_)
                | PatternScanError::NoTypeRecognition
                | PatternScanError::MoreBytesThanDeclared { .. }
                | PatternScanError::FewerBytesThanDeclared { .. }
                | PatternScanError::ReleasedBeforeProbed { .. }
                | PatternScanError::SecondPassNotRun
                | PatternScanError::WholeObjectNotGiven,
            )
            | Self::Image(_)
            | Self::Typing(_)
            | Self::KindNotDescribed(_)
            | Self::ContainerEntries(_)
            | Self::Store(_)
            | Self::Stopped(_) => false,
        }
    }

    pub(crate) const fn ends_only_a_reading_after_all_else(&self) -> bool {
        self.ends_only_the_object_it_came_from()
            || self.is_work_spent()
            || matches!(
                self,
                Self::Store(_)
                    | Self::Input(InputError::SpillUnreadable(_))
                    | Self::Patterns(PatternScanError::Input(InputError::SpillUnreadable(_)))
            )
    }

    pub(crate) const fn is_work_spent(&self) -> bool {
        matches!(
            self,
            Self::Input(InputError::WorkSpent)
                | Self::Patterns(PatternScanError::Input(InputError::WorkSpent))
        )
    }

    pub(crate) const fn leaves_the_scanned_file_unconfirmed(&self) -> bool {
        matches!(
            self,
            Self::Input(
                InputError::ChangedWhileScanned(_)
                    | InputError::LongerThanStated { .. }
                    | InputError::StateUnreadable { .. }
            )
        )
    }

    pub(crate) const fn reached_examining_the_certificate_table(
        &self,
    ) -> FailureOfTheTableExamination {
        match self {
            Self::Input(_) | Self::ModuleOutputsBeyondBound { .. } => {
                FailureOfTheTableExamination::DeclinesTrust
            }
            Self::Patterns(error) | Self::Typing(TypingError::Patterns(error)) => {
                pattern_failure_of_the_table_examination(error)
            }
            Self::Image(_)
            | Self::Typing(
                TypingError::Image(_)
                | TypingError::Kinds(_)
                | TypingError::Magic(_)
                | TypingError::NoKinds,
            )
            | Self::KindNotDescribed(_)
            | Self::ContainerEntries(_)
            | Self::PartOutsideItsObject { .. }
            | Self::ProducedBeyondRoom { .. }
            | Self::Store(_)
            | Self::Stopped(_) => FailureOfTheTableExamination::ReachesTheCaller,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailureOfTheTableExamination {
    DeclinesTrust,
    ReachesTheCaller,
}

const fn pattern_failure_of_the_table_examination(
    error: &PatternScanError,
) -> FailureOfTheTableExamination {
    match error {
        PatternScanError::Input(_) => FailureOfTheTableExamination::DeclinesTrust,
        PatternScanError::Image(_)
        | PatternScanError::Group(_)
        | PatternScanError::Kinds(_)
        | PatternScanError::KindNotDescribed(_)
        | PatternScanError::NoTypeRecognition
        | PatternScanError::MoreBytesThanDeclared { .. }
        | PatternScanError::FewerBytesThanDeclared { .. }
        | PatternScanError::ReleasedBeforeProbed { .. }
        | PatternScanError::SecondPassNotRun
        | PatternScanError::WholeObjectNotGiven => FailureOfTheTableExamination::ReachesTheCaller,
    }
}

impl From<InputError> for ScanFailure {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

impl From<ImageError> for ScanFailure {
    fn from(error: ImageError) -> Self {
        Self::Image(error)
    }
}

impl From<PatternScanError> for ScanFailure {
    fn from(error: PatternScanError) -> Self {
        match error {
            PatternScanError::Input(error) => Self::Input(error),
            error => Self::Patterns(error),
        }
    }
}

impl From<LinkCheckError> for ScanFailure {
    fn from(error: LinkCheckError) -> Self {
        match error {
            LinkCheckError::Image(error) => Self::Image(error),
            LinkCheckError::Input(error) => Self::Input(error),
        }
    }
}

impl From<ContainerEntryError> for ScanFailure {
    fn from(error: ContainerEntryError) -> Self {
        match error {
            ContainerEntryError::Input(error) => Self::Input(error),
            error => Self::ContainerEntries(error),
        }
    }
}

impl From<TypingError> for ScanFailure {
    fn from(error: TypingError) -> Self {
        Self::Typing(error)
    }
}

#[derive(Debug)]
pub enum Completion {
    Complete,
    LimitReached,
    Incomplete(ScanFailure),
}

#[derive(Debug)]
pub struct ScanReport {
    pub verdict: Verdict,
    pub reported: Vec<Reported>,
    pub completion: Completion,
    pub limits: Vec<LimitEvent>,
    pub facts: Vec<ObjectFact>,
    pub not_scanned: Vec<ContentNotScanned>,
    pub work_spent: u64,
    pub work_spent_on_extra_content: u64,
    pub pages_opened_from_the_spill: u64,
    pub most_bytes_kept: u64,
    pub most_extra_bytes_held: u64,
}
