use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use debar_image::{
    DECLARED_LENGTH_PREFIX_BYTES, DEFAULT_PROGRAM_PROOF_DATABASE_STEPS,
    DEFAULT_SECURITY_CATALOGUE_STEPS, declared_image_length,
};
use debar_matching::UnwantedCategories;
use debar_platform::filesystem::{FileNotTrusted, read_file_no_other_user_may_write};
use debar_platform::mapped_file::{DeclaredLength, MappingRules, Overlay, SharedFolder};
use debar_platform::spill::STEP_BYTES;
use debar_platform::threads::{ThreadCount, cores_available};
use debar_platform::walk::WalkRules;
use debar_scan::{
    CertificateTrust, Facts, Limits, Matching, ObjectSteps, PictureHashes, ReadAhead, ScanSettings,
    ScanTime, SignaturePrograms, UnsignedPrograms,
};
use debar_updater::{ExpiredCertificates, MirrorSettings, UpdateSettings};
use sha2::{Digest as _, Sha256};
use std::time::Duration;
use toml::{Table, Value as TomlValue};

use crate::auto_from_the_environment::{
    AutoFromTheEnvironment, AutoUnresolved, BudgetTaken, Environment, READY_PROCESS_BYTES,
    ResolvedFromTheEnvironment, ThisProcess, WhenUnreadable,
    seven_eighths_beyond_the_ready_process,
};
use crate::comparison_report::lowercase_hex;
use crate::following::Followed;
use crate::most_scans_at_once::{MostScansAtOnce, ScansAtOnceSetBy};
use crate::setting_values::{
    Amount, MOST_SCANS_AT_ONCE, MemoryBudget, OutputFormat, SpillSpace, Threads, Value,
    ValueNotTaken, WebAddress, WrittenValue,
};
use crate::settings_table::{
    Bound, CHECKS_WITHIN_THE_KEEP_TIME, DEFAULT_ATTEMPTS, DEFAULT_COMPILE_MEMORY,
    DEFAULT_COMPILE_TIME_MILLISECONDS, DEFAULT_CONNECT_TIMEOUT_MILLISECONDS, DEFAULT_DOWNLOAD_SIZE,
    DEFAULT_DOWNLOAD_TIME_MILLISECONDS, DEFAULT_IMAGE_CHECK_INTERVAL_MILLISECONDS,
    DEFAULT_IMAGE_COPY_DIRECTORY, DEFAULT_IMAGE_PATH, DEFAULT_IMAGE_SIZE, DEFAULT_KEEP_PREVIOUS,
    DEFAULT_KEEP_REPLACED_IMAGES_FOR_MILLISECONDS, DEFAULT_LARGEST_IMAGE_COPIED,
    DEFAULT_MAX_AGE_MILLISECONDS, DEFAULT_RECEIVE_TIMEOUT_MILLISECONDS, DEFAULT_SPILL_DIRECTORY,
    DEFAULT_UPDATE_DIRECTORY, DEFAULT_WALK_DEPTH, DEFAULT_WALK_ENTRIES, ENVIRONMENT_PREFIX,
    LARGEST_COMPILE_MEMORY, LARGEST_DOWNLOAD_SIZE, LARGEST_IMAGE_SIZE, PerRequest, SCOPE_SEPARATOR,
    SETTINGS_NO_LONGER_TAKEN, Setting, SettingId, settings_table,
};

#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSettings {
    pub output_format: OutputFormat,
    pub scans_at_once: Threads,
    pub walk_rules: WalkRules,
    pub spill_directory: PathBuf,
    pub image_copy_directory: PathBuf,
    pub image_largest_copied: u64,
    pub image_overlay: Overlay,
    pub image_check_interval: Option<Duration>,
    pub shared_image_folder: SharedFolder,
    pub confinement_required: bool,
    pub memory_budget: Option<u64>,
    pub spill_check_at_start: bool,
}

impl CommandSettings {
    pub(crate) fn scans_at_once(&self) -> ThreadCount {
        match self.scans_at_once {
            Threads::Count(count) => ThreadCount::from(count),
            Threads::Auto => ThreadCount::new(cores_available().get().min(MOST_SCANS_AT_ONCE))
                .unwrap_or(ThreadCount::ONE),
        }
    }

    #[must_use]
    pub fn mapping_rules(&self) -> MappingRules<'_> {
        MappingRules {
            copy_directory: &self.image_copy_directory,
            largest_copied: self.image_largest_copied,
            declared_length: IMAGE_DECLARED_LENGTH,
            overlay: self.image_overlay,
            shared_folder: self.shared_image_folder,
        }
    }
}

pub(crate) const IMAGE_DECLARED_LENGTH: DeclaredLength = DeclaredLength {
    prefix_bytes: DECLARED_LENGTH_PREFIX_BYTES,
    of: declared_image_length,
};

#[allow(clippy::too_many_lines)]
fn apply_to_command(id: SettingId, value: Value, command: &mut CommandSettings) {
    match (id, value) {
        (SettingId::OutputFormat, Value::OutputFormat(format)) => command.output_format = format,
        (SettingId::ScansAtOnce, Value::Threads(threads)) => command.scans_at_once = threads,
        (SettingId::WalkDepth, Value::Count(levels)) => command.walk_rules.deepest_level = levels,
        (SettingId::WalkEntries, Value::Amount(amount)) => {
            command.walk_rules.most_entries = amount.limit();
        }
        (SettingId::WalkOneFilesystem, Value::Switch(on)) => command.walk_rules.one_filesystem = on,
        (SettingId::WalkFollowFileLinks, Value::Switch(on)) => {
            command.walk_rules.follow_file_links = on;
        }
        (SettingId::WalkFollowDirectoryLinks, Value::Switch(on)) => {
            command.walk_rules.follow_directory_links = on;
        }
        (SettingId::WalkExclude, Value::ExcludedPaths(excluded)) => {
            command.walk_rules.excluded = Some(excluded.for_the_walk());
        }
        (SettingId::WalkExclude, Value::Absent) => command.walk_rules.excluded = None,
        (SettingId::MemoryBudget, Value::MemoryBudget(budget)) => {
            command.memory_budget = match budget {
                MemoryBudget::Bounded(bytes) => Some(bytes),
                MemoryBudget::Unbounded | MemoryBudget::FromTheEnvironment => None,
            };
        }
        (SettingId::SpillDirectory, Value::Path(path)) => command.spill_directory = path,
        (SettingId::ImageCopyDirectory, Value::Path(path)) => {
            command.image_copy_directory = path;
        }
        (SettingId::ImageLargestCopied, Value::Amount(amount)) => {
            if let Some(largest) = amount.limit() {
                command.image_largest_copied = largest;
            }
        }
        (SettingId::ImageMapOverlayInPlace, Value::Switch(on)) => {
            command.image_overlay = overlay_as_vouched(on);
        }
        (SettingId::ImageCheckInterval, Value::Amount(amount)) => {
            command.image_check_interval = amount.limit().map(Duration::from_millis);
        }
        (SettingId::ConfinementRequired, Value::Switch(required)) => {
            command.confinement_required = required;
        }
        (SettingId::SpillCheckAtStart, Value::Switch(on)) => command.spill_check_at_start = on,
        (SettingId::SharedImageFolder, Value::Switch(declared)) => {
            command.shared_image_folder = shared_folder_as_declared(declared);
        }
        (
            SettingId::OutputFormat
            | SettingId::ScansAtOnce
            | SettingId::WalkDepth
            | SettingId::WalkEntries
            | SettingId::WalkOneFilesystem
            | SettingId::WalkFollowFileLinks
            | SettingId::WalkFollowDirectoryLinks
            | SettingId::WalkExclude
            | SettingId::SpillDirectory
            | SettingId::SpillSpace
            | SettingId::SpillCheckAtStart
            | SettingId::ImageCopyDirectory
            | SettingId::ImageLargestCopied
            | SettingId::ImageMapOverlayInPlace
            | SettingId::ImageCheckInterval
            | SettingId::SharedImageFolder
            | SettingId::SkipUnsupportedSignatures
            | SettingId::AllowExpiredDatabaseCertificates
            | SettingId::ConfinementRequired
            | SettingId::MemoryBudget,
            Value::Amount(_)
            | Value::Count(_)
            | Value::Depth(_)
            | Value::Switch(_)
            | Value::OutputFormat(_)
            | Value::Threads(_)
            | Value::SpillSpace(_)
            | Value::Path(_)
            | Value::Absent
            | Value::Versions(_)
            | Value::DatabaseNames(_)
            | Value::Moment(_)
            | Value::WebAddresses(_)
            | Value::WebAddress(_)
            | Value::ExcludedPaths(_)
            | Value::MemoryBudget(_)
            | Value::OfAnotherSetting,
        )
        | (
            SettingId::FileSize
            | SettingId::ScanSize
            | SettingId::Objects
            | SettingId::Depth
            | SettingId::ScanWork
            | SettingId::CertificateTrustWork
            | SettingId::DecodedScriptSize
            | SettingId::RegularExpressionObjectSize
            | SettingId::NormalisedPageSize
            | SettingId::PageWithoutTagsSize
            | SettingId::NormalisedTextSize
            | SettingId::ExcessContainerRecords
            | SettingId::ReadsPerScannedByte
            | SettingId::SectionHashBytesPerObjectByte
            | SettingId::IconGroupEntries
            | SettingId::ExecutableImports
            | SettingId::RtfObjectDataDepth
            | SettingId::RegularExpressionSteps
            | SettingId::RegularExpressionChoices
            | SettingId::RegularExpressionStack
            | SettingId::WholeObjectBytes
            | SettingId::SecondPassPrograms
            | SettingId::WaitingCandidates
            | SettingId::HeldTypeFinds
            | SettingId::ResultsMemory
            | SettingId::ProducedBytes
            | SettingId::ReadAhead
            | SettingId::CertificateTrustMemory
            | SettingId::ContainerReading
            | SettingId::Decoder
            | SettingId::ExtraContent
            | SettingId::ExtraContentObjects
            | SettingId::ExtraContentWork
            | SettingId::DecodedSolidArchiveSize
            | SettingId::EveryMatch
            | SettingId::PotentiallyUnwanted
            | SettingId::HeuristicPrecedence
            | SettingId::RawOnly
            | SettingId::CertificateValidityTime
            | SettingId::CertificateTrust
            | SettingId::ProgramWork
            | SettingId::AllProgramsWork
            | SettingId::ProgramState
            | SettingId::ProgramBuffers
            | SettingId::Programs
            | SettingId::UnsignedPrograms
            | SettingId::PictureOrScript
            | SettingId::EmbeddedExecutableSize
            | SettingId::PictureHashes
            | SettingId::MatchingState
            | SettingId::ImagePath
            | SettingId::UpdateDirectory
            | SettingId::OwnDatabases
            | SettingId::MinimumVersions
            | SettingId::OptionalDatabases
            | SettingId::MaxAge
            | SettingId::CompileMemory
            | SettingId::CompileTime
            | SettingId::DownloadSize
            | SettingId::DownloadTime
            | SettingId::Mirrors
            | SettingId::Proxy
            | SettingId::Attempts
            | SettingId::ConnectTimeout
            | SettingId::ReceiveTimeout
            | SettingId::ImageSize
            | SettingId::KeepPrevious
            | SettingId::KeepReplacedImagesFor
            | SettingId::ProgramProofDatabaseSteps
            | SettingId::SecurityCatalogueSteps,
            _,
        ) => {}
    }
}

fn overlay_as_vouched(vouched: bool) -> Overlay {
    if vouched {
        Overlay::MappedInPlace
    } else {
        Overlay::Copied
    }
}

fn shared_folder_as_declared(declared: bool) -> SharedFolder {
    if declared {
        SharedFolder::WrittenOnlyByItsPublisher
    } else {
        SharedFolder::NotDeclared
    }
}

#[allow(clippy::too_many_lines)]
fn apply_to_mirrors(id: SettingId, value: Value, mirrors: &mut MirrorSettings) {
    let as_duration = |amount: Amount| amount.limit().map_or(Duration::MAX, Duration::from_millis);
    match (id, value) {
        (SettingId::Mirrors, Value::WebAddresses(addresses)) => {
            mirrors.mirrors = addresses
                .into_iter()
                .map(WebAddress::for_the_network)
                .collect();
        }
        (SettingId::Proxy, Value::WebAddress(address)) => {
            mirrors.proxy = Some(address.for_the_network());
        }
        (SettingId::Proxy, Value::Absent) => mirrors.proxy = None,
        (SettingId::Attempts, Value::Count(attempts)) => mirrors.attempts = attempts,
        (SettingId::ConnectTimeout, Value::Amount(amount)) => {
            mirrors.connect_timeout = as_duration(amount);
        }
        (SettingId::ReceiveTimeout, Value::Amount(amount)) => {
            mirrors.receive_timeout = as_duration(amount);
        }
        (
            SettingId::FileSize
            | SettingId::ScanSize
            | SettingId::Objects
            | SettingId::Depth
            | SettingId::ScanWork
            | SettingId::DecodedScriptSize
            | SettingId::RegularExpressionObjectSize
            | SettingId::NormalisedPageSize
            | SettingId::PageWithoutTagsSize
            | SettingId::NormalisedTextSize
            | SettingId::ExcessContainerRecords
            | SettingId::ReadsPerScannedByte
            | SettingId::SectionHashBytesPerObjectByte
            | SettingId::IconGroupEntries
            | SettingId::ExecutableImports
            | SettingId::RtfObjectDataDepth
            | SettingId::RegularExpressionSteps
            | SettingId::RegularExpressionChoices
            | SettingId::RegularExpressionStack
            | SettingId::WholeObjectBytes
            | SettingId::SecondPassPrograms
            | SettingId::WaitingCandidates
            | SettingId::HeldTypeFinds
            | SettingId::ResultsMemory
            | SettingId::ProducedBytes
            | SettingId::ReadAhead
            | SettingId::Decoder
            | SettingId::ExtraContent
            | SettingId::ExtraContentObjects
            | SettingId::ExtraContentWork
            | SettingId::DecodedSolidArchiveSize
            | SettingId::EveryMatch
            | SettingId::PotentiallyUnwanted
            | SettingId::HeuristicPrecedence
            | SettingId::RawOnly
            | SettingId::ProgramWork
            | SettingId::AllProgramsWork
            | SettingId::ProgramState
            | SettingId::ProgramBuffers
            | SettingId::Programs
            | SettingId::UnsignedPrograms
            | SettingId::PictureOrScript
            | SettingId::EmbeddedExecutableSize
            | SettingId::PictureHashes
            | SettingId::MatchingState
            | SettingId::MemoryBudget
            | SettingId::OutputFormat
            | SettingId::ScansAtOnce
            | SettingId::WalkDepth
            | SettingId::WalkEntries
            | SettingId::WalkOneFilesystem
            | SettingId::WalkFollowFileLinks
            | SettingId::WalkFollowDirectoryLinks
            | SettingId::WalkExclude
            | SettingId::SpillCheckAtStart
            | SettingId::SpillDirectory
            | SettingId::SpillSpace
            | SettingId::ImagePath
            | SettingId::UpdateDirectory
            | SettingId::OwnDatabases
            | SettingId::MinimumVersions
            | SettingId::OptionalDatabases
            | SettingId::MaxAge
            | SettingId::CompileMemory
            | SettingId::CompileTime
            | SettingId::DownloadSize
            | SettingId::DownloadTime
            | SettingId::Mirrors
            | SettingId::Proxy
            | SettingId::Attempts
            | SettingId::ConnectTimeout
            | SettingId::ReceiveTimeout
            | SettingId::ImageSize
            | SettingId::KeepPrevious
            | SettingId::KeepReplacedImagesFor
            | SettingId::SharedImageFolder
            | SettingId::ProgramProofDatabaseSteps
            | SettingId::SecurityCatalogueSteps
            | SettingId::SkipUnsupportedSignatures
            | SettingId::AllowExpiredDatabaseCertificates
            | SettingId::ConfinementRequired
            | SettingId::ImageCopyDirectory
            | SettingId::ImageLargestCopied
            | SettingId::ImageMapOverlayInPlace
            | SettingId::CertificateTrustWork
            | SettingId::CertificateTrustMemory
            | SettingId::ContainerReading
            | SettingId::CertificateValidityTime
            | SettingId::CertificateTrust
            | SettingId::ImageCheckInterval,
            _,
        ) => {}
    }
}

#[allow(clippy::too_many_lines)]
fn apply_to_update(id: SettingId, value: Value, update: &mut UpdateSettings) {
    let as_duration = |amount: Amount| amount.limit().map(Duration::from_millis);
    match (id, value) {
        (SettingId::ImagePath, Value::Path(path)) => update.image_path = path,
        (SettingId::UpdateDirectory, Value::Path(path)) => update.directory = path,
        (SettingId::OwnDatabases, Value::Path(path)) => update.own_databases = Some(path),
        (SettingId::OwnDatabases, Value::Absent) => update.own_databases = None,
        (SettingId::MinimumVersions, Value::Versions(versions)) => {
            update.minimum_versions = versions;
        }
        (SettingId::OptionalDatabases, Value::DatabaseNames(names)) => {
            update.optional_databases = names;
        }
        (SettingId::MaxAge, Value::Amount(amount)) => update.max_age = as_duration(amount),
        (SettingId::CompileMemory, Value::Amount(amount)) => {
            update.compile_memory = amount.limit().unwrap_or(LARGEST_COMPILE_MEMORY);
        }
        (SettingId::CompileTime, Value::Amount(amount)) => {
            update.compile_time = as_duration(amount).unwrap_or(Duration::MAX);
        }
        (SettingId::DownloadSize, Value::Amount(amount)) => {
            update.download_size = amount.limit().unwrap_or(LARGEST_DOWNLOAD_SIZE);
        }
        (SettingId::KeepPrevious, Value::Count(count)) => update.keep_previous = count,
        (SettingId::KeepReplacedImagesFor, Value::Amount(amount)) => {
            update.keep_replaced_images_for = as_duration(amount);
        }
        (SettingId::SharedImageFolder, Value::Switch(declared)) => {
            update.shared_image_folder = declared;
        }
        (SettingId::ProgramProofDatabaseSteps, Value::Count(count)) => {
            update.program_proof_database_steps = count;
        }
        (SettingId::SecurityCatalogueSteps, Value::Count(count)) => {
            update.security_catalogue_steps = count;
        }
        (SettingId::ImageSize, Value::Amount(amount)) => {
            update.image_size = amount.limit().unwrap_or(LARGEST_IMAGE_SIZE);
        }
        (SettingId::DownloadTime, Value::Amount(amount)) => {
            update.download_time = as_duration(amount).unwrap_or(Duration::MAX);
        }
        (SettingId::SkipUnsupportedSignatures, Value::Switch(skip)) => {
            update.skip_unsupported_signatures = skip;
        }
        (SettingId::AllowExpiredDatabaseCertificates, Value::Switch(allow)) => {
            update.expired_database_certificates = if allow {
                ExpiredCertificates::Allow
            } else {
                ExpiredCertificates::Refuse
            };
        }
        (SettingId::ConfinementRequired, Value::Switch(required)) => {
            update.confinement_required = required;
        }
        (
            SettingId::ImagePath
            | SettingId::UpdateDirectory
            | SettingId::OwnDatabases
            | SettingId::MinimumVersions
            | SettingId::OptionalDatabases
            | SettingId::MaxAge
            | SettingId::CompileMemory
            | SettingId::CompileTime
            | SettingId::DownloadSize
            | SettingId::DownloadTime
            | SettingId::ImageSize
            | SettingId::KeepPrevious
            | SettingId::KeepReplacedImagesFor
            | SettingId::SharedImageFolder
            | SettingId::ProgramProofDatabaseSteps
            | SettingId::SecurityCatalogueSteps
            | SettingId::SkipUnsupportedSignatures
            | SettingId::AllowExpiredDatabaseCertificates
            | SettingId::ConfinementRequired
            | SettingId::FileSize
            | SettingId::ScanSize
            | SettingId::Objects
            | SettingId::Depth
            | SettingId::ScanWork
            | SettingId::CertificateTrustWork
            | SettingId::DecodedScriptSize
            | SettingId::RegularExpressionObjectSize
            | SettingId::NormalisedPageSize
            | SettingId::PageWithoutTagsSize
            | SettingId::NormalisedTextSize
            | SettingId::ExcessContainerRecords
            | SettingId::ReadsPerScannedByte
            | SettingId::SectionHashBytesPerObjectByte
            | SettingId::IconGroupEntries
            | SettingId::ExecutableImports
            | SettingId::RtfObjectDataDepth
            | SettingId::RegularExpressionSteps
            | SettingId::RegularExpressionChoices
            | SettingId::RegularExpressionStack
            | SettingId::WholeObjectBytes
            | SettingId::SecondPassPrograms
            | SettingId::WaitingCandidates
            | SettingId::HeldTypeFinds
            | SettingId::ResultsMemory
            | SettingId::ProducedBytes
            | SettingId::ReadAhead
            | SettingId::CertificateTrustMemory
            | SettingId::ContainerReading
            | SettingId::Decoder
            | SettingId::ExtraContent
            | SettingId::ExtraContentObjects
            | SettingId::ExtraContentWork
            | SettingId::DecodedSolidArchiveSize
            | SettingId::EveryMatch
            | SettingId::PotentiallyUnwanted
            | SettingId::HeuristicPrecedence
            | SettingId::RawOnly
            | SettingId::CertificateValidityTime
            | SettingId::CertificateTrust
            | SettingId::ProgramWork
            | SettingId::AllProgramsWork
            | SettingId::ProgramState
            | SettingId::ProgramBuffers
            | SettingId::Programs
            | SettingId::UnsignedPrograms
            | SettingId::PictureOrScript
            | SettingId::EmbeddedExecutableSize
            | SettingId::PictureHashes
            | SettingId::MatchingState
            | SettingId::MemoryBudget
            | SettingId::OutputFormat
            | SettingId::ScansAtOnce
            | SettingId::WalkDepth
            | SettingId::WalkEntries
            | SettingId::WalkOneFilesystem
            | SettingId::WalkFollowFileLinks
            | SettingId::WalkFollowDirectoryLinks
            | SettingId::WalkExclude
            | SettingId::SpillDirectory
            | SettingId::SpillSpace
            | SettingId::SpillCheckAtStart
            | SettingId::ImageCopyDirectory
            | SettingId::ImageLargestCopied
            | SettingId::ImageMapOverlayInPlace
            | SettingId::ImageCheckInterval
            | SettingId::Mirrors
            | SettingId::Proxy
            | SettingId::Attempts
            | SettingId::ConnectTimeout
            | SettingId::ReceiveTimeout,
            _,
        ) => {}
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpillSpaceShortfall {
    pub steps_kept: u64,
    pub steps_one_scan_needs: StepsNeeded,
    pub shared_by: Option<MostScansAtOnce>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeakMemory {
    Bounded(u64),
    Unbounded,
}

impl PeakMemory {
    pub(crate) const fn from_the_scan(peak: debar_scan::PeakMemory) -> Self {
        match peak {
            debar_scan::PeakMemory::Bounded(bytes) => Self::Bounded(bytes),
            debar_scan::PeakMemory::Unbounded => Self::Unbounded,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepsNeeded {
    Bounded(u64),
    Unbounded,
}

#[derive(Debug)]
pub struct UnreadableSettingsFile(FileNotTrusted);

impl fmt::Display for UnreadableSettingsFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)?;
        match self.0 {
            FileNotTrusted::NotARegularFile { .. } => write!(
                formatter,
                ", so it is not read: write the settings to a file and name that file"
            ),
            FileNotTrusted::Unread(_)
            | FileNotTrusted::OwnedByAnotherUser { .. }
            | FileNotTrusted::WritableByOthers { .. } => Ok(()),
        }
    }
}

impl std::error::Error for UnreadableSettingsFile {}

impl SpillSpaceShortfall {
    const fn from_the_scan(
        shortfall: debar_scan::SpillSpaceShortfall,
        shared_by: Option<MostScansAtOnce>,
    ) -> Self {
        Self {
            shared_by,
            steps_kept: shortfall.steps_kept,
            steps_one_scan_needs: match shortfall.steps_one_scan_needs {
                debar_scan::StepsNeeded::Bounded(needed) => StepsNeeded::Bounded(needed),
                debar_scan::StepsNeeded::Unbounded => StepsNeeded::Unbounded,
            },
        }
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum SettingsWarning {
    SpillSpaceBelowOneScansWorstCase(SpillSpaceShortfall),
    SpillDirectoryFreeSpaceBelowSpillSpace(SpillDirectoryShortOfSpace),
    SpillDirectoryFreeSpaceUnread {
        spill_directory: PathBuf,
        reason: String,
    },
    MemoryBudgetRaisedToOneScansPeak {
        peak: u64,
        may_use: u64,
        seven_eighths: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpillDirectoryShortOfSpace {
    pub spill_directory: PathBuf,
    pub free_bytes: u64,
    pub spill_space_bytes: u64,
    pub spill_space_written: SpillSpaceWritten,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpillSpaceWritten {
    Auto,
    Bounded,
}

impl fmt::Display for SettingsWarning {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SpillSpaceBelowOneScansWorstCase(shortfall) => {
                let kept = match shortfall.steps_kept {
                    1 => "1 spill step".to_owned(),
                    steps => format!("{steps} spill steps"),
                };
                let at_auto = shortfall.shared_by.map_or_else(String::new, |shared_by| {
                    let or_fewer_scans = match (shared_by.scans, shared_by.set_by) {
                        (0 | 1, _) => String::new(),
                        (_, ScansAtOnceSetBy::ThreadsScans) => {
                            " or fewer threads.scans".to_owned()
                        }
                        (scans, ScansAtOnceSetBy::MemoryBudget { .. }) => {
                            format!(", a smaller memory.budget or threads.scans below {scans}")
                        }
                    };
                    format!("spill.space at auto takes an equal share of 7/8 of spill.directory's free space for {shared_by}, so more free space there{or_fewer_scans} keeps it, as ")
                });
                match shortfall.steps_one_scan_needs {
                    StepsNeeded::Bounded(needed) => write!(
                        formatter,
                        "spill.space keeps {kept} beyond memory.produced-bytes, fewer than the {needed} one scan's produced content can need at these limits, so a scan can reach spill-space and leave content unscanned; {at_auto}spill.space of at least {} bytes keeps it",
                        needed.saturating_mul(STEP_BYTES)
                    ),
                    StepsNeeded::Unbounded => write!(
                        formatter,
                        "spill.space keeps {kept} beyond memory.produced-bytes, but with limits.scan-size or limits.file-size unbounded one scan's produced content can need any number, so a scan can reach spill-space and leave content unscanned; spill.space at unbounded keeps it"
                    ),
                }
            }
            Self::SpillDirectoryFreeSpaceBelowSpillSpace(short) => {
                let spill_space = match short.spill_space_written {
                    SpillSpaceWritten::Auto => {
                        "spill.space, resolved from auto when this process started,"
                    }
                    SpillSpaceWritten::Bounded => "spill.space",
                };
                write!(
                    formatter,
                    "spill.directory {} has {} bytes free for this user, less than the {} bytes {spill_space} lets one scan's spill take, so a scan can fail with spill-disk-full",
                    short.spill_directory.display(),
                    short.free_bytes,
                    short.spill_space_bytes
                )
            }
            Self::SpillDirectoryFreeSpaceUnread {
                spill_directory,
                reason,
            } => write!(
                formatter,
                "the free space of spill.directory {} cannot be read, so it is not compared with spill.space: {reason}",
                spill_directory.display()
            ),
            Self::MemoryBudgetRaisedToOneScansPeak {
                peak,
                may_use,
                seven_eighths,
            } => write!(
                formatter,
                "memory.budget at auto is one scan's peak, {peak} bytes, which is {} bytes more than 7/8 of the {may_use} bytes this process may use beyond {READY_PROCESS_BYTES} bytes for the ready process, {seven_eighths} bytes, so a scan can need more memory than this process has; give it more memory, or lower the settings the peak counts",
                peak.saturating_sub(*seven_eighths)
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Default,
    SettingsFile(PathBuf),
    Environment(String),
    CommandLine,
    OneScan,
}

pub const MOST_SETTINGS_FILE_BYTES: u64 = 1024 * 1024;

impl fmt::Display for Source {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => write!(formatter, "default"),
            Self::SettingsFile(path) => write!(
                formatter,
                "settings file {}",
                control_characters_escaped(&path.display().to_string())
            ),
            Self::Environment(variable) => write!(
                formatter,
                "environment {}",
                control_characters_escaped(variable)
            ),
            Self::CommandLine => write!(formatter, "command line"),
            Self::OneScan => write!(formatter, "settings for one scan"),
        }
    }
}

pub(crate) fn control_characters_escaped(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() {
                character.escape_default().to_string()
            } else {
                character.to_string()
            }
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveSetting {
    pub(crate) setting: Setting,
    pub(crate) value: Value,
    pub(crate) source: Source,
    pub(crate) resolved: Option<AutoFromTheEnvironment>,
    pub(crate) followed: Option<Followed>,
}

impl EffectiveSetting {
    #[must_use]
    pub const fn setting(&self) -> &Setting {
        &self.setting
    }

    #[must_use]
    pub const fn value(&self) -> &Value {
        &self.value
    }

    #[must_use]
    pub const fn source(&self) -> &Source {
        &self.source
    }

    #[must_use]
    pub const fn resolved(&self) -> Option<&AutoFromTheEnvironment> {
        self.resolved.as_ref()
    }

    #[must_use]
    pub const fn followed(&self) -> Option<&Followed> {
        self.followed.as_ref()
    }

    const fn follows_another(&self) -> bool {
        self.followed.is_some() || matches!(self.value, Value::OfAnotherSetting)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveSettings {
    settings: Vec<EffectiveSetting>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GivenSettings {
    pub settings_file: Option<PathBuf>,
    pub environment: Vec<(OsString, OsString)>,
    pub command_line: Vec<(String, String)>,
}

#[derive(Debug)]
#[non_exhaustive]
pub enum SettingsError {
    SettingNoLongerTaken {
        name: String,
        source: Source,
        instead: &'static str,
    },
    UnknownSetting {
        name: String,
        source: Source,
    },
    UnknownScope {
        scope: String,
        path: PathBuf,
    },
    ValueNotTaken {
        name: String,
        value: String,
        source: Source,
        reason: ValueNotTaken,
    },
    EnvironmentNameNotText {
        variable: String,
    },
    EnvironmentValueNotText {
        variable: String,
    },
    SettingsFileUnreadable(UnreadableSettingsFile),
    SettingsFileNotToml {
        path: PathBuf,
        reason: String,
    },
    ScopeNotATable {
        scope: String,
        path: PathBuf,
    },
    SharedFolderCheckedTooSeldom {
        check_interval: String,
        keep_replaced_images_for: String,
    },
    MemoryBudgetBelowOneScansPeak {
        budget: u64,
        peak: PeakMemory,
    },
    AutoUnresolved(AutoUnresolved),
}

impl fmt::Display for SettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownSetting { name, source } => {
                write!(formatter, "{name}, given in the {source}, is not a setting")
            }
            Self::SettingNoLongerTaken {
                name,
                source,
                instead,
            } => write!(
                formatter,
                "{name}, given in the {source}, is a setting Debar no longer has: {instead}"
            ),
            Self::UnknownScope { scope, path } => write!(
                formatter,
                "[{scope}], given in the settings file {}, is not a scope of settings",
                control_characters_escaped(&path.display().to_string())
            ),
            Self::ValueNotTaken {
                name,
                value,
                source,
                reason,
            } => write!(
                formatter,
                "{name} cannot take {value}, given in the {source}; {reason}"
            ),
            Self::EnvironmentNameNotText { variable } => write!(
                formatter,
                "the environment's {} is not UTF-8 text, so it cannot be read as a setting",
                control_characters_escaped(variable)
            ),
            Self::EnvironmentValueNotText { variable } => {
                write!(formatter, "the environment's {variable} is not UTF-8 text")
            }
            Self::SettingsFileUnreadable(error) => write!(formatter, "{error}"),
            Self::SettingsFileNotToml { path, reason } => {
                write!(
                    formatter,
                    "the settings file {} is not TOML: {reason}",
                    path.display()
                )
            }
            Self::ScopeNotATable { scope, path } => write!(
                formatter,
                "{scope} in the settings file {} is not a table of settings",
                path.display()
            ),
            Self::SharedFolderCheckedTooSeldom {
                check_interval,
                keep_replaced_images_for,
            } => write!(
                formatter,
                "image.shared-folder-written-only-by-updater is on, so image.check-interval, {check_interval}, must be bounded and at most a tenth of update.keep-replaced-images-for, {keep_replaced_images_for}: a scanner that looks for a newer image less often could still map a replaced image when the updater removes it"
            ),
            Self::MemoryBudgetBelowOneScansPeak {
                budget,
                peak: PeakMemory::Bounded(peak),
            } => write!(
                formatter,
                "memory.budget, {budget} bytes, is below one scan's peak memory at these settings, {peak} bytes, so no scan could be admitted; set memory.budget to at least {peak} bytes, or tighten the settings the peak counts"
            ),
            Self::MemoryBudgetBelowOneScansPeak {
                budget,
                peak: PeakMemory::Unbounded,
            } => write!(
                formatter,
                "memory.budget is {budget} bytes, but a setting one scan's peak memory counts is unbounded, so a scan's peak is unbounded and no budget can hold it; bound every memory setting the peak counts, or set memory.budget to unbounded"
            ),
            Self::AutoUnresolved(unresolved) => write!(formatter, "{unresolved}"),
        }
    }
}

impl std::error::Error for SettingsError {}

#[derive(Debug)]
pub enum PerScanRefusal {
    NotSettablePerScan {
        name: String,
    },
    LiftsABound {
        name: String,
        given: String,
        process_value: WrittenValue,
    },
    NotTaken(SettingsError),
    PeakPastTheMemoryBudget {
        peak: PeakMemory,
        budget: u64,
    },
}

impl fmt::Display for PerScanRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSettablePerScan { name } => write!(
                formatter,
                "{name} cannot be set for one scan; it is the process's alone"
            ),
            Self::LiftsABound {
                name,
                given,
                process_value,
            } => write!(
                formatter,
                "{name} cannot be {given} for one scan; one scan may only tighten it from the process's {process_value}"
            ),
            Self::NotTaken(error) => write!(formatter, "{error}"),
            Self::PeakPastTheMemoryBudget {
                peak: PeakMemory::Bounded(peak),
                budget,
            } => write!(
                formatter,
                "one scan's peak memory at these settings, {peak} bytes, is more than the whole of memory.budget, {budget} bytes, so it could never be admitted"
            ),
            Self::PeakPastTheMemoryBudget {
                peak: PeakMemory::Unbounded,
                budget,
            } => write!(
                formatter,
                "one scan's peak memory at these settings is unbounded, so it could never be admitted within memory.budget, {budget} bytes"
            ),
        }
    }
}

impl std::error::Error for PerScanRefusal {}

impl EffectiveSettings {
    pub fn from_given(given: &GivenSettings) -> Result<Self, SettingsError> {
        Self::from_given_in(given, &ThisProcess)
    }

    pub fn from_given_in(
        given: &GivenSettings,
        environment: &impl Environment,
    ) -> Result<Self, SettingsError> {
        Self::made_from(given, environment, WhenUnreadable::Refused)
    }

    pub fn listed_from_given(given: &GivenSettings) -> Result<Self, SettingsError> {
        Self::listed_from_given_in(given, &ThisProcess)
    }

    pub fn listed_from_given_in(
        given: &GivenSettings,
        environment: &impl Environment,
    ) -> Result<Self, SettingsError> {
        Self::made_from(given, environment, WhenUnreadable::ListedUnresolved)
    }

    fn made_from(
        given: &GivenSettings,
        environment: &impl Environment,
        when_unreadable: WhenUnreadable,
    ) -> Result<Self, SettingsError> {
        let mut effective = Self::defaults();
        if let Some(path) = &given.settings_file {
            effective.apply_settings_file(path)?;
        }
        effective.apply_environment(&given.environment)?;
        for (name, value) in &given.command_line {
            effective.apply(name, value, Source::CommandLine)?;
        }
        effective
            .resolve_auto_in(environment, when_unreadable)
            .map_err(SettingsError::AutoUnresolved)?;
        effective.refuse_a_shared_folder_checked_too_seldom()?;
        effective.refuse_a_memory_budget_below_one_scans_peak()?;
        Ok(effective)
    }

    #[must_use]
    pub fn one_scans_peak_memory(&self) -> PeakMemory {
        PeakMemory::from_the_scan(self.scan_settings().peak_memory())
    }

    pub(crate) fn refuse_a_memory_budget_below_one_scans_peak(&self) -> Result<(), SettingsError> {
        let Some(budget) = self.command_settings().memory_budget else {
            return Ok(());
        };
        let peak = self.one_scans_peak_memory();
        let fits = match peak {
            PeakMemory::Bounded(bytes) => bytes <= budget,
            PeakMemory::Unbounded => false,
        };
        if fits {
            return Ok(());
        }
        Err(SettingsError::MemoryBudgetBelowOneScansPeak { budget, peak })
    }

    pub(crate) fn refuse_a_shared_folder_checked_too_seldom(&self) -> Result<(), SettingsError> {
        let update = self.update_settings();
        if !update.shared_image_folder {
            return Ok(());
        }
        let check_interval = self.command_settings().image_check_interval;
        let checked_often_enough = match (check_interval, update.keep_replaced_images_for) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(interval), Some(kept_for)) => interval
                .checked_mul(CHECKS_WITHIN_THE_KEEP_TIME)
                .is_some_and(|checks| checks <= kept_for),
        };
        if checked_often_enough {
            return Ok(());
        }
        let written = |id: SettingId| {
            self.settings
                .iter()
                .find(|entry| entry.setting.id == id)
                .map_or_else(String::new, |entry| {
                    entry.setting.kind.written(entry.value.clone()).to_string()
                })
        };
        Err(SettingsError::SharedFolderCheckedTooSeldom {
            check_interval: written(SettingId::ImageCheckInterval),
            keep_replaced_images_for: written(SettingId::KeepReplacedImagesFor),
        })
    }

    #[must_use]
    pub fn defaults() -> Self {
        let mut defaults = Self {
            settings: settings_table()
                .into_iter()
                .map(|setting| EffectiveSetting {
                    setting,
                    value: setting.kind.default_value(),
                    source: Source::Default,
                    resolved: None,
                    followed: None,
                })
                .collect(),
        };
        defaults.settle_what_follows_another();
        defaults
    }

    fn apply_settings_file(&mut self, path: &Path) -> Result<(), SettingsError> {
        let contents =
            read_file_no_other_user_may_write(path, MOST_SETTINGS_FILE_BYTES).map_err(|error| {
                SettingsError::SettingsFileUnreadable(UnreadableSettingsFile(error))
            })?;
        let not_toml = |reason: String| SettingsError::SettingsFileNotToml {
            path: path.to_path_buf(),
            reason,
        };
        let text = String::from_utf8(contents).map_err(|error| not_toml(error.to_string()))?;
        let file: Table = text
            .parse()
            .map_err(|error: toml::de::Error| not_toml(error.to_string()))?;
        let source = Source::SettingsFile(path.to_path_buf());
        for (scope, settings) in &file {
            let TomlValue::Table(settings) = settings else {
                return Err(SettingsError::ScopeNotATable {
                    scope: scope.clone(),
                    path: path.to_path_buf(),
                });
            };
            if !self
                .settings
                .iter()
                .any(|entry| entry.setting.scope.name() == scope)
            {
                return Err(SettingsError::UnknownScope {
                    scope: scope.clone(),
                    path: path.to_path_buf(),
                });
            }
            for (setting, value) in settings {
                let name = format!("{scope}.{setting}");
                let text = match value {
                    TomlValue::String(text) => text.clone(),
                    TomlValue::Integer(number) => number.to_string(),
                    TomlValue::Boolean(on) => on.to_string(),
                    other => format!("a TOML {}", other.type_str()),
                };
                self.apply(&name, &text, source.clone())?;
            }
        }
        Ok(())
    }

    fn apply_environment(
        &mut self,
        environment: &[(OsString, OsString)],
    ) -> Result<(), SettingsError> {
        for (variable, value) in environment {
            let Some(variable) = variable.to_str() else {
                let lossy = variable.to_string_lossy();
                if lossy.starts_with(ENVIRONMENT_PREFIX) {
                    return Err(SettingsError::EnvironmentNameNotText {
                        variable: lossy.into_owned(),
                    });
                }
                continue;
            };
            let Some(scoped) = variable.strip_prefix(ENVIRONMENT_PREFIX) else {
                continue;
            };
            if !scoped.contains(SCOPE_SEPARATOR) {
                continue;
            }
            let source = Source::Environment(variable.to_owned());
            let value = value
                .to_str()
                .ok_or_else(|| SettingsError::EnvironmentValueNotText {
                    variable: variable.to_owned(),
                })?;
            let entry = self
                .settings
                .iter_mut()
                .find(|entry| entry.setting.environment_variable() == variable)
                .ok_or_else(|| no_such_setting(variable, &source))?;
            set(entry, value, source)?;
        }
        self.settle_what_follows_another();
        Ok(())
    }

    #[cfg(test)]
    #[allow(clippy::unwrap_used)]
    pub(crate) fn with_setting(mut self, name: &str, value: &str) -> Self {
        self.apply(name, value, Source::CommandLine).unwrap();
        self
    }

    fn apply(&mut self, name: &str, value: &str, source: Source) -> Result<(), SettingsError> {
        let entry = self
            .settings
            .iter_mut()
            .find(|entry| entry.setting.name() == name)
            .ok_or_else(|| no_such_setting(name, &source))?;
        set(entry, value, source)?;
        self.settle_what_follows_another();
        Ok(())
    }

    pub(crate) fn tightened_for_one_scan(
        &self,
        given: &[(String, String)],
    ) -> Result<Self, PerScanRefusal> {
        let mut tightened = self.clone();
        for (name, value) in given {
            let process = self
                .settings
                .iter()
                .find(|entry| entry.setting.name() == *name);
            if process.is_some_and(|entry| entry.setting.per_request == PerRequest::NotAllowed) {
                return Err(PerScanRefusal::NotSettablePerScan { name: name.clone() });
            }
            tightened
                .apply(name, value, Source::OneScan)
                .map_err(PerScanRefusal::NotTaken)?;
            let (Some(process), Some(taken)) = (
                process,
                tightened
                    .settings
                    .iter()
                    .find(|entry| entry.setting.name() == *name),
            ) else {
                continue;
            };
            let lifts = match process.setting.bound {
                Bound::Ceiling { .. } => !is_at_most(&taken.value, &process.value),
                Bound::Grant { .. } => {
                    matches!(taken.value, Value::Switch(true))
                        && matches!(process.value, Value::Switch(false))
                }
                Bound::NotABound => false,
            };
            if lifts {
                return Err(PerScanRefusal::LiftsABound {
                    name: name.clone(),
                    given: value.clone(),
                    process_value: process.setting.kind.written(process.value.clone()),
                });
            }
        }
        tightened.hold_what_follows_another_to(self);
        Ok(tightened)
    }

    fn hold_what_follows_another_to(&mut self, process: &Self) {
        for (entry, process) in self.settings.iter_mut().zip(&process.settings) {
            if entry.followed.is_some() && !is_at_most(&entry.value, &process.value) {
                entry.value = process.value.clone();
                entry.followed.clone_from(&process.followed);
            }
        }
    }

    pub(crate) fn amount_of(&self, id: SettingId) -> Option<Amount> {
        self.value_of(id).and_then(amount_bounded)
    }

    pub(crate) fn follow(&mut self, id: SettingId, value: Value, followed: Followed) {
        if let Some(entry) = self
            .settings
            .iter_mut()
            .find(|entry| entry.setting.id == id && entry.follows_another())
        {
            entry.value = value;
            entry.followed = Some(followed);
        }
    }

    #[must_use]
    pub fn settings(&self) -> &[EffectiveSetting] {
        &self.settings
    }

    pub(crate) fn value_of(&self, id: SettingId) -> Option<&Value> {
        self.settings
            .iter()
            .find(|entry| entry.setting.id == id)
            .map(|entry| &entry.value)
    }

    pub(crate) fn resolve(
        &mut self,
        id: SettingId,
        value: Value,
        resolved: AutoFromTheEnvironment,
    ) {
        if let Some(entry) = self
            .settings
            .iter_mut()
            .find(|entry| entry.setting.id == id)
        {
            entry.value = value;
            entry.resolved = Some(resolved);
        }
    }

    pub(crate) fn mark_unresolved(&mut self, id: SettingId, unresolved: AutoUnresolved) {
        if let Some(entry) = self
            .settings
            .iter_mut()
            .find(|entry| entry.setting.id == id)
        {
            entry.resolved = Some(AutoFromTheEnvironment::Unresolved(unresolved));
        }
    }

    fn spill_space_written(&self) -> SpillSpaceWritten {
        let from_auto = self
            .settings
            .iter()
            .find(|entry| entry.setting.id == SettingId::SpillSpace)
            .is_some_and(|entry| {
                matches!(entry.resolved, Some(AutoFromTheEnvironment::Resolved(_)))
                    || entry.value == Value::SpillSpace(SpillSpace::OneScansWorstCase)
            });
        if from_auto {
            SpillSpaceWritten::Auto
        } else {
            SpillSpaceWritten::Bounded
        }
    }

    #[must_use]
    pub fn warnings(&self) -> Vec<SettingsWarning> {
        self.warnings_in(&ThisProcess)
    }

    #[must_use]
    pub fn warnings_in(&self, environment: &impl Environment) -> Vec<SettingsWarning> {
        let scan = self.scan_settings();
        let shared_by = self.scans_sharing_the_spill_directory();
        scan.spill_space_shortfall()
            .map(|shortfall| {
                SettingsWarning::SpillSpaceBelowOneScansWorstCase(
                    SpillSpaceShortfall::from_the_scan(shortfall, shared_by),
                )
            })
            .into_iter()
            .chain(self.spill_directory_short_of_space_at(&scan, environment))
            .chain(self.memory_budget_raised_to_one_scans_peak())
            .collect()
    }

    pub(crate) fn disk_one_scans_spill_may_take(&self) -> Option<u64> {
        self.scan_settings()
            .disk_the_spill_space_lets_one_scan_take()
            .filter(|bytes| *bytes > 0)
    }

    fn memory_budget_raised_to_one_scans_peak(&self) -> Option<SettingsWarning> {
        self.settings
            .iter()
            .find_map(|entry| match (&entry.value, &entry.resolved) {
                (
                    Value::MemoryBudget(MemoryBudget::Bounded(peak)),
                    Some(AutoFromTheEnvironment::Resolved(
                        ResolvedFromTheEnvironment::MemoryBudget {
                            may_use,
                            budget: BudgetTaken::OneScansPeak,
                        },
                    )),
                ) => Some(SettingsWarning::MemoryBudgetRaisedToOneScansPeak {
                    peak: *peak,
                    may_use: may_use.bytes,
                    seven_eighths: seven_eighths_beyond_the_ready_process(may_use.bytes),
                }),
                _ => None,
            })
    }

    fn spill_directory_short_of_space_at(
        &self,
        scan: &ScanSettings<'_>,
        environment: &impl Environment,
    ) -> Option<SettingsWarning> {
        let spill_space_bytes = scan
            .disk_the_spill_space_lets_one_scan_take()
            .filter(|bytes| *bytes > 0)?;
        let spill_space_written = self.spill_space_written();
        let spill_directory = self.command_settings().spill_directory;
        match environment.free_bytes_for_this_user(&spill_directory) {
            Ok(free_bytes) => (free_bytes < spill_space_bytes).then_some({
                SettingsWarning::SpillDirectoryFreeSpaceBelowSpillSpace(
                    SpillDirectoryShortOfSpace {
                        spill_directory,
                        free_bytes,
                        spill_space_bytes,
                        spill_space_written,
                    },
                )
            }),
            Err(unread) => Some(SettingsWarning::SpillDirectoryFreeSpaceUnread {
                spill_directory,
                reason: unread.to_string(),
            }),
        }
    }

    #[must_use]
    pub fn output_format(&self) -> OutputFormat {
        self.command_settings().output_format
    }

    #[doc(hidden)]
    #[must_use]
    pub fn scan_settings(&self) -> ScanSettings<'static> {
        let mut scan = ScanSettings {
            unwanted_categories: UnwantedCategories::Every,
            facts: Facts::NotGathered,
            ..ScanSettings::default()
        };
        for entry in &self.settings {
            apply_to_scan(entry.setting.id, entry.value.clone(), &mut scan);
        }
        scan
    }

    #[doc(hidden)]
    #[must_use]
    pub fn command_settings(&self) -> CommandSettings {
        let mut command = CommandSettings {
            output_format: OutputFormat::Auto,
            scans_at_once: Threads::Auto,
            walk_rules: WalkRules {
                deepest_level: DEFAULT_WALK_DEPTH,
                most_entries: Some(DEFAULT_WALK_ENTRIES),
                one_filesystem: false,
                follow_file_links: false,
                follow_directory_links: false,
                excluded: None,
            },
            spill_directory: PathBuf::from(DEFAULT_SPILL_DIRECTORY),
            image_copy_directory: PathBuf::from(DEFAULT_IMAGE_COPY_DIRECTORY),
            image_largest_copied: DEFAULT_LARGEST_IMAGE_COPIED,
            image_overlay: Overlay::Copied,
            image_check_interval: Some(Duration::from_millis(
                DEFAULT_IMAGE_CHECK_INTERVAL_MILLISECONDS,
            )),
            shared_image_folder: SharedFolder::NotDeclared,
            confinement_required: true,
            memory_budget: None,
            spill_check_at_start: false,
        };
        for entry in &self.settings {
            apply_to_command(entry.setting.id, entry.value.clone(), &mut command);
        }
        command
    }

    #[must_use]
    pub fn confinement_required(&self) -> bool {
        self.command_settings().confinement_required
    }

    #[must_use]
    pub fn image_path(&self) -> PathBuf {
        self.update_settings().image_path
    }

    #[must_use]
    pub(crate) fn mirror_settings(&self) -> MirrorSettings {
        let mut mirrors = MirrorSettings {
            mirrors: Vec::new(),
            proxy: None,
            attempts: DEFAULT_ATTEMPTS,
            connect_timeout: Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MILLISECONDS),
            receive_timeout: Duration::from_millis(DEFAULT_RECEIVE_TIMEOUT_MILLISECONDS),
            user_agent: format!("Debar/{}", env!("CARGO_PKG_VERSION")),
        };
        for entry in &self.settings {
            apply_to_mirrors(entry.setting.id, entry.value.clone(), &mut mirrors);
        }
        mirrors
    }

    #[must_use]
    pub(crate) fn update_settings(&self) -> UpdateSettings {
        let mut update = UpdateSettings {
            image_path: PathBuf::from(DEFAULT_IMAGE_PATH),
            directory: PathBuf::from(DEFAULT_UPDATE_DIRECTORY),
            own_databases: None,
            minimum_versions: Vec::new(),
            optional_databases: Vec::new(),
            max_age: Some(Duration::from_millis(DEFAULT_MAX_AGE_MILLISECONDS)),
            compile_memory: DEFAULT_COMPILE_MEMORY,
            compile_time: Duration::from_millis(DEFAULT_COMPILE_TIME_MILLISECONDS),
            download_size: DEFAULT_DOWNLOAD_SIZE,
            download_time: Duration::from_millis(DEFAULT_DOWNLOAD_TIME_MILLISECONDS),
            image_size: DEFAULT_IMAGE_SIZE,
            keep_previous: DEFAULT_KEEP_PREVIOUS,
            shared_image_folder: false,
            keep_replaced_images_for: Some(Duration::from_millis(
                DEFAULT_KEEP_REPLACED_IMAGES_FOR_MILLISECONDS,
            )),
            confinement_required: true,
            skip_unsupported_signatures: false,
            expired_database_certificates: ExpiredCertificates::Refuse,
            program_proof_database_steps: DEFAULT_PROGRAM_PROOF_DATABASE_STEPS,
            security_catalogue_steps: DEFAULT_SECURITY_CATALOGUE_STEPS,
        };
        for entry in &self.settings {
            apply_to_update(entry.setting.id, entry.value.clone(), &mut update);
        }
        update
    }

    #[must_use]
    pub fn digest_of_what_changes_results(&self) -> String {
        let mut hasher = Sha256::new();
        for entry in &self.settings {
            if entry.setting.changes_results() {
                hasher.update(format!(
                    "{} = {}\n",
                    entry.setting.name(),
                    entry.setting.kind.written(entry.value.clone())
                ));
            }
        }
        lowercase_hex(&hasher.finalize())
    }
}

fn is_at_most(value: &Value, bound: &Value) -> bool {
    match (amount_bounded(value), amount_bounded(bound)) {
        (Some(_), Some(Amount::Unbounded)) => true,
        (Some(Amount::Bounded(amount)), Some(Amount::Bounded(largest))) => amount <= largest,
        (Some(Amount::Unbounded), Some(Amount::Bounded(_))) | (None, _) | (_, None) => false,
    }
}

fn amount_bounded(value: &Value) -> Option<Amount> {
    match value {
        Value::Amount(amount) => Some(*amount),
        Value::Count(count) => Some(Amount::Bounded(*count)),
        Value::Depth(level) => Some(Amount::Bounded(u64::from(level.get()))),
        Value::SpillSpace(SpillSpace::Bounded(space))
        | Value::MemoryBudget(MemoryBudget::Bounded(space)) => Some(Amount::Bounded(*space)),
        Value::SpillSpace(SpillSpace::Unbounded) | Value::MemoryBudget(MemoryBudget::Unbounded) => {
            Some(Amount::Unbounded)
        }
        Value::SpillSpace(SpillSpace::OneScansWorstCase)
        | Value::MemoryBudget(MemoryBudget::FromTheEnvironment)
        | Value::OfAnotherSetting
        | Value::WebAddresses(_)
        | Value::WebAddress(_)
        | Value::Switch(_)
        | Value::OutputFormat(_)
        | Value::Threads(_)
        | Value::Path(_)
        | Value::Absent
        | Value::Versions(_)
        | Value::DatabaseNames(_)
        | Value::Moment(_)
        | Value::ExcludedPaths(_) => None,
    }
}

fn set(entry: &mut EffectiveSetting, value: &str, source: Source) -> Result<(), SettingsError> {
    let parsed =
        entry
            .setting
            .kind
            .parse(value)
            .map_err(|reason| SettingsError::ValueNotTaken {
                name: entry.setting.name(),
                value: value.to_owned(),
                source: source.clone(),
                reason,
            })?;
    entry.value = parsed;
    entry.source = source;
    entry.resolved = None;
    entry.followed = None;
    Ok(())
}

pub fn refusal_of_a_setting_no_longer_taken(name: &str) -> Option<String> {
    match no_such_setting(name, &Source::CommandLine) {
        refused @ SettingsError::SettingNoLongerTaken { .. } => Some(refused.to_string()),
        _ => None,
    }
}

fn no_such_setting(name: &str, source: &Source) -> SettingsError {
    let source = source.clone();
    let removed = SETTINGS_NO_LONGER_TAKEN
        .into_iter()
        .find(|removed| removed.name() == name || removed.environment_variable() == name);
    match removed {
        Some(removed) => SettingsError::SettingNoLongerTaken {
            name: name.to_owned(),
            source,
            instead: removed.instead,
        },
        None => SettingsError::UnknownSetting {
            name: name.to_owned(),
            source,
        },
    }
}

#[allow(clippy::too_many_lines)]
fn apply_to_scan(id: SettingId, value: Value, scan: &mut ScanSettings<'static>) {
    let limits: &mut Limits = &mut scan.limits;
    match (id, value) {
        (SettingId::FileSize, Value::Amount(amount)) => limits.largest_file = amount.limit(),
        (SettingId::ScanSize, Value::Amount(amount)) => limits.largest_scan = amount.limit(),
        (SettingId::Objects, Value::Amount(amount)) => limits.most_files = amount.limit(),
        (SettingId::Depth, Value::Depth(level)) => limits.deepest_level = level.deepest_level(),
        (SettingId::ScanWork, Value::Amount(amount)) => {
            limits.longest_scan = amount.limit().map(ScanTime::from_milliseconds);
        }
        (SettingId::CertificateTrustWork, Value::Amount(amount)) => {
            limits.longest_certificate_trust = amount.limit().map(ScanTime::from_milliseconds);
        }
        (SettingId::DecodedScriptSize, Value::Amount(amount)) => {
            limits.most_decoded_script_bytes = amount.limit();
        }
        (SettingId::RegularExpressionObjectSize, Value::Amount(amount)) => {
            scan.largest_object_for_regular_expressions = amount.limit();
        }
        (SettingId::NormalisedPageSize, Value::Amount(amount)) => {
            limits.largest_page_normalised = amount.limit();
        }
        (SettingId::PageWithoutTagsSize, Value::Amount(amount)) => {
            limits.largest_page_without_tags = amount.limit();
        }
        (SettingId::NormalisedTextSize, Value::Amount(amount)) => {
            limits.largest_text_normalised = amount.limit();
        }
        (SettingId::ExcessContainerRecords, Value::Count(count)) => {
            limits.most_uncounted_module_outputs = count;
        }
        (SettingId::ReadsPerScannedByte, Value::Count(count)) => {
            limits.reads_of_each_counted_byte = count;
        }
        (SettingId::SectionHashBytesPerObjectByte, Value::Count(count)) => {
            limits.section_hash_bytes_per_object_byte = count;
        }
        (SettingId::IconGroupEntries, Value::Count(count)) => {
            limits.most_icon_group_entries = count;
        }
        (SettingId::ExecutableImports, Value::Count(count)) => {
            limits.most_executable_imports = count;
        }
        (SettingId::RtfObjectDataDepth, Value::Count(count)) => {
            limits.deepest_rtf_object_data = count;
        }
        (SettingId::RegularExpressionSteps, Value::Amount(amount)) => {
            limits.matching.backtracking.steps_per_start = amount.limit();
        }
        (SettingId::RegularExpressionChoices, Value::Amount(amount)) => {
            limits.matching.backtracking.live_choices = amount.limit();
        }
        (SettingId::RegularExpressionStack, Value::Count(count)) => {
            limits.matching.backtracking.stack_entries = count;
        }
        (SettingId::WholeObjectBytes, Value::Amount(amount)) => {
            limits.matching.whole_object_bytes = amount.limit();
        }
        (SettingId::SecondPassPrograms, Value::Amount(amount)) => {
            limits.matching.second_pass_programs = amount.limit();
        }
        (SettingId::WaitingCandidates, Value::Amount(amount)) => {
            limits.matching.waiting_candidates = amount.limit();
        }
        (SettingId::HeldTypeFinds, Value::Amount(amount)) => {
            limits.matching.held_type_finds = amount.limit();
        }
        (SettingId::ResultsMemory, Value::Amount(amount)) => {
            limits.most_held_for_results = amount.limit();
        }
        (SettingId::ProducedBytes, Value::Amount(amount)) => {
            limits.most_produced_bytes_held = amount.limit();
        }
        (SettingId::ExtraContent, Value::Amount(amount)) => {
            if let Some(most) = amount.limit() {
                limits.extra_content.most_bytes_held = most;
            }
        }
        (SettingId::ExtraContentObjects, Value::Count(count)) => {
            limits.extra_content.most_files = count;
        }
        (SettingId::ExtraContentWork, Value::Amount(amount)) => {
            if let Some(milliseconds) = amount.limit() {
                limits.extra_content.longest_added_scan = ScanTime::from_milliseconds(milliseconds);
            }
        }
        (SettingId::CertificateTrustMemory, Value::Amount(amount)) => {
            limits.most_signature_trust_memory = amount.limit();
        }
        (SettingId::ContainerReading, Value::Amount(amount)) => {
            limits.most_regenerated_reading_memory = amount.limit();
        }
        (SettingId::SpillSpace, Value::SpillSpace(space)) => {
            limits.spill_space = space.for_the_scan();
        }
        (SettingId::ReadAhead, Value::Amount(amount)) => {
            limits.read_ahead = ReadAhead::within_its_bounds(amount.limit().unwrap_or(u64::MAX));
        }
        (SettingId::Decoder, Value::Amount(amount)) => {
            if let Some(largest) = amount.limit() {
                limits.largest_decoder_history = largest;
            }
        }
        (SettingId::DecodedSolidArchiveSize, Value::Amount(amount)) => {
            limits.largest_solid_blocks = amount.limit();
        }
        (SettingId::EveryMatch, Value::Switch(on)) => {
            scan.matching = if on {
                Matching::EveryMatch
            } else {
                Matching::FirstMatch
            };
        }
        (SettingId::PotentiallyUnwanted, Value::Switch(on)) => scan.potentially_unwanted = on,
        (SettingId::HeuristicPrecedence, Value::Switch(on)) => scan.heuristic_precedence = on,
        (SettingId::CertificateValidityTime, Value::Moment(moment)) => {
            scan.validity_moment = moment.for_the_scan();
        }
        (SettingId::CertificateTrust, Value::Switch(on)) => {
            scan.certificate_trust = if on {
                CertificateTrust::ByTrustingRules
            } else {
                CertificateTrust::Never
            };
        }
        (SettingId::AllProgramsWork, Value::Amount(amount)) => {
            limits.longest_program_time = amount.limit().map(ScanTime::from_milliseconds);
        }
        (SettingId::ProgramWork, Value::Amount(amount)) => {
            limits.most_program_work = amount.limit();
        }
        (SettingId::ProgramState, Value::Amount(amount)) => {
            limits.largest_program_state = amount.limit();
        }
        (SettingId::ProgramBuffers, Value::Amount(amount)) => {
            if let Some(most) = amount.limit() {
                limits.most_program_buffer_bytes = most;
            }
        }
        (SettingId::PictureOrScript, Value::Amount(amount)) => {
            limits.largest_picture = amount.limit();
            limits.most_held_for_a_script = amount.limit();
        }
        (SettingId::EmbeddedExecutableSize, Value::Amount(amount)) => {
            limits.largest_embedded_executable = amount.limit();
        }
        (SettingId::MatchingState, Value::Amount(amount)) => {
            limits.largest_matching_state = amount.limit();
        }
        (SettingId::PictureHashes, Value::Switch(on)) => {
            scan.picture_hashes = if on {
                PictureHashes::Made
            } else {
                PictureHashes::NotMade
            };
        }
        (SettingId::Programs, Value::Switch(on)) => {
            scan.programs = if on {
                SignaturePrograms::Run
            } else {
                SignaturePrograms::NotRun
            };
        }
        (SettingId::UnsignedPrograms, Value::Switch(on)) => {
            scan.unsigned_programs = if on {
                UnsignedPrograms::Run
            } else {
                UnsignedPrograms::NotRun
            };
        }
        (SettingId::RawOnly, Value::Switch(on)) => {
            scan.object_steps = if on {
                ObjectSteps::RawOnly
            } else {
                ObjectSteps::Every
            };
        }
        (
            SettingId::FileSize
            | SettingId::ScanSize
            | SettingId::Objects
            | SettingId::Depth
            | SettingId::ScanWork
            | SettingId::CertificateTrustWork
            | SettingId::DecodedScriptSize
            | SettingId::RegularExpressionObjectSize
            | SettingId::NormalisedPageSize
            | SettingId::PageWithoutTagsSize
            | SettingId::NormalisedTextSize
            | SettingId::ExcessContainerRecords
            | SettingId::ReadsPerScannedByte
            | SettingId::SectionHashBytesPerObjectByte
            | SettingId::IconGroupEntries
            | SettingId::ExecutableImports
            | SettingId::RtfObjectDataDepth
            | SettingId::RegularExpressionSteps
            | SettingId::RegularExpressionChoices
            | SettingId::RegularExpressionStack
            | SettingId::WholeObjectBytes
            | SettingId::SecondPassPrograms
            | SettingId::WaitingCandidates
            | SettingId::HeldTypeFinds
            | SettingId::ResultsMemory
            | SettingId::ProducedBytes
            | SettingId::ReadAhead
            | SettingId::CertificateTrustMemory
            | SettingId::ContainerReading
            | SettingId::Decoder
            | SettingId::ExtraContent
            | SettingId::ExtraContentObjects
            | SettingId::ExtraContentWork
            | SettingId::DecodedSolidArchiveSize
            | SettingId::EveryMatch
            | SettingId::PotentiallyUnwanted
            | SettingId::HeuristicPrecedence
            | SettingId::RawOnly
            | SettingId::CertificateValidityTime
            | SettingId::CertificateTrust
            | SettingId::ProgramWork
            | SettingId::AllProgramsWork
            | SettingId::ProgramState
            | SettingId::ProgramBuffers
            | SettingId::Programs
            | SettingId::UnsignedPrograms
            | SettingId::PictureOrScript
            | SettingId::EmbeddedExecutableSize
            | SettingId::PictureHashes
            | SettingId::MatchingState,
            Value::Amount(_)
            | Value::Count(_)
            | Value::Depth(_)
            | Value::Switch(_)
            | Value::OutputFormat(_)
            | Value::Threads(_)
            | Value::SpillSpace(_)
            | Value::Path(_)
            | Value::Absent
            | Value::Versions(_)
            | Value::DatabaseNames(_)
            | Value::Moment(_)
            | Value::WebAddresses(_)
            | Value::WebAddress(_)
            | Value::ExcludedPaths(_)
            | Value::MemoryBudget(_)
            | Value::OfAnotherSetting,
        )
        | (
            SettingId::OutputFormat
            | SettingId::ScansAtOnce
            | SettingId::MemoryBudget
            | SettingId::WalkDepth
            | SettingId::WalkEntries
            | SettingId::WalkOneFilesystem
            | SettingId::WalkFollowFileLinks
            | SettingId::WalkFollowDirectoryLinks
            | SettingId::WalkExclude
            | SettingId::SpillDirectory
            | SettingId::SpillSpace
            | SettingId::SpillCheckAtStart
            | SettingId::ImagePath
            | SettingId::UpdateDirectory
            | SettingId::OwnDatabases
            | SettingId::MinimumVersions
            | SettingId::OptionalDatabases
            | SettingId::MaxAge
            | SettingId::CompileMemory
            | SettingId::CompileTime
            | SettingId::DownloadSize
            | SettingId::DownloadTime
            | SettingId::Mirrors
            | SettingId::Proxy
            | SettingId::Attempts
            | SettingId::ConnectTimeout
            | SettingId::ReceiveTimeout
            | SettingId::ImageSize
            | SettingId::KeepPrevious
            | SettingId::KeepReplacedImagesFor
            | SettingId::ProgramProofDatabaseSteps
            | SettingId::SecurityCatalogueSteps
            | SettingId::SkipUnsupportedSignatures
            | SettingId::AllowExpiredDatabaseCertificates
            | SettingId::ConfinementRequired
            | SettingId::ImageCopyDirectory
            | SettingId::ImageLargestCopied
            | SettingId::ImageMapOverlayInPlace
            | SettingId::ImageCheckInterval
            | SettingId::SharedImageFolder,
            _,
        ) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setting_values::{Amount, Kind};
    use crate::setting_values::{SecondsSinceTheEpoch, SpillSpace, ValidityMoment};

    #[test]
    fn the_default_settings_are_the_scan_core_s_defaults() {
        let defaults = ScanSettings {
            largest_object_for_regular_expressions: Some(debar_scan::DEFAULT_LARGEST_FILE),
            ..ScanSettings::default()
        };
        assert_eq!(EffectiveSettings::defaults().scan_settings(), defaults);
    }

    #[test]
    fn one_scan_given_less_of_a_followed_setting_takes_less_of_what_follows_it_and_never_more() {
        let process = EffectiveSettings::defaults().with_setting("limits.objects", "unbounded");
        let extra_files_with = |files: &str| {
            process
                .tightened_for_one_scan(&[("limits.objects".to_owned(), files.to_owned())])
                .unwrap()
                .scan_settings()
                .limits
                .extra_content
                .most_files
        };
        assert_eq!(
            process.scan_settings().limits.extra_content.most_files,
            10_000
        );
        assert_eq!(extra_files_with("7"), 7);
        assert_eq!(extra_files_with("20000"), 10_000);
        let given_its_own = process.with_setting("limits.extra-content-objects", "50");
        let lowered = given_its_own
            .tightened_for_one_scan(&[("limits.objects".to_owned(), "7".to_owned())])
            .unwrap();
        assert_eq!(lowered.scan_settings().limits.extra_content.most_files, 50);
    }

    #[test]
    fn every_setting_changes_the_scan_it_bounds() {
        let defaults = EffectiveSettings::defaults();
        for index in 0..defaults.settings.len() {
            let mut changed = defaults.clone();
            let entry = changed.settings.get_mut(index).unwrap();
            if !entry.setting.reaches_the_scan_core() {
                continue;
            }
            let name = entry.setting.name();
            entry.value = match entry.value.clone() {
                Value::Switch(on) => Value::Switch(!on),
                Value::Amount(Amount::Bounded(amount)) => match entry.setting.kind {
                    Kind::SizeBetween { .. } => {
                        Value::Amount(Amount::Bounded(amount.checked_add(1).unwrap()))
                    }
                    _ => Value::Amount(Amount::Bounded(amount.checked_sub(1).unwrap())),
                },
                Value::Amount(Amount::Unbounded) => Value::Amount(Amount::Bounded(1)),
                Value::Count(count) => Value::Count(count.checked_sub(1).unwrap()),
                Value::Depth(level) => Value::Depth(crate::setting_values::Level::of(
                    debar_scan::DeepestLevel::new(level.get().checked_sub(1).unwrap()).unwrap(),
                )),
                Value::Moment(ValidityMoment::ScanTime) => {
                    Value::Moment(ValidityMoment::Fixed(SecondsSinceTheEpoch(0)))
                }
                Value::Moment(ValidityMoment::DatabasesBuildTime | ValidityMoment::Fixed(_)) => {
                    Value::Moment(ValidityMoment::ScanTime)
                }
                Value::SpillSpace(_) => Value::SpillSpace(SpillSpace::Unbounded),
                Value::MemoryBudget(_) => Value::MemoryBudget(MemoryBudget::Bounded(1)),
                Value::OutputFormat(_)
                | Value::Threads(_)
                | Value::Path(_)
                | Value::Absent
                | Value::OfAnotherSetting
                | Value::Versions(_)
                | Value::DatabaseNames(_)
                | Value::WebAddresses(_)
                | Value::WebAddress(_)
                | Value::ExcludedPaths(_) => continue,
            };
            assert_ne!(changed.scan_settings(), defaults.scan_settings(), "{name}");
        }
    }
}
