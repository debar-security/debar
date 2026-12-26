use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use debar_clamav_update_rules::VerificationError;

use crate::compiler_child::CompileFailure;

pub(crate) const REFUSAL_REMEDY: &str = "Debar needs a database source the operator provides: a folder of the publisher's databases (debar update --from FOLDER) or the address of a server that serves them (update.mirrors)";
use debar_platform::clock::ClockBeforeTheEpoch;
use debar_platform::filesystem::{
    BoundedReadError, FilesystemError, FolderLockError, FolderRefusal, InvalidFileName,
    PrivateFileRefused, TimedReadError,
};
use debar_platform::network::ProxyRefused;
use debar_platform::process::ProcessError;
use debar_platform::randomness::RandomnessUnavailable;

use crate::database_set::{FloorSource, HeldSignatureRefused};
use crate::image_path_refusal::ImagePathRefusal;
use crate::mirror_intake::MirrorFailure;
use crate::retry_later::MirrorWait;

#[derive(Debug)]
pub enum UpdateError {
    ImagePathHasNoFolder(PathBuf),
    FolderRefused(FolderRefusal),
    ImagePathRefused(ImagePathRefusal),
    Lock(FolderLockError),
    Filesystem(FilesystemError),
    SourceRead(TimedReadError),
    DetachedSignatureUnreadable(BoundedReadError),
    FileNameNotText(PathBuf),
    NotWholeAndSigned {
        file: String,
    },
    NotVerified(VerificationError),
    NotAListedDatabase {
        database: String,
    },
    BelowItsFloor {
        database: String,
        version: u32,
        floor: u32,
        floor_from: FloorSource,
    },
    NoDatabases,
    HeldSignatureRefused {
        refused: HeldSignatureRefused,
        setting_would_do_without_it: bool,
    },
    MissingDatabases {
        missing: Vec<&'static str>,
    },
    NoSignedTime,
    NoSignedTimeFor {
        database: String,
    },
    DatabaseTooOld {
        database: String,
        age: Duration,
        max_age: Duration,
    },
    TooOld {
        newest_age: Duration,
        max_age: Duration,
    },
    Clock(ClockBeforeTheEpoch),
    NoRoom {
        directory: PathBuf,
        needed: u64,
        free: u64,
    },
    Randomness(RandomnessUnavailable),
    Process(ProcessError),
    CompilerName(InvalidFileName),
    Compile(CompileFailure),
    ImageRefused {
        reason: String,
    },
    GenerationRecordMalformed {
        path: PathBuf,
    },
    Discarded {
        error: Box<UpdateError>,
        removal: FilesystemError,
    },
    PartialLinkLeft {
        error: Box<UpdateError>,
        link: PathBuf,
        removal: FilesystemError,
    },
    PartialLinkRecordLeft {
        error: Box<UpdateError>,
        record: PathBuf,
        removal: FilesystemError,
    },
    NoMirrors,
    ProxyRefused(ProxyRefused),
    ProxyCredentialsFile(PrivateFileRefused),
    RetryLaterUnreadable(BoundedReadError),
    RetryLaterRecordMalformed {
        path: PathBuf,
    },
    Mirrors {
        failures: Vec<MirrorFailure>,
        waiting: Vec<MirrorWait>,
    },
}

impl UpdateError {
    pub(crate) fn refuses_what_a_source_offered(&self) -> bool {
        match self {
            Self::NotWholeAndSigned { .. }
            | Self::NotVerified(_)
            | Self::NotAListedDatabase { .. }
            | Self::BelowItsFloor { .. }
            | Self::NoDatabases
            | Self::HeldSignatureRefused { .. }
            | Self::MissingDatabases { .. }
            | Self::NoSignedTime
            | Self::NoSignedTimeFor { .. }
            | Self::DatabaseTooOld { .. }
            | Self::TooOld { .. } => true,
            Self::ImagePathHasNoFolder(_)
            | Self::FolderRefused(_)
            | Self::ImagePathRefused(_)
            | Self::Lock(_)
            | Self::Filesystem(_)
            | Self::SourceRead(_)
            | Self::DetachedSignatureUnreadable(_)
            | Self::FileNameNotText(_)
            | Self::Clock(_)
            | Self::NoRoom { .. }
            | Self::Randomness(_)
            | Self::Process(_)
            | Self::CompilerName(_)
            | Self::Compile(_)
            | Self::ImageRefused { .. }
            | Self::GenerationRecordMalformed { .. }
            | Self::Discarded { .. }
            | Self::PartialLinkLeft { .. }
            | Self::PartialLinkRecordLeft { .. }
            | Self::NoMirrors
            | Self::ProxyRefused(_)
            | Self::ProxyCredentialsFile(_)
            | Self::RetryLaterUnreadable(_)
            | Self::RetryLaterRecordMalformed { .. }
            | Self::Mirrors { .. } => false,
        }
    }
}

impl fmt::Display for UpdateError {
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ImagePathHasNoFolder(path) => write!(
                formatter,
                "image.path {} names no file in a folder",
                path.display()
            ),
            Self::FolderRefused(refusal) => write!(formatter, "{refusal}"),
            Self::ImagePathRefused(refusal) => write!(formatter, "{refusal}"),
            Self::Lock(error) => write!(formatter, "{error}"),
            Self::Filesystem(error) => write!(formatter, "{error}"),
            Self::SourceRead(error) => write!(formatter, "{error}"),
            Self::FileNameNotText(path) => {
                write!(formatter, "{} has a name that is not UTF-8", path.display())
            }
            Self::NotWholeAndSigned { file } => write!(
                formatter,
                "{file} is not a whole database its publisher signed, so the folder is refused"
            ),
            Self::NotVerified(error) => write!(formatter, "{error}"),
            Self::NotAListedDatabase { database } => write!(
                formatter,
                "{database} is not a database the format part lists, so it has no floor to hold it to"
            ),
            Self::BelowItsFloor {
                database,
                version,
                floor,
                floor_from,
            } => write!(
                formatter,
                "{database} version {version} is below its floor {floor}, {}",
                floor_from.description()
            ),
            Self::NoDatabases => write!(
                formatter,
                "the source holds no whole signed database and there is no current generation"
            ),
            Self::HeldSignatureRefused {
                refused,
                setting_would_do_without_it,
            } => {
                write!(
                    formatter,
                    "{}, the signature file of the {} the current generation holds, is now refused, and the source does not offer that database, so it cannot be kept",
                    refused.file.display(),
                    refused.database
                )?;
                write_what_replaces_a_held_database(
                    formatter,
                    &refused.database,
                    *setting_would_do_without_it,
                )
            }
            Self::MissingDatabases { missing } => write!(
                formatter,
                "the image would be without {}, which the source does not offer and no current generation holds, so files only they detect would scan clean; take the update from a source that holds every database of the publisher's, or name in update.optional-databases each one to do without",
                missing.join(", ")
            ),
            Self::NoSignedTime => write!(
                formatter,
                "no database in the set carries a signed time, so its age is unknown; update.max-age refuses it unless it is unbounded"
            ),
            Self::NoSignedTimeFor { database } => write_a_database_s_age(formatter, database, None),
            Self::DatabaseTooOld {
                database,
                age,
                max_age,
            } => write_a_database_s_age(formatter, database, Some((*age, *max_age))),
            Self::TooOld {
                newest_age,
                max_age,
            } => write!(
                formatter,
                "the newest database was signed {} s ago, older than update.max-age ({} s)",
                newest_age.as_secs(),
                max_age.as_secs()
            ),
            Self::Clock(error) => write!(formatter, "{error}"),
            Self::NoRoom {
                directory,
                needed,
                free,
            } => write!(
                formatter,
                "{} has {free} bytes free and the update needs {needed}",
                directory.display()
            ),
            Self::Randomness(error) => write!(formatter, "{error}"),
            Self::Process(error) => write!(formatter, "{error}"),
            Self::CompilerName(error) => write!(formatter, "{error}"),
            Self::Compile(failure) => write!(formatter, "{failure}"),
            Self::ImageRefused { reason } => write!(
                formatter,
                "the new image does not pass the check a scanner makes: {reason}"
            ),
            Self::GenerationRecordMalformed { path } => {
                write!(formatter, "{} is malformed", path.display())
            }
            Self::Discarded { error, removal } => write!(
                formatter,
                "{error}; and the unfinished generation could not be removed: {removal}"
            ),
            Self::PartialLinkLeft {
                error,
                link,
                removal,
            } => write!(
                formatter,
                "{error}; and {} could not be removed ({removal}), so its generation is kept for the next update to remove both",
                link.display()
            ),
            Self::PartialLinkRecordLeft {
                error,
                record,
                removal,
            } => write!(
                formatter,
                "{error}; and the record of its partial link, {}, could not be removed ({removal}), so the next update removes it",
                record.display()
            ),
            Self::NoMirrors => write!(
                formatter,
                "update.mirrors names no mirror and no --from FOLDER was given, and Debar has no default source; {REFUSAL_REMEDY}"
            ),
            Self::ProxyRefused(refusal) => write!(formatter, "update.proxy is refused: {refusal}"),
            Self::ProxyCredentialsFile(refusal) => write!(
                formatter,
                "the proxy's credentials, read only from proxy-credentials in update.directory, are refused: {refusal}"
            ),
            Self::DetachedSignatureUnreadable(error) | Self::RetryLaterUnreadable(error) => {
                write!(formatter, "{error}")
            }
            Self::RetryLaterRecordMalformed { path } => write!(
                formatter,
                "{} is malformed; remove it to forget every mirror's retry-later time",
                path.display()
            ),
            Self::Mirrors { failures, waiting } => {
                write!(formatter, "no mirror in update.mirrors gave the databases:")?;
                for failure in failures {
                    write!(formatter, " {failure};")?;
                }
                for wait in waiting {
                    write!(
                        formatter,
                        " {} asked to retry after {} (seconds since 1970);",
                        wait.mirror, wait.until_seconds_since_the_epoch
                    )?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for UpdateError {}

pub(crate) fn write_what_replaces_a_held_database(
    formatter: &mut fmt::Formatter<'_>,
    database: &str,
    setting_would_do_without_it: bool,
) -> fmt::Result {
    write!(
        formatter,
        "; take the update from a source that holds {database}"
    )?;
    if setting_would_do_without_it {
        write!(
            formatter,
            ", or name {database} in update.optional-databases to publish without it"
        )?;
    }
    Ok(())
}

fn write_a_database_s_age(
    formatter: &mut fmt::Formatter<'_>,
    database: &str,
    signed_ago_and_most: Option<(Duration, Duration)>,
) -> fmt::Result {
    match signed_ago_and_most {
        None => write!(
            formatter,
            "{database} is expected to move and carries no signed time, so update.max-age refuses it unless that is unbounded"
        ),
        Some((age, max_age)) => write!(
            formatter,
            "{database}, which its publisher moves often, was signed {} s ago, older than update.max-age ({} s)",
            age.as_secs(),
            max_age.as_secs()
        ),
    }
}
