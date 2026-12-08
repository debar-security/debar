use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use debar_clamav_update_rules::VerificationError;
use debar_platform::clock::ClockBeforeTheEpoch;
use debar_platform::filesystem::{
    FilesystemError, FolderLockError, FolderRefusal, InvalidFileName, TimedReadError,
};
use debar_platform::process::{HowItEnded, ProcessError};
use debar_platform::randomness::RandomnessUnavailable;

use crate::database_set::FloorSource;

#[derive(Debug)]
pub enum UpdateError {
    ImagePathHasNoFolder(PathBuf),
    FolderRefused(FolderRefusal),
    ImageOnAnotherFilesystem {
        image_path: PathBuf,
        directory: PathBuf,
    },
    Lock(FolderLockError),
    Filesystem(FilesystemError),
    SourceRead(TimedReadError),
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
    ChildFailed {
        how: HowItEnded,
        error_output: String,
    },
    Unconfined {
        error_output: String,
    },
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
}

impl fmt::Display for UpdateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ImagePathHasNoFolder(path) => write!(
                formatter,
                "image.path {} names no file in a folder",
                path.display()
            ),
            Self::FolderRefused(refusal) => write!(formatter, "{refusal}"),
            Self::ImageOnAnotherFilesystem {
                image_path,
                directory,
            } => write!(
                formatter,
                "image.path {} is not on the same filesystem as update.directory {}, so a generation cannot be published by one rename",
                image_path.display(),
                directory.display()
            ),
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
                "the folder holds no whole signed database and there is no current generation"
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
            Self::ChildFailed { how, error_output } => {
                write_child_failure(formatter, how, error_output)
            }
            Self::Unconfined { error_output } => write!(
                formatter,
                "the compiler could not be confined and confinement.required is on: {}",
                error_output.trim_end()
            ),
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
        }
    }
}

impl std::error::Error for UpdateError {}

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

fn write_child_failure(
    formatter: &mut fmt::Formatter<'_>,
    how: &HowItEnded,
    error_output: &str,
) -> fmt::Result {
    let how = match how {
        HowItEnded::Exited(code) => format!("ended with {code}"),
        HowItEnded::EndedBySignal(signal) => format!(
            "was ended by signal {signal}, as an allocation past update.compile-memory ends it"
        ),
        HowItEnded::OutOfTime => "ran past update.compile-time and was ended".to_owned(),
    };
    write!(formatter, "the compiler {how}: {}", error_output.trim_end())
}
