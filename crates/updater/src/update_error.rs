use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use debar_clamav_update_rules::VerificationError;

use crate::compiler_child::CompileFailure;
use debar_platform::clock::ClockBeforeTheEpoch;
use debar_platform::filesystem::{
    FilesystemError, FolderLockError, FolderRefusal, InvalidFileName, TimedReadError,
};
use debar_platform::process::ProcessError;
use debar_platform::randomness::RandomnessUnavailable;

use crate::database_set::FloorSource;
use crate::image_path_refusal::ImagePathRefusal;

#[derive(Debug)]
pub enum UpdateError {
    ImagePathHasNoFolder(PathBuf),
    FolderRefused(FolderRefusal),
    ImagePathRefused(ImagePathRefusal),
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
