#![forbid(unsafe_code)]

mod compiler_child;
mod database_set;
mod generations;
mod image_path_refusal;
mod publication;
mod staging;
mod update_error;

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use debar_clamav_update_rules::TEST_OBJECT;
use debar_platform::clock::time_since_the_epoch;
use debar_platform::filesystem::{
    BoundedReadError, FilesystemError, FolderLock, free_bytes_for_this_user, identity_of,
    on_the_same_filesystem, publish_read_only_file, read_file_of_at_most, real_path_of,
    refuse_unless_only_this_user_may_write,
};

pub use compiler_child::{CompileConfinement, CompileFailure};
pub use database_set::{DatabaseRecord, SignedTime};
pub use image_path_refusal::ImagePathRefusal;
pub use update_error::UpdateError;

use crate::database_set::{DatabaseSet, MinimumVersions, refuse_a_stale_set};
use crate::generations::{BuildingGeneration, Generations};
use crate::staging::Staging;

const LOCK_FILE_NAME: &str = "lock";
const IMAGE_PATH_RECORD: &str = "image-path";
const LONGEST_RECORDED_IMAGE_PATH: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateSettings {
    pub image_path: PathBuf,
    pub directory: PathBuf,
    pub own_databases: Option<PathBuf>,
    pub minimum_versions: Vec<(String, u32)>,
    pub max_age: Option<Duration>,
    pub compile_memory: u64,
    pub compile_time: Duration,
    pub download_size: u64,
    pub download_time: Duration,
    pub image_size: u64,
    pub keep_previous: u64,
    pub confinement_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publication {
    pub generation: String,
    pub databases: Vec<DatabaseRecord>,
    pub confinement: CompileConfinement,
}

#[derive(Debug)]
pub enum AfterPublishing {
    NotSyncedAfterTheRename(FilesystemError),
    StagingNotRemoved(FilesystemError),
    NotRecordedAsPublished(Box<UpdateError>),
    EarlierGenerationsNotRemoved(Box<UpdateError>),
    ImagePathNotRecorded(Box<UpdateError>),
}

impl fmt::Display for AfterPublishing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSyncedAfterTheRename(error) => write!(
                formatter,
                "the folder of image.path could not be synced after the rename, so the publication may not survive a crash: {error}"
            ),
            Self::NotRecordedAsPublished(error) => write!(
                formatter,
                "the new generation could not be recorded as published; the next update records it if it is still current: {error}"
            ),
            Self::ImagePathNotRecorded(error) => write!(
                formatter,
                "update.directory could not record the image.path it serves; the next update to publish records it: {error}"
            ),
            Self::EarlierGenerationsNotRemoved(error) => write!(
                formatter,
                "the generations past update.keep-previous could not be removed: {error}"
            ),
            Self::StagingNotRemoved(error) => {
                write!(
                    formatter,
                    "the staging folder could not be removed: {error}"
                )
            }
        }
    }
}

#[derive(Debug)]
pub enum UpdateOutcome {
    Published(Publication),
    PublishedWithWarnings {
        publication: Publication,
        warnings: Vec<AfterPublishing>,
    },
    NothingNew {
        databases: Vec<DatabaseRecord>,
    },
}

pub type ImageCheck<'a> = &'a dyn Fn(&Path, &[u8]) -> Result<(), String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaccountedImage {
    Refuse,
    Replace,
}

pub fn update_from_folder(
    settings: &UpdateSettings,
    source: &Path,
    unaccounted: UnaccountedImage,
    check_image_as_a_scanner_would: ImageCheck<'_>,
) -> Result<UpdateOutcome, UpdateError> {
    let image_folder = refuse_unsafe_folders(settings)?;
    refuse_an_image_folder_inside_the_update_directory(settings, &image_folder)?;
    let _locks = take_both_locks(settings, &image_folder)?;
    refuse_an_image_folder_inside_the_update_directory(settings, &image_folder)?;
    let served_image_path = served_image_path(settings, &image_folder)?;
    let mut image_path_record =
        refuse_a_store_serving_another_image_path(settings, &served_image_path)?;
    let generations = Generations::in_directory(&settings.directory)?;
    generations.sweep_unfinished()?;
    publication::sweep_partial_links(&settings.image_path, &generations.image_identities()?)?;
    let current = generations.current(&settings.image_path)?;
    if let Some(current) = &current {
        generations.record_as_published(current.name())?;
        if image_path_record == ImagePathRecord::NotYetRecorded {
            record_the_image_path(settings, &served_image_path).map_err(UpdateError::Filesystem)?;
            image_path_record = ImagePathRecord::Recorded;
        }
    }
    refuse_an_image_no_generation_accounts_for(settings, current.as_ref(), unaccounted)?;
    let staging = Staging::start(generations.root())?;
    let outcome = update_through(
        settings,
        source,
        &generations,
        current.as_ref(),
        &staging,
        check_image_as_a_scanner_would,
    )
    .map(|outcome| {
        record_the_served_image_path(outcome, settings, &served_image_path, image_path_record)
    });
    match (outcome, staging.discard()) {
        (outcome, Ok(())) => outcome,
        (Err(error), Err(removal)) => Err(UpdateError::Discarded {
            error: Box::new(error),
            removal,
        }),
        (Ok(UpdateOutcome::NothingNew { .. }), Err(removal)) => {
            Err(UpdateError::Filesystem(removal))
        }
        (Ok(UpdateOutcome::Published(publication)), Err(removal)) => {
            Ok(UpdateOutcome::PublishedWithWarnings {
                publication,
                warnings: vec![AfterPublishing::StagingNotRemoved(removal)],
            })
        }
        (
            Ok(UpdateOutcome::PublishedWithWarnings {
                publication,
                mut warnings,
            }),
            Err(removal),
        ) => {
            warnings.push(AfterPublishing::StagingNotRemoved(removal));
            Ok(UpdateOutcome::PublishedWithWarnings {
                publication,
                warnings,
            })
        }
    }
}

fn update_through(
    settings: &UpdateSettings,
    source: &Path,
    generations: &Generations,
    current: Option<&generations::Generation>,
    staging: &Staging,
    check_image_as_a_scanner_would: ImageCheck<'_>,
) -> Result<UpdateOutcome, UpdateError> {
    staging.receive(source, settings)?;
    let taken = staging.verify()?;
    let own_databases = generations::OwnDatabases::read(settings)?;
    let minimum_versions = MinimumVersions::from_settings(&settings.minimum_versions);
    let set = DatabaseSet::from_current_and_taken(current, taken, &minimum_versions, settings)?;
    let own_unchanged = match current {
        Some(current) => current.own_databases_match(&own_databases)?,
        None => false,
    };
    let now = time_since_the_epoch().map_err(UpdateError::Clock)?;
    refuse_a_stale_set(&set, settings.max_age, now)?;
    if !set.takes_anything() && own_unchanged {
        return Ok(UpdateOutcome::NothingNew {
            databases: set.records(),
        });
    }
    refuse_without_room_to_compile(settings, own_databases.bytes())?;
    let building = BuildingGeneration::start(generations)?;
    let finished = building.complete(
        current,
        &set,
        &own_databases,
        settings,
        TEST_OBJECT,
        check_image_as_a_scanner_would,
    )?;
    let mut warnings = match publication::publish(&finished, &settings.image_path) {
        Ok(warnings) => warnings,
        Err(error) => return Err(finished.discard(error)),
    };
    if let Err(error) = generations.record_as_published(finished.name()) {
        warnings.push(AfterPublishing::NotRecordedAsPublished(Box::new(error)));
    }
    let the_rename_is_durable = !warnings
        .iter()
        .any(|warning| matches!(warning, AfterPublishing::NotSyncedAfterTheRename(_)));
    if the_rename_is_durable
        && let Err(error) = generations.keep_the_current_and_the_previous(
            finished.name(),
            current.map(generations::Generation::name),
            settings.keep_previous,
        )
    {
        warnings.push(AfterPublishing::EarlierGenerationsNotRemoved(Box::new(
            error,
        )));
    }
    let publication = Publication {
        generation: finished.name().to_owned(),
        databases: set.records(),
        confinement: finished.confinement().clone(),
    };
    Ok(if warnings.is_empty() {
        UpdateOutcome::Published(publication)
    } else {
        UpdateOutcome::PublishedWithWarnings {
            publication,
            warnings,
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImagePathRecord {
    Recorded,
    NotYetRecorded,
}

fn served_image_path(
    settings: &UpdateSettings,
    image_folder: &Path,
) -> Result<PathBuf, UpdateError> {
    let file_name = settings
        .image_path
        .file_name()
        .ok_or_else(|| UpdateError::ImagePathHasNoFolder(settings.image_path.clone()))?;
    Ok(real_path_of(image_folder)
        .map_err(UpdateError::Filesystem)?
        .join(file_name))
}

fn refuse_an_image_folder_inside_the_update_directory(
    settings: &UpdateSettings,
    image_folder: &Path,
) -> Result<(), UpdateError> {
    let store = identity_of(&settings.directory).map_err(UpdateError::Filesystem)?;
    let real_image_folder = real_path_of(image_folder).map_err(UpdateError::Filesystem)?;
    for folder in real_image_folder.ancestors() {
        if identity_of(folder).map_err(UpdateError::Filesystem)? == store {
            return Err(UpdateError::ImagePathRefused(
                ImagePathRefusal::InsideTheUpdateDirectory {
                    image_path: settings.image_path.clone(),
                    directory: settings.directory.clone(),
                },
            ));
        }
    }
    Ok(())
}

fn record_the_image_path(settings: &UpdateSettings, served: &Path) -> Result<(), FilesystemError> {
    use std::os::unix::ffi::OsStrExt as _;

    publish_read_only_file(
        &settings.directory.join(IMAGE_PATH_RECORD),
        served.as_os_str().as_bytes(),
    )
}

fn refuse_a_store_serving_another_image_path(
    settings: &UpdateSettings,
    served: &Path,
) -> Result<ImagePathRecord, UpdateError> {
    use std::os::unix::ffi::OsStrExt as _;

    let record = settings.directory.join(IMAGE_PATH_RECORD);
    match read_file_of_at_most(&record, LONGEST_RECORDED_IMAGE_PATH) {
        Ok(recorded) if recorded == served.as_os_str().as_bytes() => Ok(ImagePathRecord::Recorded),
        Ok(recorded) => Err(UpdateError::ImagePathRefused(
            ImagePathRefusal::ServedByAnotherImagePath {
                directory: settings.directory.clone(),
                recorded: PathBuf::from(std::ffi::OsStr::from_bytes(&recorded)),
                given: served.to_path_buf(),
            },
        )),
        Err(BoundedReadError::Unreadable(error))
            if error.reason.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(ImagePathRecord::NotYetRecorded)
        }
        Err(BoundedReadError::Unreadable(error)) => Err(UpdateError::Filesystem(error)),
        Err(BoundedReadError::LargerThan { path, .. }) => {
            Err(UpdateError::GenerationRecordMalformed { path })
        }
    }
}

fn record_the_served_image_path(
    outcome: UpdateOutcome,
    settings: &UpdateSettings,
    served: &Path,
    record: ImagePathRecord,
) -> UpdateOutcome {
    let (publication, mut warnings) = match (outcome, record) {
        (outcome @ UpdateOutcome::NothingNew { .. }, _) | (outcome, ImagePathRecord::Recorded) => {
            return outcome;
        }
        (UpdateOutcome::Published(publication), ImagePathRecord::NotYetRecorded) => {
            (publication, Vec::new())
        }
        (
            UpdateOutcome::PublishedWithWarnings {
                publication,
                warnings,
            },
            ImagePathRecord::NotYetRecorded,
        ) => (publication, warnings),
    };
    if let Err(error) = record_the_image_path(settings, served) {
        warnings.push(AfterPublishing::ImagePathNotRecorded(Box::new(
            UpdateError::Filesystem(error),
        )));
    }
    if warnings.is_empty() {
        UpdateOutcome::Published(publication)
    } else {
        UpdateOutcome::PublishedWithWarnings {
            publication,
            warnings,
        }
    }
}

fn refuse_an_image_no_generation_accounts_for(
    settings: &UpdateSettings,
    current: Option<&generations::Generation>,
    unaccounted: UnaccountedImage,
) -> Result<(), UpdateError> {
    let published = identity_of(&settings.image_path).map_err(UpdateError::Filesystem)?;
    match (current, published, unaccounted) {
        (None, Some(_), UnaccountedImage::Refuse) => Err(UpdateError::ImagePathRefused(
            ImagePathRefusal::NotFromThisStore {
                image_path: settings.image_path.clone(),
                directory: settings.directory.clone(),
            },
        )),
        (Some(_), _, _) | (None, None, _) | (None, Some(_), UnaccountedImage::Replace) => Ok(()),
    }
}

fn refuse_unsafe_folders(settings: &UpdateSettings) -> Result<PathBuf, UpdateError> {
    let image_folder = settings
        .image_path
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .ok_or_else(|| UpdateError::ImagePathHasNoFolder(settings.image_path.clone()))?;
    for folder in [
        Some(&settings.directory),
        settings.own_databases.as_ref(),
        Some(&image_folder),
    ]
    .into_iter()
    .flatten()
    {
        refuse_unless_only_this_user_may_write(folder).map_err(UpdateError::FolderRefused)?;
    }
    if !on_the_same_filesystem(&settings.directory, &image_folder)
        .map_err(UpdateError::Filesystem)?
    {
        return Err(UpdateError::ImagePathRefused(
            ImagePathRefusal::OnAnotherFilesystem {
                image_path: settings.image_path.clone(),
                directory: settings.directory.clone(),
            },
        ));
    }
    Ok(image_folder)
}

fn take_both_locks(
    settings: &UpdateSettings,
    image_folder: &Path,
) -> Result<[FolderLock; 2], UpdateError> {
    let image_lock_name = settings
        .image_path
        .file_name()
        .map(|name| {
            let mut name = name.to_os_string();
            name.push(".lock");
            name
        })
        .ok_or_else(|| UpdateError::ImagePathHasNoFolder(settings.image_path.clone()))?;
    let directory_lock =
        FolderLock::take(&settings.directory.join(LOCK_FILE_NAME)).map_err(UpdateError::Lock)?;
    let image_lock =
        FolderLock::take(&image_folder.join(image_lock_name)).map_err(UpdateError::Lock)?;
    Ok([directory_lock, image_lock])
}

const FILES_THE_COMPILE_WRITES: u64 = 2;

fn refuse_without_room_to_compile(
    settings: &UpdateSettings,
    own_databases_bytes: u64,
) -> Result<(), UpdateError> {
    let free = free_bytes_for_this_user(&settings.directory).map_err(UpdateError::Filesystem)?;
    refuse_unless_room(
        &settings.directory,
        free,
        room_to_compile(own_databases_bytes, settings.image_size),
    )
}

fn room_to_compile(own_databases_bytes: u64, image_size: u64) -> u64 {
    own_databases_bytes.saturating_add(image_size.saturating_mul(FILES_THE_COMPILE_WRITES))
}

pub(crate) fn refuse_without_room(
    settings: &UpdateSettings,
    needed: u64,
) -> Result<(), UpdateError> {
    let free = free_bytes_for_this_user(&settings.directory).map_err(UpdateError::Filesystem)?;
    refuse_unless_room(&settings.directory, free, needed)
}

fn refuse_unless_room(directory: &Path, free: u64, needed: u64) -> Result<(), UpdateError> {
    if free < needed {
        return Err(UpdateError::NoRoom {
            directory: directory.to_path_buf(),
            needed,
            free,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use super::*;

    #[test]
    fn a_compile_needs_room_for_both_files_it_writes_each_as_large_as_update_image_size() {
        let directory = Path::new("/updates");
        let (own, image_size) = (1_000, 1 << 20);
        let needed = room_to_compile(own, image_size);
        assert_eq!(needed, own + 2 * image_size);
        assert!(refuse_unless_room(directory, needed, needed).is_ok());
        assert!(matches!(
            refuse_unless_room(directory, needed - 1, needed),
            Err(UpdateError::NoRoom { needed: refused, free, .. })
                if refused == needed && free == needed - 1
        ));
    }
}
