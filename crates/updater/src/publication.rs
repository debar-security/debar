use std::ffi::OsStr;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use debar_platform::filesystem::{
    BoundedReadError, FilesystemError, hard_link, identity_of, read_file_of_at_most, real_path_of,
    remove_file, replace_file, sync_folder, write_new_read_only_file,
};

use crate::AfterPublishing;
use crate::generations::{FinishedGeneration, Generations};
use crate::image_path_refusal::ImagePathRefusal;
use crate::random_names::{RANDOM_NAME_DIGITS, is_a_random_name, random_name};
use crate::staging::names_that_are_text_in;
use crate::update_error::UpdateError;

pub(crate) const PUBLISHERS_OWN_PREFIX: &str = ".debar-publishing";
const PARTIAL_LINK_PREFIX: &str = ".debar-publishing-";
pub(crate) const IMAGE_LOCK_NAME: &str = ".debar-publishing.lock";
const PARTIAL_LINK_RECORD_SUFFIX: &str = ".publishing";
const LONGEST_PARTIAL_LINK_PATH: u64 = 4095;

pub(crate) enum PublicationRefused {
    LinkRemoved(UpdateError),
    LinkLeft {
        error: Box<UpdateError>,
        link: PathBuf,
        removal: FilesystemError,
    },
}

pub(crate) fn publish(
    generations: &Generations,
    finished: &FinishedGeneration,
    image_path: &Path,
) -> Result<Vec<AfterPublishing>, PublicationRefused> {
    let refused = PublicationRefused::LinkRemoved;
    let folder = image_path
        .parent()
        .ok_or_else(|| refused(UpdateError::ImagePathHasNoFolder(image_path.to_path_buf())))?;
    let real_folder =
        real_path_of(folder).map_err(|error| refused(UpdateError::Filesystem(error)))?;
    refuse_a_folder_too_long_to_record(image_path, &real_folder).map_err(refused)?;
    let partial = real_folder.join(random_name(PARTIAL_LINK_PREFIX).map_err(refused)?);
    record_the_partial_link(generations, finished.name(), &partial)
        .map_err(|error| refused(UpdateError::Filesystem(error)))?;
    if let Err(error) = hard_link(&finished.image_path(), &partial) {
        return Err(refused(forgetting_the_partial_link(
            generations,
            finished.name(),
            UpdateError::Filesystem(error),
        )));
    }
    if let Err(error) = sync_folder(folder).and_then(|()| replace_file(&partial, image_path)) {
        return Err(match remove_file(&partial) {
            Ok(()) => refused(UpdateError::Filesystem(error)),
            Err(removal) => PublicationRefused::LinkLeft {
                error: Box::new(UpdateError::Filesystem(error)),
                link: partial,
                removal,
            },
        });
    }
    Ok(sync_folder(folder)
        .err()
        .map(AfterPublishing::NotSyncedAfterTheRename)
        .into_iter()
        .collect())
}

pub(crate) fn refuse_a_folder_too_long_to_record(
    image_path: &Path,
    real_folder: &Path,
) -> Result<(), UpdateError> {
    let partial_link_bytes = real_folder
        .as_os_str()
        .len()
        .saturating_add(1)
        .saturating_add(PARTIAL_LINK_PREFIX.len())
        .saturating_add(RANDOM_NAME_DIGITS);
    if u64::try_from(partial_link_bytes).unwrap_or(u64::MAX) > LONGEST_PARTIAL_LINK_PATH {
        return Err(UpdateError::ImagePathRefused(
            ImagePathRefusal::FolderPathTooLong {
                image_path: image_path.to_path_buf(),
                most_bytes: LONGEST_PARTIAL_LINK_PATH,
            },
        ));
    }
    Ok(())
}

pub(crate) fn remove_partial_links_left(generations: &Generations) -> Result<(), UpdateError> {
    let root = generations.root();
    let mut removed_any = false;
    for name in names_that_are_text_in(root)? {
        let Some(generation) = name.strip_suffix(PARTIAL_LINK_RECORD_SUFFIX) else {
            continue;
        };
        let record = root.join(&name);
        if let Some(link) = read_the_partial_link(&record)? {
            settle_the_partial_link(generations.image_of(generation).as_deref(), &link)?;
        }
        remove_file(&record).map_err(UpdateError::Filesystem)?;
        removed_any = true;
    }
    if removed_any {
        sync_folder(root).map_err(UpdateError::Filesystem)?;
    }
    Ok(())
}

fn record_the_partial_link(
    generations: &Generations,
    generation: &str,
    link: &Path,
) -> Result<(), FilesystemError> {
    write_new_read_only_file(
        &partial_link_record(generations, generation),
        link.as_os_str().as_bytes(),
    )?;
    sync_folder(generations.root())
}

fn forgetting_the_partial_link(
    generations: &Generations,
    generation: &str,
    error: UpdateError,
) -> UpdateError {
    let record = partial_link_record(generations, generation);
    match remove_file(&record).and_then(|()| sync_folder(generations.root())) {
        Ok(()) => error,
        Err(removal) => UpdateError::PartialLinkRecordLeft {
            error: Box::new(error),
            record,
            removal,
        },
    }
}

fn partial_link_record(generations: &Generations, generation: &str) -> PathBuf {
    generations
        .root()
        .join(format!("{generation}{PARTIAL_LINK_RECORD_SUFFIX}"))
}

fn read_the_partial_link(record: &Path) -> Result<Option<PathBuf>, UpdateError> {
    match read_file_of_at_most(record, LONGEST_PARTIAL_LINK_PATH) {
        Ok(link) => Ok(Some(PathBuf::from(OsStr::from_bytes(&link)))),
        Err(BoundedReadError::Unreadable(error)) if error.reason.kind() == ErrorKind::NotFound => {
            Ok(None)
        }
        Err(BoundedReadError::Unreadable(error)) => Err(UpdateError::Filesystem(error)),
        Err(BoundedReadError::LargerThan { path, .. }) => {
            Err(UpdateError::GenerationRecordMalformed { path })
        }
    }
}

fn settle_the_partial_link(image: Option<&Path>, link: &Path) -> Result<(), UpdateError> {
    let named_as_a_partial_link = link
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| is_a_random_name(name, PARTIAL_LINK_PREFIX));
    let Some(folder) = link.parent().filter(|_| named_as_a_partial_link) else {
        return Ok(());
    };
    match identity_of(link).map_err(UpdateError::Filesystem)? {
        None => {
            if identity_of(folder)
                .map_err(UpdateError::Filesystem)?
                .is_some()
            {
                sync_folder(folder).map_err(UpdateError::Filesystem)?;
            }
        }
        Some(linked) => {
            let generation_image = match image {
                Some(image) => identity_of(image).map_err(UpdateError::Filesystem)?,
                None => None,
            };
            if generation_image == Some(linked) {
                remove_file(link).map_err(UpdateError::Filesystem)?;
                sync_folder(folder).map_err(UpdateError::Filesystem)?;
            }
        }
    }
    Ok(())
}
