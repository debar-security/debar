use std::path::{Path, PathBuf};

use debar_platform::filesystem::{
    FileIdentity, FilesystemError, hard_link, identity_of, remove_file, rename, sync_folder,
};

use crate::AfterPublishing;
use crate::generations::FinishedGeneration;
use crate::random_names::{is_a_random_name, random_name};
use crate::staging::names_that_are_text_in;
use crate::update_error::UpdateError;

pub(crate) const PUBLISHERS_OWN_PREFIX: &str = ".debar-publishing";
const PARTIAL_LINK_PREFIX: &str = ".debar-publishing-";
pub(crate) const IMAGE_LOCK_NAME: &str = ".debar-publishing.lock";

pub(crate) enum PublicationRefused {
    LinkRemoved(UpdateError),
    LinkLeft {
        error: Box<UpdateError>,
        link: PathBuf,
        removal: FilesystemError,
    },
}

pub(crate) fn publish(
    finished: &FinishedGeneration,
    image_path: &Path,
) -> Result<Vec<AfterPublishing>, PublicationRefused> {
    let refused = PublicationRefused::LinkRemoved;
    let folder = image_path
        .parent()
        .ok_or_else(|| refused(UpdateError::ImagePathHasNoFolder(image_path.to_path_buf())))?;
    let partial = folder.join(random_name(PARTIAL_LINK_PREFIX).map_err(refused)?);
    hard_link(&finished.image_path(), &partial)
        .map_err(|error| refused(UpdateError::Filesystem(error)))?;
    if let Err(error) = sync_folder(folder).and_then(|()| rename(&partial, image_path)) {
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

pub(crate) fn sweep_partial_links(
    image_path: &Path,
    generation_images: &[FileIdentity],
) -> Result<(), UpdateError> {
    let folder = image_path
        .parent()
        .ok_or_else(|| UpdateError::ImagePathHasNoFolder(image_path.to_path_buf()))?;
    for name in names_that_are_text_in(folder)? {
        if !is_a_random_name(&name, PARTIAL_LINK_PREFIX) {
            continue;
        }
        let link = folder.join(name);
        let identity = identity_of(&link).map_err(UpdateError::Filesystem)?;
        if identity.is_some_and(|identity| generation_images.contains(&identity)) {
            remove_file(&link).map_err(UpdateError::Filesystem)?;
        }
    }
    Ok(())
}
