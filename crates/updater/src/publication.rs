use std::fmt::Write as _;
use std::path::Path;

use debar_platform::filesystem::{hard_link, remove_file, rename, sync_folder};

use crate::staging::text_names_in;
use debar_platform::randomness::fill_with_random_bytes;

use crate::AfterPublishing;
use crate::generations::FinishedGeneration;
use crate::update_error::UpdateError;

const RANDOM_NAME_BYTES: usize = 8;

pub(crate) fn publish(
    finished: &FinishedGeneration,
    image_path: &Path,
) -> Result<Vec<AfterPublishing>, UpdateError> {
    let folder = image_path
        .parent()
        .ok_or_else(|| UpdateError::ImagePathHasNoFolder(image_path.to_path_buf()))?;
    let image_name = image_path
        .file_name()
        .ok_or_else(|| UpdateError::ImagePathHasNoFolder(image_path.to_path_buf()))?
        .to_string_lossy();
    let mut random = [0u8; RANDOM_NAME_BYTES];
    fill_with_random_bytes(&mut random).map_err(UpdateError::Randomness)?;
    let partial_name = random
        .iter()
        .fold(format!(".{image_name}.partial-"), |mut name, byte| {
            let _ = write!(name, "{byte:02x}");
            name
        });
    let partial = folder.join(partial_name);
    hard_link(&finished.image_path(), &partial).map_err(UpdateError::Filesystem)?;
    sync_folder(folder).map_err(UpdateError::Filesystem)?;
    rename(&partial, image_path).map_err(UpdateError::Filesystem)?;
    Ok(sync_folder(folder)
        .err()
        .map(AfterPublishing::NotSyncedAfterTheRename)
        .into_iter()
        .collect())
}

pub(crate) fn sweep_partial_links(image_path: &Path) -> Result<(), UpdateError> {
    let (Some(folder), Some(image_name)) = (image_path.parent(), image_path.file_name()) else {
        return Err(UpdateError::ImagePathHasNoFolder(image_path.to_path_buf()));
    };
    let prefix = format!(".{}.partial-", image_name.to_string_lossy());
    for name in text_names_in(folder)? {
        if name.starts_with(&prefix) {
            remove_file(&folder.join(name)).map_err(UpdateError::Filesystem)?;
        }
    }
    Ok(())
}
