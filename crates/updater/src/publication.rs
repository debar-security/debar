use std::fmt::Write as _;
use std::path::Path;

use debar_platform::filesystem::{
    FileIdentity, hard_link, identity_of, remove_file, rename, sync_folder,
};

use crate::staging::names_that_are_text_in;
use debar_platform::randomness::fill_with_random_bytes;

use crate::AfterPublishing;
use crate::generations::FinishedGeneration;
use crate::update_error::UpdateError;

const RANDOM_NAME_BYTES: usize = 8;
const RANDOM_NAME_DIGITS: usize = 16;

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
        .fold(partial_link_prefix(&image_name), |mut name, byte| {
            let _ = write!(name, "{byte:02x}");
            name
        });
    let partial = folder.join(partial_name);
    hard_link(&finished.image_path(), &partial).map_err(UpdateError::Filesystem)?;
    if let Err(error) = sync_folder(folder).and_then(|()| rename(&partial, image_path)) {
        return Err(match remove_file(&partial) {
            Ok(()) => UpdateError::Filesystem(error),
            Err(removal) => UpdateError::Discarded {
                error: Box::new(UpdateError::Filesystem(error)),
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
    let (Some(folder), Some(image_name)) = (image_path.parent(), image_path.file_name()) else {
        return Err(UpdateError::ImagePathHasNoFolder(image_path.to_path_buf()));
    };
    let image_name = image_name.to_string_lossy();
    for name in names_that_are_text_in(folder)? {
        if !is_a_partial_link_name(&name, &image_name) {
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

fn partial_link_prefix(image_name: &str) -> String {
    format!(".{image_name}.partial-")
}

fn is_a_partial_link_name(name: &str, image_name: &str) -> bool {
    name.strip_prefix(&partial_link_prefix(image_name))
        .is_some_and(|random| {
            random.len() == RANDOM_NAME_DIGITS
                && random
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_name_the_publisher_makes_is_a_partial_link() {
        assert!(is_a_partial_link_name(
            ".image.partial-0123456789abcdef",
            "image"
        ));
        for not_one in [
            ".image.partial-notes",
            ".image.partial-0123456789ABCDEF",
            ".image.partial-0123456789abcde",
            ".image.partial-0123456789abcdef0",
            ".other.partial-0123456789abcdef",
            "image.partial-0123456789abcdef",
        ] {
            assert!(!is_a_partial_link_name(not_one, "image"), "{not_one}");
        }
    }
}
