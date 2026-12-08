use std::fmt;
use std::path::PathBuf;

#[derive(Debug)]
pub enum ImagePathRefusal {
    ServedByAnotherImagePath {
        directory: PathBuf,
        recorded: PathBuf,
        given: PathBuf,
    },
    NotFromThisStore {
        image_path: PathBuf,
        directory: PathBuf,
    },
    OnAnotherFilesystem {
        image_path: PathBuf,
        directory: PathBuf,
    },
    InsideTheUpdateDirectory {
        image_path: PathBuf,
        directory: PathBuf,
    },
}

impl fmt::Display for ImagePathRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ServedByAnotherImagePath {
                directory,
                recorded,
                given,
            } => write!(
                formatter,
                "update.directory {} serves image.path {}, not {}; give each image.path its own update.directory",
                directory.display(),
                recorded.display(),
                given.display()
            ),
            Self::NotFromThisStore {
                image_path,
                directory,
            } => write!(
                formatter,
                "image.path {} holds an image no generation in update.directory {} accounts for, so publishing could put older databases over it; give --replace-unaccounted-image to replace it",
                image_path.display(),
                directory.display()
            ),
            Self::OnAnotherFilesystem {
                image_path,
                directory,
            } => write!(
                formatter,
                "image.path {} is not on the same filesystem as update.directory {}, so a generation cannot be published by one rename",
                image_path.display(),
                directory.display()
            ),
            Self::InsideTheUpdateDirectory {
                image_path,
                directory,
            } => write!(
                formatter,
                "image.path {} lies inside update.directory {}, where it could take the place of what the updater keeps there; put it outside",
                image_path.display(),
                directory.display()
            ),
        }
    }
}
