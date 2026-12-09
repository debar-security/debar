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
    NamedLikeThePublishersOwnFiles {
        image_path: PathBuf,
    },
    FolderPathTooLong {
        image_path: PathBuf,
        most_bytes: u64,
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
            Self::NamedLikeThePublishersOwnFiles { image_path } => write!(
                formatter,
                "image.path {} is named like the files the updater keeps beside the image, whose names start {}; give the image another name",
                image_path.display(),
                crate::publication::PUBLISHERS_OWN_PREFIX
            ),
            Self::FolderPathTooLong {
                image_path,
                most_bytes,
            } => write!(
                formatter,
                "image.path {} is in a folder whose path is too long for the updater's partial link to stay within {most_bytes} bytes; move the image to a folder with a shorter path",
                image_path.display()
            ),
        }
    }
}
