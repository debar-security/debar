use std::ffi::OsStr;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use debar_platform::filesystem::{
    BoundedReadError, FileIdentity, FilesystemError, identity_of, publish_read_only_file,
    read_file_of_at_most, real_path_of, remove_file, replace_file, sync_folder,
};

use crate::UpdateSettings;
use crate::image_path_refusal::ImagePathRefusal;
use crate::update_error::UpdateError;

const RECORD: &str = "image-path";
const PENDING_RECORD: &str = "image-path.pending";
const LONGEST_RECORDED_IMAGE_PATH: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recording {
    Recorded,
    NotYetRecorded,
}

pub(crate) struct ImagePathBinding {
    directory: PathBuf,
    served: PathBuf,
    recording: Recording,
}

impl ImagePathBinding {
    pub(crate) fn for_this_update(
        settings: &UpdateSettings,
        image_folder: &Path,
        generation_images: &[FileIdentity],
    ) -> Result<Self, UpdateError> {
        let file_name = settings
            .image_path
            .file_name()
            .ok_or_else(|| UpdateError::ImagePathHasNoFolder(settings.image_path.clone()))?;
        let served = real_path_of(image_folder)
            .map_err(UpdateError::Filesystem)?
            .join(file_name);
        let mut binding = Self {
            directory: settings.directory.clone(),
            served,
            recording: Recording::NotYetRecorded,
        };
        let recorded = match binding.read(RECORD)? {
            Some(recorded) => Some(recorded),
            None => binding.settle_the_pending_record(generation_images)?,
        };
        match recorded {
            Some(recorded) if recorded == binding.served => {
                binding.recording = Recording::Recorded;
                Ok(binding)
            }
            Some(recorded) => Err(UpdateError::ImagePathRefused(
                ImagePathRefusal::ServedByAnotherImagePath {
                    directory: binding.directory,
                    recorded,
                    given: binding.served,
                },
            )),
            None => Ok(binding),
        }
    }

    pub(crate) fn record(&mut self) -> Result<(), FilesystemError> {
        if self.recording == Recording::NotYetRecorded {
            publish_read_only_file(&self.directory.join(RECORD), self.served_bytes())?;
            self.recording = Recording::Recorded;
        }
        Ok(())
    }

    pub(crate) fn record_as_pending(&self) -> Result<(), FilesystemError> {
        match self.recording {
            Recording::NotYetRecorded => {
                publish_read_only_file(&self.directory.join(PENDING_RECORD), self.served_bytes())
            }
            Recording::Recorded => Ok(()),
        }
    }

    pub(crate) fn complete_the_pending_record(&mut self) -> Result<(), FilesystemError> {
        if self.recording == Recording::NotYetRecorded {
            self.promote_the_pending_record()?;
            self.recording = Recording::Recorded;
        }
        Ok(())
    }

    fn settle_the_pending_record(
        &self,
        generation_images: &[FileIdentity],
    ) -> Result<Option<PathBuf>, UpdateError> {
        let Some(pending) = self.read(PENDING_RECORD)? else {
            return Ok(None);
        };
        let published = identity_of(&pending).map_err(UpdateError::Filesystem)?;
        if published.is_some_and(|published| generation_images.contains(&published)) {
            self.promote_the_pending_record()
                .map_err(UpdateError::Filesystem)?;
            Ok(Some(pending))
        } else {
            remove_file(&self.directory.join(PENDING_RECORD)).map_err(UpdateError::Filesystem)?;
            Ok(None)
        }
    }

    fn promote_the_pending_record(&self) -> Result<(), FilesystemError> {
        replace_file(
            &self.directory.join(PENDING_RECORD),
            &self.directory.join(RECORD),
        )?;
        sync_folder(&self.directory)
    }

    fn read(&self, name: &str) -> Result<Option<PathBuf>, UpdateError> {
        let path = self.directory.join(name);
        match read_file_of_at_most(&path, LONGEST_RECORDED_IMAGE_PATH) {
            Ok(recorded) => Ok(Some(PathBuf::from(OsStr::from_bytes(&recorded)))),
            Err(BoundedReadError::Unreadable(error))
                if error.reason.kind() == ErrorKind::NotFound =>
            {
                Ok(None)
            }
            Err(BoundedReadError::Unreadable(error)) => Err(UpdateError::Filesystem(error)),
            Err(BoundedReadError::LargerThan { path, .. }) => {
                Err(UpdateError::GenerationRecordMalformed { path })
            }
        }
    }

    fn served_bytes(&self) -> &[u8] {
        self.served.as_os_str().as_bytes()
    }
}
