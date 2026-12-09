use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use debar_platform::filesystem::{FilesystemError, identity_of};
use debar_platform::mapped_file::{MappedFile, MappingError, MappingRules};
use debar_platform::stopwatch::Stopwatch;
use debar_platform::threads::start_thread;

use crate::comparison_report::ReadyImageError;
use crate::effective_settings::{EffectiveSettings, IMAGE_DECLARED_LENGTH};
use crate::held_image::HeldImage;

#[derive(Clone)]
pub struct Image {
    shared: Arc<Shared>,
}

struct Shared {
    path: PathBuf,
    copy_directory: PathBuf,
    largest_copied: u64,
    held: Mutex<Held>,
    one_check_at_a_time: Mutex<()>,
}

struct Held {
    current: Arc<HeldImage>,
    previous: Weak<HeldImage>,
    since_the_last_check: Stopwatch,
    check_started: bool,
    refusal: Option<String>,
}

#[derive(Debug)]
pub enum ImageCheck {
    Unchanged,
    Switched,
    WaitingForScans,
    Refused(ImageError),
}

#[derive(Debug)]
pub struct ImageError {
    path: PathBuf,
    failure: ImageFailure,
}

#[derive(Debug)]
enum ImageFailure {
    Uninspectable(FilesystemError),
    Unmappable(MappingError),
    Unusable(ReadyImageError),
}

impl ImageError {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn image_does_not_exist(&self) -> bool {
        matches!(
            &self.failure,
            ImageFailure::Unmappable(MappingError::Open { reason, .. })
                if reason.kind() == ErrorKind::NotFound
        )
    }
}

impl fmt::Display for ImageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self.path.display();
        match &self.failure {
            ImageFailure::Uninspectable(error) => {
                write!(
                    formatter,
                    "cannot look for a newer image at {path}: {error}"
                )
            }
            ImageFailure::Unmappable(error) => {
                write!(formatter, "cannot map the image {path}: {error}")
            }
            ImageFailure::Unusable(error) => {
                write!(formatter, "cannot use the image {path}: {error}")
            }
        }
    }
}

impl std::error::Error for ImageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.failure {
            ImageFailure::Uninspectable(error) => Some(error),
            ImageFailure::Unmappable(error) => Some(error),
            ImageFailure::Unusable(error) => Some(error),
        }
    }
}

impl Image {
    pub fn open(path: &Path, settings: &EffectiveSettings) -> Result<Self, ImageError> {
        let command = settings.command_settings();
        let first = held_image_at(path, &command.mapping_rules())?;
        Ok(Self {
            shared: Arc::new(Shared {
                path: path.to_path_buf(),
                copy_directory: command.image_copy_directory,
                largest_copied: command.image_largest_copied,
                held: Mutex::new(Held {
                    current: Arc::new(first),
                    previous: Weak::new(),
                    since_the_last_check: Stopwatch::start(),
                    check_started: false,
                    refusal: None,
                }),
                one_check_at_a_time: Mutex::new(()),
            }),
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.shared.path
    }

    #[must_use]
    pub fn digest(&self) -> String {
        self.shared.held().current.digest().to_owned()
    }

    #[must_use]
    pub fn refusal(&self) -> Option<String> {
        self.shared.held().refusal.clone()
    }

    #[must_use]
    pub fn check_now(&self) -> ImageCheck {
        self.shared.check()
    }

    pub(crate) fn for_a_scan(&self, check_interval: Option<Duration>) -> Arc<HeldImage> {
        let (current, due) = {
            let mut held = self.shared.held();
            let due = !held.check_started
                && check_interval
                    .is_some_and(|interval| held.since_the_last_check.elapsed() >= interval);
            if due {
                held.check_started = true;
            }
            (Arc::clone(&held.current), due)
        };
        if due {
            let shared = Arc::clone(&self.shared);
            let checking = start_thread(move || shared.background_check());
            if checking.is_err() {
                self.shared.background_check();
            }
        }
        current
    }
}

impl Shared {
    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn background_check(&self) {
        let _ = self.check();
        self.held().check_started = false;
    }

    fn check(&self) -> ImageCheck {
        let checked = {
            let _one_at_a_time = self
                .one_check_at_a_time
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.take_a_newer_image()
        };
        let mut held = self.held();
        held.since_the_last_check = Stopwatch::start();
        match &checked {
            ImageCheck::Refused(error) => held.refusal = Some(error.to_string()),
            ImageCheck::Switched => held.refusal = None,
            ImageCheck::Unchanged | ImageCheck::WaitingForScans => {}
        }
        checked
    }

    fn take_a_newer_image(&self) -> ImageCheck {
        let (opened_from, oldest_still_held) = {
            let held = self.held();
            (
                held.current.source_identity(),
                held.previous.strong_count() > 0,
            )
        };
        let published = match identity_of(&self.path) {
            Ok(published) => published,
            Err(error) => {
                return ImageCheck::Refused(ImageError {
                    path: self.path.clone(),
                    failure: ImageFailure::Uninspectable(error),
                });
            }
        };
        if published.is_none_or(|published| published == opened_from) {
            return ImageCheck::Unchanged;
        }
        if oldest_still_held {
            return ImageCheck::WaitingForScans;
        }
        let rules = MappingRules {
            copy_directory: &self.copy_directory,
            largest_copied: self.largest_copied,
            declared_length: IMAGE_DECLARED_LENGTH,
        };
        let newer = match held_image_at(&self.path, &rules) {
            Ok(newer) => newer,
            Err(error) => return ImageCheck::Refused(error),
        };
        let mut held = self.held();
        held.previous = Arc::downgrade(&held.current);
        held.current = Arc::new(newer);
        ImageCheck::Switched
    }
}

fn held_image_at(path: &Path, rules: &MappingRules<'_>) -> Result<HeldImage, ImageError> {
    let failed = |failure| ImageError {
        path: path.to_path_buf(),
        failure,
    };
    let mapped =
        MappedFile::open(path, rules).map_err(|error| failed(ImageFailure::Unmappable(error)))?;
    HeldImage::opened_from(mapped).map_err(|error| failed(ImageFailure::Unusable(error)))
}
