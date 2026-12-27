use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use debar_platform::filesystem::{FileIdentity, FilesystemError};
use debar_platform::mapped_file::{
    MappedFile, MappingError, MappingPlace, MappingRules, Overlay, SharedFolder,
};
use debar_platform::stopwatch::Stopwatch;
use debar_platform::threads::start_thread;

use debar_matching::{MatchingStateUnreadable, largest_matching_state_bytes};

use crate::comparison_report::ReadyImageError;
use crate::confinement::ConfinementInForce;
use crate::database_versions::DatabaseDowngrade;
use crate::effective_settings::{EffectiveSettings, IMAGE_DECLARED_LENGTH, SettingsError};
use crate::held_image::HeldImage;

#[derive(Clone)]
pub struct Image {
    shared: Arc<Shared>,
}

struct Shared {
    place: MappingPlace,
    copy_directory: PathBuf,
    largest_copied: u64,
    overlay: Overlay,
    image_folder: SharedFolder,
    longest_between_checks: Option<Duration>,
    largest_matching_state: Option<u64>,
    held: Mutex<Held>,
    one_check_at_a_time: Mutex<()>,
}

struct Held {
    image: ImageState,
    check_started: bool,
    check_running_since: Option<Stopwatch>,
}

struct ImageState {
    current: Arc<HeldImage>,
    previous: Weak<HeldImage>,
    since_the_last_check: Stopwatch,
    refusal: Option<String>,
    waiting_for_scans_since: Option<Stopwatch>,
}

enum Checked {
    CurrentFoundAgain,
    NothingToTake,
    WaitingForScans,
    Refused(ImageError),
    Opened(HeldImage),
    MovedToAPrivateCopy {
        copy: HeldImage,
        refused: ImageError,
    },
}

type CheckTurn<'shared> = MutexGuard<'shared, ()>;

#[derive(Debug)]
pub enum ImageCheck {
    Unchanged,
    Switched,
    WaitingForScans,
    Refused(ImageError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewerImageDelay {
    CheckRunning { for_how_long: Duration },
    WaitingForScansOnTheOlderImage { for_how_long: Duration },
}

impl fmt::Display for NewerImageDelay {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CheckRunning { for_how_long } => write!(
                formatter,
                "the look for a newer image has run for {} s, waiting on the filesystem of the image path",
                for_how_long.as_secs()
            ),
            Self::WaitingForScansOnTheOlderImage { for_how_long } => write!(
                formatter,
                "a newer image has waited {} s for the scans still on the older of the two images held to end",
                for_how_long.as_secs()
            ),
        }
    }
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
    LeftInASharedFolder {
        refused: Box<ImageError>,
        not_copied: ReadyImageError,
    },
    LinkedBeyondAConfinedScansReach {
        target: PathBuf,
        refused: Box<ImageError>,
    },
    CheckedTooSeldom(Box<SettingsError>),
    MatchingStateUnreadable(MatchingStateUnreadable),
    MatchingStatePastItsSetting {
        needed: u64,
        largest: u64,
    },
    MatchingStateSettingBelowTheImages {
        scanners: Option<u64>,
        images: Option<u64>,
    },
    DatabaseDowngradedFromTheImageInUse(DatabaseDowngrade),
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
            ImageFailure::LeftInASharedFolder {
                refused,
                not_copied,
            } => write!(
                formatter,
                "{refused}; the image in use is mapped in place from a shared folder, which removes it once update.keep-replaced-images-for has passed, and it could not be moved to a private copy: {not_copied}"
            ),
            ImageFailure::LinkedBeyondAConfinedScansReach { target, refused } => write!(
                formatter,
                "{refused}; {path} is a symbolic link to {}, in another directory, and a confined scan reads only the directory the image path is in, so a newer image published at the link's target is not taken: publish images in that directory, as debar update does, or name the target as the image path",
                target.display()
            ),
            ImageFailure::CheckedTooSeldom(error) => {
                write!(formatter, "cannot open the image {path}: {error}")
            }
            ImageFailure::MatchingStateUnreadable(error) => write!(
                formatter,
                "cannot read the matching state the image {path} needs: {error}"
            ),
            ImageFailure::MatchingStatePastItsSetting { needed, largest } => write!(
                formatter,
                "the image {path} needs {needed} bytes of matching state per scan, more than memory.matching-state, {largest} bytes, lets one scan hold; raise memory.matching-state to at least {needed} bytes to use it"
            ),
            ImageFailure::MatchingStateSettingBelowTheImages { scanners, images } => write!(
                formatter,
                "the image {path} was opened letting an image need {} of matching state per scan, more than this scanner's memory.matching-state, {}, lets one scan hold; give both the same memory.matching-state",
                written_bytes(*images),
                written_bytes(*scanners)
            ),
            ImageFailure::DatabaseDowngradedFromTheImageInUse(downgrade) => write!(
                formatter,
                "refused the image {path}: {downgrade}; a running scanner never moves to older or fewer databases, so restart it to use this image"
            ),
        }
    }
}

impl std::error::Error for ImageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.failure {
            ImageFailure::Uninspectable(error) => Some(error),
            ImageFailure::Unmappable(error) => Some(error),
            ImageFailure::Unusable(error) => Some(error),
            ImageFailure::LeftInASharedFolder { not_copied, .. } => Some(not_copied),
            ImageFailure::LinkedBeyondAConfinedScansReach { refused, .. } => Some(refused.as_ref()),
            ImageFailure::CheckedTooSeldom(error) => Some(error.as_ref()),
            ImageFailure::MatchingStateUnreadable(error) => Some(error),
            ImageFailure::MatchingStatePastItsSetting { .. }
            | ImageFailure::MatchingStateSettingBelowTheImages { .. }
            | ImageFailure::DatabaseDowngradedFromTheImageInUse(_) => None,
        }
    }
}

impl Image {
    pub fn open(path: &Path, settings: &EffectiveSettings) -> Result<Self, ImageError> {
        settings
            .refuse_a_shared_folder_checked_too_seldom()
            .map_err(|error| ImageError {
                path: path.to_path_buf(),
                failure: ImageFailure::CheckedTooSeldom(Box::new(error)),
            })?;
        let command = settings.command_settings();
        let longest_between_checks = match command.shared_image_folder {
            SharedFolder::WrittenOnlyByItsPublisher => command.image_check_interval,
            SharedFolder::NotDeclared => None,
        };
        let place = MappingPlace::hold(path).map_err(|error| ImageError {
            path: path.to_path_buf(),
            failure: ImageFailure::Unmappable(error),
        })?;
        let largest_matching_state = settings.scan_settings().limits.largest_matching_state;
        let first = held_image_in(&place, &command.mapping_rules(), largest_matching_state)?;
        Ok(Self {
            shared: Arc::new(Shared {
                place,
                copy_directory: command.image_copy_directory,
                largest_copied: command.image_largest_copied,
                overlay: command.image_overlay,
                image_folder: command.shared_image_folder,
                longest_between_checks,
                largest_matching_state,
                held: Mutex::new(Held {
                    image: ImageState {
                        current: Arc::new(first),
                        previous: Weak::new(),
                        since_the_last_check: Stopwatch::start(),
                        refusal: None,
                        waiting_for_scans_since: None,
                    },
                    check_started: false,
                    check_running_since: None,
                }),
                one_check_at_a_time: Mutex::new(()),
            }),
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        self.shared.place.path()
    }

    #[must_use]
    pub(crate) fn place(&self) -> &MappingPlace {
        &self.shared.place
    }

    #[must_use]
    pub fn digest(&self) -> String {
        self.current().digest().to_owned()
    }

    #[must_use]
    pub fn mapped_from_a_shared_folder(&self) -> bool {
        self.current().mapped_from_a_shared_folder()
    }

    pub(crate) fn current(&self) -> Arc<HeldImage> {
        Arc::clone(&self.shared.held().image.current)
    }

    pub(crate) fn refuse_a_scanner_letting_one_scan_hold_less_matching_state(
        &self,
        scanners: Option<u64>,
    ) -> Result<(), ImageError> {
        let images = self.shared.largest_matching_state;
        let holds_every_image = match (scanners, images) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(scanners), Some(images)) => scanners >= images,
        };
        if holds_every_image {
            return Ok(());
        }
        Err(ImageError {
            path: self.path().to_path_buf(),
            failure: ImageFailure::MatchingStateSettingBelowTheImages { scanners, images },
        })
    }

    pub(crate) fn in_a_declared_shared_folder(&self) -> bool {
        self.shared.image_folder == SharedFolder::WrittenOnlyByItsPublisher
    }

    #[must_use]
    pub fn refusal(&self) -> Option<String> {
        self.shared.held().image.refusal.clone()
    }

    #[must_use]
    pub fn newer_image_delay(&self) -> Option<NewerImageDelay> {
        let held = self.shared.held();
        let running = held
            .check_running_since
            .map(|since| NewerImageDelay::CheckRunning {
                for_how_long: since.elapsed(),
            });
        let waiting = held.image.waiting_for_scans_since.map(|since| {
            NewerImageDelay::WaitingForScansOnTheOlderImage {
                for_how_long: since.elapsed(),
            }
        });
        running.or(waiting)
    }

    #[must_use]
    pub fn check_now(&self) -> ImageCheck {
        self.shared.check()
    }

    pub(crate) fn for_a_scan(&self, scanner_check_interval: Option<Duration>) -> Arc<HeldImage> {
        let check_interval =
            at_least_as_often(scanner_check_interval, self.shared.longest_between_checks);
        let (current, due) = self.current_and_whether_a_check_is_due(check_interval);
        if !due {
            return current;
        }
        if self.in_a_declared_shared_folder() {
            drop(current);
            self.shared.background_check();
            return Arc::clone(&self.shared.held().image.current);
        }
        let shared = Arc::clone(&self.shared);
        let checking = start_thread(move || shared.background_check());
        if checking.is_err() {
            self.shared.background_check();
        }
        current
    }

    fn current_and_whether_a_check_is_due(
        &self,
        check_interval: Option<Duration>,
    ) -> (Arc<HeldImage>, bool) {
        {
            let mut held = self.shared.held();
            let due = !held.check_started
                && check_interval
                    .is_some_and(|interval| held.image.since_the_last_check.elapsed() >= interval);
            if due {
                held.check_started = true;
            }
            (Arc::clone(&held.image.current), due)
        }
    }
}

fn at_least_as_often(asked: Option<Duration>, longest: Option<Duration>) -> Option<Duration> {
    match (asked, longest) {
        (Some(asked), Some(longest)) => Some(asked.min(longest)),
        (Some(interval), None) | (None, Some(interval)) => Some(interval),
        (None, None) => None,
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
        let turn = self
            .one_check_at_a_time
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.held().check_running_since = Some(Stopwatch::start());
        let checked = self.look_for_a_newer_image(&turn);
        self.record(turn, checked)
    }

    fn look_for_a_newer_image(&self, _turn: &CheckTurn<'_>) -> Checked {
        let (current, oldest_still_held) = {
            let held = self.held();
            (
                Arc::clone(&held.image.current),
                held.image.previous.strong_count() > 0,
            )
        };
        let opened_from = current.source_identity();
        let published = match self.published() {
            Ok(published) => published,
            Err(error) => return Checked::Refused(error),
        };
        let Some(published) = published else {
            return Checked::NothingToTake;
        };
        if published == opened_from {
            return Checked::CurrentFoundAgain;
        }
        if oldest_still_held {
            return Checked::WaitingForScans;
        }
        let rules = MappingRules {
            copy_directory: &self.copy_directory,
            largest_copied: self.largest_copied,
            declared_length: IMAGE_DECLARED_LENGTH,
            overlay: self.overlay,
            shared_folder: self.image_folder,
        };
        let opened = held_image_in(&self.place, &rules, self.largest_matching_state)
            .map_err(|refused| {
                naming_a_link_beyond_reach(
                    refused,
                    self.place.link_target_in_another_folder(),
                    ConfinementInForce::of_this_process(),
                )
            })
            .and_then(|newer| no_database_downgraded_from(&current, newer, self.place.path()));
        match opened {
            Ok(newer) => taken_while_still_published(opened_from, newer, self.published()),
            Err(refused) => after_a_refusal(&current, refused, |current| {
                current.private_copy(self.place.path(), &rules)
            }),
        }
    }

    fn published(&self) -> Result<Option<FileIdentity>, ImageError> {
        self.place.identity().map_err(|error| ImageError {
            path: self.place.path().to_path_buf(),
            failure: ImageFailure::Uninspectable(error),
        })
    }

    fn record(&self, _turn: CheckTurn<'_>, checked: Checked) -> ImageCheck {
        let mut held = self.held();
        let (next, reported) = held.image.after(checked);
        held.image = next;
        held.check_running_since = None;
        reported
    }
}

impl ImageState {
    fn after(&self, checked: Checked) -> (Self, ImageCheck) {
        let kept = |refusal, waiting_for_scans_since| Self {
            current: Arc::clone(&self.current),
            previous: Weak::clone(&self.previous),
            since_the_last_check: Stopwatch::start(),
            refusal,
            waiting_for_scans_since,
        };
        match checked {
            Checked::CurrentFoundAgain => (kept(None, None), ImageCheck::Unchanged),
            Checked::NothingToTake => (kept(self.refusal.clone(), None), ImageCheck::Unchanged),
            Checked::WaitingForScans => (
                kept(
                    self.refusal.clone(),
                    Some(
                        self.waiting_for_scans_since
                            .unwrap_or_else(Stopwatch::start),
                    ),
                ),
                ImageCheck::WaitingForScans,
            ),
            Checked::Refused(error) => (
                kept(Some(error.to_string()), None),
                ImageCheck::Refused(error),
            ),
            Checked::Opened(newer) => (
                Self {
                    current: Arc::new(newer),
                    previous: Arc::downgrade(&self.current),
                    since_the_last_check: Stopwatch::start(),
                    refusal: None,
                    waiting_for_scans_since: None,
                },
                ImageCheck::Switched,
            ),
            Checked::MovedToAPrivateCopy { copy, refused } => (
                Self {
                    current: Arc::new(copy),
                    previous: Arc::downgrade(&self.current),
                    since_the_last_check: Stopwatch::start(),
                    refusal: Some(refused.to_string()),
                    waiting_for_scans_since: None,
                },
                ImageCheck::Refused(refused),
            ),
        }
    }
}

fn naming_a_link_beyond_reach(
    refused: ImageError,
    link_target_in_another_folder: Option<&Path>,
    confinement: ConfinementInForce,
) -> ImageError {
    match (link_target_in_another_folder, confinement) {
        (Some(target), ConfinementInForce::Confined) => ImageError {
            path: refused.path.clone(),
            failure: ImageFailure::LinkedBeyondAConfinedScansReach {
                target: target.to_path_buf(),
                refused: Box::new(refused),
            },
        },
        (Some(_), ConfinementInForce::Unconfined) | (None, _) => refused,
    }
}

fn taken_while_still_published(
    current_source: FileIdentity,
    newer: HeldImage,
    published_after_the_open: Result<Option<FileIdentity>, ImageError>,
) -> Checked {
    if newer.source_identity() == current_source {
        return Checked::CurrentFoundAgain;
    }
    match published_after_the_open {
        Ok(Some(published)) if published == newer.source_identity() => Checked::Opened(newer),
        Ok(Some(published)) if published == current_source => Checked::CurrentFoundAgain,
        Ok(Some(_) | None) => Checked::NothingToTake,
        Err(error) => Checked::Refused(error),
    }
}

fn after_a_refusal(
    current: &HeldImage,
    refused: ImageError,
    privately_copied: impl FnOnce(&HeldImage) -> Result<HeldImage, ReadyImageError>,
) -> Checked {
    if !current.mapped_from_a_shared_folder() {
        return Checked::Refused(refused);
    }
    match privately_copied(current) {
        Ok(copy) => Checked::MovedToAPrivateCopy { copy, refused },
        Err(not_copied) => Checked::Refused(ImageError {
            path: refused.path.clone(),
            failure: ImageFailure::LeftInASharedFolder {
                refused: Box::new(refused),
                not_copied,
            },
        }),
    }
}

fn no_database_downgraded_from(
    current: &HeldImage,
    newer: HeldImage,
    path: &Path,
) -> Result<HeldImage, ImageError> {
    match newer.first_database_downgrade_from(current) {
        None => Ok(newer),
        Some(downgrade) => Err(ImageError {
            path: path.to_path_buf(),
            failure: ImageFailure::DatabaseDowngradedFromTheImageInUse(downgrade),
        }),
    }
}

fn held_image_in(
    place: &MappingPlace,
    rules: &MappingRules<'_>,
    largest_matching_state: Option<u64>,
) -> Result<HeldImage, ImageError> {
    let path = place.path();
    let failed = |failure| ImageError {
        path: path.to_path_buf(),
        failure,
    };
    let mapped = MappedFile::open_in(place, rules)
        .map_err(|error| failed(ImageFailure::Unmappable(error)))?;
    let held = HeldImage::opened_from(mapped, path)
        .map_err(|error| failed(ImageFailure::Unusable(error)))?;
    let needed = held
        .with_image(largest_matching_state_bytes)
        .map_err(|error| failed(ImageFailure::MatchingStateUnreadable(error)))?;
    match largest_matching_state {
        Some(largest) if needed > largest => {
            Err(failed(ImageFailure::MatchingStatePastItsSetting {
                needed,
                largest,
            }))
        }
        Some(_) | None => Ok(held),
    }
}

fn written_bytes(bytes: Option<u64>) -> String {
    bytes.map_or_else(|| "unbounded".to_owned(), |bytes| format!("{bytes} bytes"))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use debar_image::{ImageBuilder, LeftOutBecause, SignaturesLeftOut};
    use debar_platform::filesystem::identity_of;
    use debar_platform::mapped_file::{FilesystemType, Placement};

    use super::*;

    const FROM_A_SHARED_FOLDER: Placement = Placement::InPlaceFromASharedFolder {
        filesystem: FilesystemType(0x6969),
    };

    fn held(placement: Placement) -> HeldImage {
        let source = identity_of(Path::new("/")).unwrap().unwrap();
        let mut image = ImageBuilder::new();
        image.record_signatures_left_out(vec![SignaturesLeftOut {
            file: "own.yara".to_owned(),
            member: None,
            holds: "YARA rules".to_owned(),
            needs: Vec::new(),
            lines: 1,
            signed_by_the_publisher: false,
            because: LeftOutBecause::NotSupported,
        }]);
        HeldImage::built(image.finish().unwrap(), source, placement).unwrap()
    }

    fn refused() -> ImageError {
        ImageError {
            path: PathBuf::from("/shared/image"),
            failure: ImageFailure::Unmappable(MappingError::NotARegularFile {
                path: PathBuf::from("/shared/image"),
            }),
        }
    }

    #[test]
    fn a_confined_refusal_names_an_image_path_linked_into_another_directory() {
        let target = Path::new("/elsewhere/image");
        let confined =
            naming_a_link_beyond_reach(refused(), Some(target), ConfinementInForce::Confined)
                .to_string();
        assert!(confined.starts_with(&refused().to_string()), "{confined}");
        assert!(
            confined.contains("/shared/image is a symbolic link to /elsewhere/image"),
            "{confined}"
        );
        for (link, confinement) in [
            (Some(target), ConfinementInForce::Unconfined),
            (None, ConfinementInForce::Confined),
        ] {
            assert_eq!(
                naming_a_link_beyond_reach(refused(), link, confinement).to_string(),
                refused().to_string()
            );
        }
    }

    #[test]
    fn a_refused_newer_image_moves_an_image_from_a_shared_folder_to_a_private_copy() {
        let state = ImageState {
            current: Arc::new(held(FROM_A_SHARED_FOLDER)),
            previous: Weak::new(),
            since_the_last_check: Stopwatch::start(),
            refusal: None,
            waiting_for_scans_since: None,
        };
        let command = EffectiveSettings::defaults().command_settings();
        let checked = after_a_refusal(&state.current, refused(), |current| {
            current.private_copy(Path::new("/shared/image"), &command.mapping_rules())
        });
        assert!(matches!(checked, Checked::MovedToAPrivateCopy { .. }));
        let (next, reported) = state.after(checked);
        assert!(matches!(reported, ImageCheck::Refused(_)));
        assert!(!next.current.mapped_from_a_shared_folder());
        assert_eq!(next.current.digest(), state.current.digest());
        assert_eq!(
            next.current
                .signatures_left_out()
                .map(|left_out| (left_out.files, left_out.lines)),
            Some((1, 1))
        );
        assert!(
            next.previous
                .upgrade()
                .is_some_and(|previous| Arc::ptr_eq(&previous, &state.current))
        );
        assert!(next.refusal.is_some());
    }

    #[test]
    fn an_image_in_a_shared_folder_is_not_opened_with_settings_that_check_too_seldom() {
        let settings = EffectiveSettings::defaults()
            .with_setting("image.shared-folder-written-only-by-updater", "true")
            .with_setting("image.check-interval", "unbounded");

        let refused = Image::open(Path::new("/nowhere/image"), &settings)
            .err()
            .unwrap();

        assert!(
            matches!(refused.failure, ImageFailure::CheckedTooSeldom(_)),
            "{refused}"
        );
    }

    #[test]
    fn a_scanner_that_never_checks_still_checks_a_shared_image_as_often_as_the_image_requires() {
        let image_requires = Some(Duration::from_secs(60));

        assert_eq!(at_least_as_often(None, image_requires), image_requires);
        assert_eq!(
            at_least_as_often(Some(Duration::from_secs(600)), image_requires),
            image_requires
        );
        assert_eq!(
            at_least_as_often(Some(Duration::from_secs(5)), image_requires),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            at_least_as_often(Some(Duration::from_secs(5)), None),
            Some(Duration::from_secs(5))
        );
        assert_eq!(at_least_as_often(None, None), None);
    }

    #[test]
    fn a_refused_newer_image_leaves_an_image_mapped_from_anywhere_else_uncopied() {
        let current = held(Placement::InPlace);
        let checked = after_a_refusal(&current, refused(), |_| panic!("copied"));
        assert!(matches!(checked, Checked::Refused(_)));
    }

    #[test]
    fn an_image_from_a_shared_folder_that_cannot_be_copied_says_so_in_the_refusal() {
        let current = held(FROM_A_SHARED_FOLDER);
        let checked = after_a_refusal(&current, refused(), |_| {
            Err(ReadyImageError::Mapping(MappingError::NotARegularFile {
                path: PathBuf::from("/var/tmp"),
            }))
        });
        let Checked::Refused(error) = checked else {
            panic!("not refused");
        };
        assert!(error.to_string().contains("shared folder"), "{error}");
    }

    fn source(folder: &str) -> FileIdentity {
        identity_of(&Path::new(env!("CARGO_MANIFEST_DIR")).join(folder))
            .unwrap()
            .unwrap()
    }

    fn held_from(source: FileIdentity) -> HeldImage {
        HeldImage::built(
            ImageBuilder::new().finish().unwrap(),
            source,
            Placement::InPlace,
        )
        .unwrap()
    }

    fn state_refused_before(current: HeldImage) -> ImageState {
        ImageState {
            current: Arc::new(current),
            previous: Weak::new(),
            since_the_last_check: Stopwatch::start(),
            refusal: Some("an earlier refusal".to_owned()),
            waiting_for_scans_since: None,
        }
    }

    #[test]
    fn a_check_that_opens_the_file_the_current_image_came_from_keeps_it_and_holds_no_second_image()
    {
        let rolled_back = source("src");
        let state = state_refused_before(held_from(rolled_back));

        let checked =
            taken_while_still_published(rolled_back, held_from(rolled_back), Ok(Some(rolled_back)));
        let (next, reported) = state.after(checked);

        assert!(matches!(reported, ImageCheck::Unchanged), "{reported:?}");
        assert!(Arc::ptr_eq(&next.current, &state.current));
        assert_eq!(next.previous.strong_count(), 0);
        assert_eq!(next.refusal, None);
    }

    #[test]
    fn an_image_rolled_back_from_the_image_path_while_it_was_opened_is_not_taken() {
        let current = source("src");
        let newer = source("tests");
        let state = state_refused_before(held_from(current));

        let checked = taken_while_still_published(current, held_from(newer), Ok(Some(current)));
        let (next, reported) = state.after(checked);

        assert!(matches!(reported, ImageCheck::Unchanged), "{reported:?}");
        assert!(Arc::ptr_eq(&next.current, &state.current));
        assert_eq!(next.previous.strong_count(), 0);
        assert_eq!(next.refusal, None);
    }

    #[test]
    fn an_image_replaced_again_while_it_was_opened_is_left_for_the_next_check() {
        let current = source("src");
        let newer = source("tests");
        let state = state_refused_before(held_from(current));

        for published_after_the_open in [Some(source(".")), None] {
            let checked = taken_while_still_published(
                current,
                held_from(newer),
                Ok(published_after_the_open),
            );
            let (next, reported) = state.after(checked);

            assert!(matches!(reported, ImageCheck::Unchanged), "{reported:?}");
            assert!(Arc::ptr_eq(&next.current, &state.current));
            assert_eq!(next.refusal.as_deref(), Some("an earlier refusal"));
        }
    }

    #[test]
    fn an_image_still_at_the_image_path_once_opened_is_taken() {
        let current = source("src");
        let newer = source("tests");

        let checked = taken_while_still_published(current, held_from(newer), Ok(Some(newer)));

        assert!(matches!(checked, Checked::Opened(_)));
    }

    #[test]
    fn a_check_that_finds_no_image_at_the_image_path_keeps_the_earlier_refusal() {
        let state = state_refused_before(held_from(source("src")));

        let (next, reported) = state.after(Checked::NothingToTake);

        assert!(matches!(reported, ImageCheck::Unchanged), "{reported:?}");
        assert_eq!(next.refusal.as_deref(), Some("an earlier refusal"));
    }

    #[test]
    fn a_newer_image_waiting_for_scans_is_timed_from_the_first_check_that_waited() {
        let state = state_refused_before(held_from(source("src")));

        let (waiting, _) = state.after(Checked::WaitingForScans);
        let (still_waiting, _) = waiting.after(Checked::WaitingForScans);
        let (taken, _) = still_waiting.after(Checked::Opened(held_from(source("tests"))));

        assert!(waiting.waiting_for_scans_since.is_some());
        assert!(still_waiting.waiting_for_scans_since.is_some());
        assert!(taken.waiting_for_scans_since.is_none());
    }
}
