#![forbid(unsafe_code)]

mod certificate_dates;
mod compiler_child;
mod database_set;
mod generations;
mod image_path_binding;
mod image_path_refusal;
mod mirror_intake;
mod publication;
mod random_names;
mod retry_later;
mod staging;
mod update_error;

use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use debar_clamav_update_rules::{CertificateDatesRule, TEST_OBJECT};
use debar_image::{LeftOutBecause, SignaturesLeftOut, SwitchedOffByALine, first_and_how_many_more};
use debar_platform::clock::time_since_the_epoch;
use debar_platform::filesystem::{
    FilesystemError, FolderLock, free_bytes_for_this_user, identity_of, on_the_same_filesystem,
    real_path_of, refuse_unless_only_this_user_may_write, refuse_unless_replaceable, sync_folder,
};

pub use debar_clamav_update_rules::{
    DatabaseValidityMoment, ExpiredCertificates, mirrored_databases as publishers_databases,
};

pub use compiler_child::{CompileConfinement, CompileFailure};
pub use database_set::{DatabaseRecord, SignedTime};
pub use image_path_refusal::ImagePathRefusal;
pub use mirror_intake::{MirrorFailure, MirrorSettings};
pub use retry_later::MirrorWait;
pub use update_error::UpdateError;

use crate::certificate_dates::databases_allowed_out_of_date;
use crate::database_set::{DatabaseSet, MinimumVersions, refuse_a_stale_set};
use crate::generations::{BuildingGeneration, Generations};
use crate::image_path_binding::ImagePathBinding;
use crate::mirror_intake::{MirrorIntake, PreparedMirrors};
use crate::publication::{IMAGE_LOCK_NAME, PUBLISHERS_OWN_PREFIX, PublicationRefused};
use crate::staging::Staging;

const LOCK_FILE_NAME: &str = "lock";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateSettings {
    pub image_path: PathBuf,
    pub directory: PathBuf,
    pub own_databases: Option<PathBuf>,
    pub minimum_versions: Vec<(String, u32)>,
    pub optional_databases: Vec<String>,
    pub max_age: Option<Duration>,
    pub compile_memory: u64,
    pub compile_time: Duration,
    pub download_size: u64,
    pub download_time: Duration,
    pub image_size: u64,
    pub keep_previous: u64,
    pub shared_image_folder: bool,
    pub keep_replaced_images_for: Option<Duration>,
    pub confinement_required: bool,
    pub skip_unsupported_signatures: bool,
    pub expired_database_certificates: ExpiredCertificates,
    pub program_proof_database_steps: u64,
    pub security_catalogue_steps: u64,
}

const MOST_FILES_NAMED: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publication {
    pub generation: String,
    pub databases: Vec<DatabaseRecord>,
    pub confinement: CompileConfinement,
    pub replaced_unreadable_image: Option<String>,
    pub own_files_not_read: Vec<String>,
    pub indicators_not_read: Vec<String>,
    pub catalogues_not_trusted: Vec<String>,
    pub switched_off: Vec<String>,
    pub allowed_out_of_date: Vec<String>,
}

#[derive(Debug)]
pub enum AfterPublishing {
    NotSyncedAfterTheRename(FilesystemError),
    StagingNotRemoved(FilesystemError),
    NotRecordedAsPublished(Box<UpdateError>),
    EarlierGenerationsNotRemoved(Box<UpdateError>),
    ImagePathNotRecorded(Box<UpdateError>),
    MirrorPassedOver(MirrorFailure),
    PublishersSignaturesLeftOut(Vec<SignaturesLeftOut>),
    OwnDatabasesWarnedOfBefore,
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
                "the generations update.keep-previous and update.keep-replaced-images-for no longer keep could not be removed: {error}"
            ),
            Self::MirrorPassedOver(failure) => write!(
                formatter,
                "a mirror failed and was passed over for the next: {failure}"
            ),
            Self::PublishersSignaturesLeftOut(files) => write!(
                formatter,
                "the image was compiled without signatures its publisher signed that Debar does not support, which every scan result names: {}",
                first_and_how_many_more(files, MOST_FILES_NAMED)
            ),
            Self::OwnDatabasesWarnedOfBefore => write!(
                formatter,
                "the image was published all the same: see the warning above about own databases"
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
        allowed_out_of_date: Vec<String>,
        warnings: Vec<AfterPublishing>,
    },
    Waiting {
        waits: Vec<MirrorWait>,
        databases: Vec<DatabaseRecord>,
        newest_signature_age: Option<Duration>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckedImage {
    pub signatures_left_out: Vec<SignaturesLeftOut>,
    pub switched_off: Vec<SwitchedOffByALine>,
}

pub type ImageCheck<'a> = &'a dyn Fn(&Path, &[u8]) -> Result<CheckedImage, String>;

#[derive(Clone, Copy)]
pub struct DuringTheUpdate<'a> {
    pub check_image_as_a_scanner_would: ImageCheck<'a>,
    pub warn_before_publishing: &'a dyn Fn(&str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaccountedImage {
    Refuse,
    Replace,
}

#[derive(Debug, Clone, Copy)]
pub enum Source<'a> {
    Folder(&'a Path),
    Mirrors(&'a MirrorSettings),
}

enum PreparedSource<'a> {
    Folder(&'a Path),
    Mirrors(PreparedMirrors<'a>),
}

pub fn update_from(
    settings: &UpdateSettings,
    source: Source<'_>,
    unaccounted: UnaccountedImage,
    during: DuringTheUpdate<'_>,
    validity_moment: DatabaseValidityMoment,
) -> Result<UpdateOutcome, UpdateError> {
    refuse_an_image_named_like_the_publishers_own_files(settings)?;
    let image_folder = refuse_unsafe_folders(settings)?;
    refuse_unless_replaceable(&settings.image_path).map_err(UpdateError::Filesystem)?;
    let source = match source {
        Source::Folder(folder) => PreparedSource::Folder(folder),
        Source::Mirrors(mirrors) => {
            PreparedSource::Mirrors(PreparedMirrors::prepare(mirrors, &settings.directory)?)
        }
    };
    publication::refuse_a_folder_too_long_to_record(
        &settings.image_path,
        &real_path_of(&image_folder).map_err(UpdateError::Filesystem)?,
    )?;
    refuse_an_image_folder_inside_the_update_directory(settings, &image_folder)?;
    let _locks = take_both_locks(settings, &image_folder)?;
    refuse_an_image_folder_inside_the_update_directory(settings, &image_folder)?;
    let generations = Generations::in_directory(&settings.directory)?;
    generations.sweep_unfinished()?;
    let generation_images = generations.image_identities()?;
    let mut binding =
        ImagePathBinding::for_this_update(settings, &image_folder, &generation_images)?;
    publication::remove_partial_links_left(&generations)?;
    let current = generations.current(&settings.image_path)?;
    if let Some(current) = &current {
        generations.record_as_published(current.name())?;
        binding.record().map_err(UpdateError::Filesystem)?;
        sync_folder(&image_folder).map_err(UpdateError::Filesystem)?;
        let now = time_since_the_epoch().map_err(UpdateError::Clock)?;
        generations.remove_those_no_longer_kept(current.name(), None, settings, now)?;
    }
    refuse_an_image_no_generation_accounts_for(settings, current.as_ref(), unaccounted)?;
    let staging = Staging::start(generations.root(), dates_rule(settings, validity_moment))?;
    let outcome = update_through(
        settings,
        &source,
        &generations,
        current.as_ref(),
        &staging,
        &mut binding,
        during,
    );
    match (outcome, staging.discard()) {
        (outcome, Ok(())) => outcome,
        (Err(error), Err(removal)) => Err(UpdateError::Discarded {
            error: Box::new(error),
            removal,
        }),
        (Ok(UpdateOutcome::NothingNew { .. } | UpdateOutcome::Waiting { .. }), Err(removal)) => {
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
    source: &PreparedSource<'_>,
    generations: &Generations,
    current: Option<&generations::Generation>,
    staging: &Staging,
    binding: &mut ImagePathBinding,
    during: DuringTheUpdate<'_>,
) -> Result<UpdateOutcome, UpdateError> {
    let own_databases = generations::OwnDatabases::read(settings)?;
    let (set, passed_over) = match take_from(source, settings, current, staging)? {
        MirrorIntake::Accepted {
            accepted,
            passed_over,
        } => (accepted, passed_over),
        MirrorIntake::Waiting(waiting) => return waiting_outcome(waiting, settings, current),
    };
    let own_unchanged = current.map_or(Ok(false), |current| {
        current.own_databases_match(&own_databases)
    })?;
    let held = held_image(current, settings, during.check_image_as_a_scanner_would);
    if let HeldImage::AsTheSettingsAsk(left_out) = &held
        && let Some(current) = current
        && !set.takes_anything()
        && own_unchanged
    {
        return Ok(UpdateOutcome::NothingNew {
            databases: set.records(),
            allowed_out_of_date: allowed_out_of_date_in(current, staging.dates())?,
            warnings: warnings_known_so_far(passed_over, left_out),
        });
    }
    let own_databases_gone =
        what_to_say_of_own_databases_gone(generations, current, &own_databases)?;
    refuse_without_room_to_compile(settings, own_databases.bytes())?;
    let building = BuildingGeneration::start(generations, staging.dates())?;
    let finished = building.complete(
        current,
        &set,
        &own_databases,
        settings,
        TEST_OBJECT,
        during.check_image_as_a_scanner_would,
    )?;
    if let Err(error) = binding.record_as_pending() {
        return Err(finished.discard(UpdateError::Filesystem(error)));
    }
    let mut warnings = warnings_known_so_far(passed_over, finished.signatures_left_out());
    warnings.extend(own_databases_gone.map(|gone| warn_of_own_databases_gone(during, &gone)));
    match publication::publish(generations, &finished, &settings.image_path) {
        Ok(after) => warnings.extend(after),
        Err(PublicationRefused::LinkRemoved(error)) => return Err(finished.discard(error)),
        Err(PublicationRefused::LinkLeft {
            error,
            link,
            removal,
        }) => {
            return Err(UpdateError::PartialLinkLeft {
                error,
                link,
                removal,
            });
        }
    }
    if let Err(error) = binding.complete_the_pending_record() {
        warnings.push(AfterPublishing::ImagePathNotRecorded(Box::new(
            UpdateError::Filesystem(error),
        )));
    }
    if let Err(error) = generations.record_as_published(finished.name()) {
        warnings.push(AfterPublishing::NotRecordedAsPublished(Box::new(error)));
    }
    let the_rename_is_durable = !warnings
        .iter()
        .any(|warning| matches!(warning, AfterPublishing::NotSyncedAfterTheRename(_)));
    if the_rename_is_durable
        && let Err(error) = remove_earlier_generations(generations, &finished, current, settings)
    {
        warnings.push(AfterPublishing::EarlierGenerationsNotRemoved(Box::new(
            error,
        )));
    }
    let publication = Publication {
        generation: finished.name().to_owned(),
        databases: set.records(),
        confinement: finished.confinement().clone(),
        replaced_unreadable_image: held.why_unreadable(),
        own_files_not_read: own_databases.not_read(),
        indicators_not_read: finished.indicators_not_read().to_vec(),
        catalogues_not_trusted: finished.catalogues_not_trusted().to_vec(),
        switched_off: finished.lines_switching_off(),
        allowed_out_of_date: finished.allowed_out_of_date().to_vec(),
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

fn what_to_say_of_own_databases_gone(
    generations: &Generations,
    current: Option<&generations::Generation>,
    own_databases: &generations::OwnDatabases,
) -> Result<Option<String>, UpdateError> {
    let gone = if let Some(current) = current {
        current.own_databases_absent_from(own_databases)?
    } else if let Some(newest) = generations.newest_published()? {
        match newest.own_databases_absent_from(own_databases) {
            Ok(gone) => gone,
            Err(error) => {
                return Ok(Some(format!(
                    "the image about to be published may be without own databases the generation before it held, which could not be compared: {error}; files only they detect would scan clean, so see that update.own-databases holds every one of yours"
                )));
            }
        }
    } else {
        Vec::new()
    };
    Ok((!gone.is_empty()).then(|| {
        format!(
            "the image about to be published is without own databases the generation before it held: {}; files only they detect will scan clean, so unless they were taken out or renamed on purpose, put them back in update.own-databases and update again",
            gone.join(", ")
        )
    }))
}

fn warn_of_own_databases_gone(during: DuringTheUpdate<'_>, gone: &str) -> AfterPublishing {
    (during.warn_before_publishing)(gone);
    AfterPublishing::OwnDatabasesWarnedOfBefore
}

fn remove_earlier_generations(
    generations: &Generations,
    finished: &generations::FinishedGeneration,
    current: Option<&generations::Generation>,
    settings: &UpdateSettings,
) -> Result<(), UpdateError> {
    let replaced_at = time_since_the_epoch().map_err(UpdateError::Clock)?;
    generations.remove_those_no_longer_kept(
        finished.name(),
        current.map(generations::Generation::name),
        settings,
        replaced_at,
    )
}

fn allowed_out_of_date_in(
    current: &generations::Generation,
    dates: CertificateDatesRule,
) -> Result<Vec<String>, UpdateError> {
    databases_allowed_out_of_date(
        &current.database_folders().each_ref().map(PathBuf::as_path),
        dates,
    )
}

const fn dates_rule(
    settings: &UpdateSettings,
    moment: DatabaseValidityMoment,
) -> CertificateDatesRule {
    CertificateDatesRule {
        moment,
        expired: settings.expired_database_certificates,
    }
}

fn warnings_known_so_far(
    passed_over: Vec<MirrorFailure>,
    signatures_left_out: &[SignaturesLeftOut],
) -> Vec<AfterPublishing> {
    let publishers: Vec<SignaturesLeftOut> = signatures_left_out
        .iter()
        .filter(|left_out| {
            left_out.signed_by_the_publisher && left_out.because == LeftOutBecause::NotSupported
        })
        .cloned()
        .collect();
    let left_out = (!publishers.is_empty())
        .then_some(AfterPublishing::PublishersSignaturesLeftOut(publishers));
    passed_over
        .into_iter()
        .map(AfterPublishing::MirrorPassedOver)
        .chain(left_out)
        .collect()
}

fn take_from(
    source: &PreparedSource<'_>,
    settings: &UpdateSettings,
    current: Option<&generations::Generation>,
    staging: &Staging,
) -> Result<MirrorIntake<DatabaseSet>, UpdateError> {
    match source {
        PreparedSource::Folder(folder) => {
            staging.receive(folder, settings)?;
            Ok(MirrorIntake::Accepted {
                accepted: accepted_set(staging, current, settings)?,
                passed_over: Vec::new(),
            })
        }
        PreparedSource::Mirrors(mirrors) => take_from_mirrors(mirrors, settings, current, staging),
    }
}

fn accepted_set(
    staging: &Staging,
    current: Option<&generations::Generation>,
    settings: &UpdateSettings,
) -> Result<DatabaseSet, UpdateError> {
    let taken = staging.verify()?;
    let minimum_versions = MinimumVersions::from_settings(&settings.minimum_versions);
    let set = DatabaseSet::from_current_and_taken(current, taken, &minimum_versions, settings)?;
    let now = time_since_the_epoch().map_err(UpdateError::Clock)?;
    refuse_a_stale_set(&set, settings.max_age, now)?;
    Ok(set)
}

fn take_from_mirrors(
    mirrors: &PreparedMirrors<'_>,
    settings: &UpdateSettings,
    current: Option<&generations::Generation>,
    staging: &Staging,
) -> Result<MirrorIntake<DatabaseSet>, UpdateError> {
    let held = match current {
        Some(current) => current.held_databases(settings)?,
        None => Vec::new(),
    };
    mirrors.take_into(staging, settings, &held, |staging| {
        accepted_set(staging, current, settings)
    })
}

fn waiting_outcome(
    waits: Vec<MirrorWait>,
    settings: &UpdateSettings,
    current: Option<&generations::Generation>,
) -> Result<UpdateOutcome, UpdateError> {
    let held = match current {
        Some(current) => current.records(settings)?,
        None => Vec::new(),
    };
    let now = time_since_the_epoch().map_err(UpdateError::Clock)?;
    let newest_signature_age = held
        .iter()
        .filter_map(|record| match record.signed_time {
            SignedTime::SecondsSinceTheEpoch(seconds) => Some(seconds),
            SignedTime::Unknown => None,
        })
        .max()
        .map(|newest| now.saturating_sub(Duration::from_secs(newest)));
    Ok(UpdateOutcome::Waiting {
        waits,
        databases: held,
        newest_signature_age,
    })
}

#[derive(Debug, PartialEq, Eq)]
enum HeldImage {
    AsTheSettingsAsk(Vec<SignaturesLeftOut>),
    ToBeCompiled,
    Unreadable(String),
}

impl HeldImage {
    fn why_unreadable(self) -> Option<String> {
        match self {
            Self::Unreadable(reason) => Some(reason),
            Self::AsTheSettingsAsk(_) | Self::ToBeCompiled => None,
        }
    }

    fn judged(checked: Result<CheckedImage, String>, skip_unsupported_signatures: bool) -> Self {
        match checked {
            Err(reason) => Self::Unreadable(reason),
            Ok(CheckedImage {
                signatures_left_out: left_out,
                ..
            }) => {
                let leaves_out_the_operators = left_out.iter().any(|left_out| {
                    !left_out.signed_by_the_publisher
                        && left_out.because == LeftOutBecause::NotSupported
                });
                if leaves_out_the_operators && !skip_unsupported_signatures {
                    Self::ToBeCompiled
                } else {
                    Self::AsTheSettingsAsk(left_out)
                }
            }
        }
    }
}

fn held_image(
    current: Option<&generations::Generation>,
    settings: &UpdateSettings,
    check_image_as_a_scanner_would: ImageCheck<'_>,
) -> HeldImage {
    let Some(current) = current else {
        return HeldImage::ToBeCompiled;
    };
    HeldImage::judged(
        check_image_as_a_scanner_would(&current.image_path(), TEST_OBJECT),
        settings.skip_unsupported_signatures,
    )
}

fn refuse_an_image_named_like_the_publishers_own_files(
    settings: &UpdateSettings,
) -> Result<(), UpdateError> {
    let name = settings.image_path.file_name().map(OsStr::as_encoded_bytes);
    if name.is_some_and(|name| name.starts_with(PUBLISHERS_OWN_PREFIX.as_bytes())) {
        return Err(UpdateError::ImagePathRefused(
            ImagePathRefusal::NamedLikeThePublishersOwnFiles {
                image_path: settings.image_path.clone(),
            },
        ));
    }
    Ok(())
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
    let directory_lock =
        FolderLock::take(&settings.directory.join(LOCK_FILE_NAME)).map_err(UpdateError::Lock)?;
    let image_lock =
        FolderLock::take(&image_folder.join(IMAGE_LOCK_NAME)).map_err(UpdateError::Lock)?;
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

    fn left_out(member: &str, signed_by_the_publisher: bool) -> SignaturesLeftOut {
        SignaturesLeftOut {
            file: "daily.cvd".to_owned(),
            member: Some(member.to_owned()),
            holds: "logical signatures".to_owned(),
            needs: Vec::new(),
            lines: 2,
            signed_by_the_publisher,
            because: LeftOutBecause::NotSupported,
        }
    }

    fn warned(signatures_left_out: &[SignaturesLeftOut]) -> Vec<String> {
        warnings_known_so_far(Vec::new(), signatures_left_out)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn an_update_warns_of_the_signatures_its_publisher_signed_that_were_left_out_and_no_others() {
        let warnings = warned(&[left_out("own.ldb", false), left_out("daily.ldb", true)]);

        assert!(
            matches!(warnings.as_slice(), [warning]
                if warning.ends_with("daily.ldb in daily.cvd (logical signatures, 2 lines)")
                    && !warning.contains("own.ldb")),
            "{warnings:?}"
        );
        assert_eq!(warned(&[left_out("own.ldb", false)]), Vec::<String>::new());
        assert_eq!(warned(&[]), Vec::<String>::new());
    }

    #[test]
    fn an_image_in_use_that_needs_no_compile_keeps_what_it_left_out_for_the_warning() {
        let publishers = vec![left_out("daily.ldb", true)];
        let own = vec![left_out("own.ldb", false)];
        let kept = |left_out: &[SignaturesLeftOut]| HeldImage::AsTheSettingsAsk(left_out.to_vec());
        for (held, skip, judged) in [
            (&publishers, false, kept(&publishers)),
            (&publishers, true, kept(&publishers)),
            (&own, true, kept(&own)),
            (&own, false, HeldImage::ToBeCompiled),
        ] {
            let checked = CheckedImage {
                signatures_left_out: held.clone(),
                ..CheckedImage::default()
            };
            assert_eq!(HeldImage::judged(Ok(checked), skip), judged);
        }
        assert_eq!(
            HeldImage::judged(Err("damaged".to_owned()), false),
            HeldImage::Unreadable("damaged".to_owned())
        );
    }
}
