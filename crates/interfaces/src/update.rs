use std::fmt;
use std::path::Path;
use std::time::Duration;

use debar_platform::clock::seconds_since_the_epoch_now;
use debar_updater::{DatabaseValidityMoment, DuringTheUpdate, Source};

use crate::effective_settings::EffectiveSettings;
use crate::image_check::check_image_as_a_scanner_would;
use crate::setting_values::SecondsSinceTheEpoch;

pub fn update_from_folder(
    settings: &EffectiveSettings,
    from: &Path,
    unaccounted: UnaccountedImage,
    warn_before_publishing: &dyn Fn(&str),
) -> Result<UpdateOutcome, UpdateError> {
    update_from_folder_at(
        settings,
        from,
        unaccounted,
        SecondsSinceTheEpoch(seconds_since_the_epoch_now()),
        warn_before_publishing,
    )
}

#[doc(hidden)]
pub fn update_from_folder_at(
    settings: &EffectiveSettings,
    from: &Path,
    unaccounted: UnaccountedImage,
    validity_moment: SecondsSinceTheEpoch,
    warn_before_publishing: &dyn Fn(&str),
) -> Result<UpdateOutcome, UpdateError> {
    update_from(
        settings,
        Source::Folder(from),
        unaccounted,
        validity_moment,
        warn_before_publishing,
    )
}

pub fn update_from_mirrors(
    settings: &EffectiveSettings,
    unaccounted: UnaccountedImage,
    warn_before_publishing: &dyn Fn(&str),
) -> Result<UpdateOutcome, UpdateError> {
    update_from(
        settings,
        Source::Mirrors(&settings.mirror_settings()),
        unaccounted,
        SecondsSinceTheEpoch(seconds_since_the_epoch_now()),
        warn_before_publishing,
    )
}

fn update_from(
    settings: &EffectiveSettings,
    source: Source<'_>,
    unaccounted: UnaccountedImage,
    validity_moment: SecondsSinceTheEpoch,
    warn_before_publishing: &dyn Fn(&str),
) -> Result<UpdateOutcome, UpdateError> {
    let command_settings = settings.command_settings();
    let mapping_rules = command_settings.mapping_rules();
    debar_updater::update_from(
        &settings.update_settings(),
        source,
        unaccounted.for_the_updater(),
        DuringTheUpdate {
            check_image_as_a_scanner_would: &|image: &Path, test_object: &[u8]| {
                check_image_as_a_scanner_would(image, test_object, &mapping_rules)
            },
            warn_before_publishing,
        },
        DatabaseValidityMoment {
            seconds_since_the_epoch: validity_moment.0,
        },
    )
    .map(UpdateOutcome::from_the_updater)
    .map_err(UpdateError)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaccountedImage {
    Refuse,
    Replace,
}

#[derive(Debug)]
pub enum UpdateOutcome {
    Published(Publication),
    PublishedWithWarnings {
        publication: Publication,
        warnings: Vec<UpdateWarning>,
    },
    NothingNew {
        databases: Vec<DatabaseRecord>,
        allowed_out_of_date: Vec<String>,
        warnings: Vec<UpdateWarning>,
    },
    Waiting {
        waits: Vec<MirrorWait>,
        databases: Vec<DatabaseRecord>,
        newest_signature_age: Option<Duration>,
    },
}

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseRecord {
    pub name: String,
    pub version: u32,
    pub signed_time: SignedTime,
    pub bytes: u64,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedTime {
    SecondsSinceTheEpoch(u64),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileConfinement {
    Confined,
    Unconfined { reported: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorWait {
    pub mirror: String,
    pub until_seconds_since_the_epoch: u64,
}

#[derive(Debug)]
pub struct UpdateWarning(debar_updater::AfterPublishing);

#[derive(Debug)]
pub struct UpdateError(debar_updater::UpdateError);

impl UnaccountedImage {
    const fn for_the_updater(self) -> debar_updater::UnaccountedImage {
        match self {
            Self::Refuse => debar_updater::UnaccountedImage::Refuse,
            Self::Replace => debar_updater::UnaccountedImage::Replace,
        }
    }
}

impl UpdateOutcome {
    fn from_the_updater(outcome: debar_updater::UpdateOutcome) -> Self {
        let warnings = |warnings: Vec<debar_updater::AfterPublishing>| {
            warnings.into_iter().map(UpdateWarning).collect()
        };
        match outcome {
            debar_updater::UpdateOutcome::Published(publication) => {
                Self::Published(Publication::from_the_updater(publication))
            }
            debar_updater::UpdateOutcome::PublishedWithWarnings {
                publication,
                warnings: given,
            } => Self::PublishedWithWarnings {
                publication: Publication::from_the_updater(publication),
                warnings: warnings(given),
            },
            debar_updater::UpdateOutcome::NothingNew {
                databases,
                allowed_out_of_date,
                warnings: given,
            } => Self::NothingNew {
                databases: database_records(databases),
                allowed_out_of_date,
                warnings: warnings(given),
            },
            debar_updater::UpdateOutcome::Waiting {
                waits,
                databases,
                newest_signature_age,
            } => Self::Waiting {
                waits: waits
                    .into_iter()
                    .map(|wait| MirrorWait {
                        mirror: wait.mirror,
                        until_seconds_since_the_epoch: wait.until_seconds_since_the_epoch,
                    })
                    .collect(),
                databases: database_records(databases),
                newest_signature_age,
            },
        }
    }
}

impl Publication {
    fn from_the_updater(publication: debar_updater::Publication) -> Self {
        Self {
            generation: publication.generation,
            databases: database_records(publication.databases),
            confinement: match publication.confinement {
                debar_updater::CompileConfinement::Confined => CompileConfinement::Confined,
                debar_updater::CompileConfinement::Unconfined { reported } => {
                    CompileConfinement::Unconfined { reported }
                }
            },
            replaced_unreadable_image: publication.replaced_unreadable_image,
            own_files_not_read: publication.own_files_not_read,
            indicators_not_read: publication.indicators_not_read,
            catalogues_not_trusted: publication.catalogues_not_trusted,
            switched_off: publication.switched_off,
            allowed_out_of_date: publication.allowed_out_of_date,
        }
    }
}

fn database_records(databases: Vec<debar_updater::DatabaseRecord>) -> Vec<DatabaseRecord> {
    databases
        .into_iter()
        .map(|database| DatabaseRecord {
            name: database.name,
            version: database.version,
            signed_time: match database.signed_time {
                debar_updater::SignedTime::SecondsSinceTheEpoch(seconds) => {
                    SignedTime::SecondsSinceTheEpoch(seconds)
                }
                debar_updater::SignedTime::Unknown => SignedTime::Unknown,
            },
            bytes: database.bytes,
            files: database.files,
        })
        .collect()
}

impl UpdateError {
    #[must_use]
    pub const fn names_no_mirror_to_update_from(&self) -> bool {
        matches!(self.0, debar_updater::UpdateError::NoMirrors)
    }
}

impl fmt::Display for UpdateWarning {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl fmt::Display for UpdateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for UpdateError {}
