use std::path::PathBuf;
use std::time::Duration;

use debar_clamav_update_rules::{DATABASES_EXPECTED_TO_MOVE, RELEASE_FLOORS, mirrored_databases};

use crate::UpdateSettings;
use crate::generations::Generation;
use crate::staging::TakenDatabase;
use crate::update_error::UpdateError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedTime {
    SecondsSinceTheEpoch(u64),
    Unknown,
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
pub enum FloorSource {
    ThisRelease,
    CurrentGeneration,
    MinimumVersions,
}

impl FloorSource {
    pub(crate) fn description(self) -> &'static str {
        match self {
            Self::ThisRelease => "the version this Debar release was built and tested with",
            Self::CurrentGeneration => "the version the current generation holds",
            Self::MinimumVersions => "the minimum update.minimum-versions sets",
        }
    }
}

pub(crate) struct MinimumVersions<'a> {
    versions: &'a [(String, u32)],
}

impl<'a> MinimumVersions<'a> {
    pub(crate) fn from_settings(versions: &'a [(String, u32)]) -> Self {
        Self { versions }
    }

    fn of(&self, database: &str) -> Option<u32> {
        self.versions
            .iter()
            .filter(|(name, _)| name == database)
            .map(|(_, version)| *version)
            .max()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldSignatureRefused {
    pub database: String,
    pub file: PathBuf,
}

pub(crate) struct DatabaseSet {
    kept: Vec<DatabaseRecord>,
    taken: Vec<TakenDatabase>,
    done_without: Vec<HeldSignatureRefused>,
}

impl DatabaseSet {
    pub(crate) fn from_current_and_taken(
        current: Option<&Generation>,
        offered: Vec<TakenDatabase>,
        minimum_versions: &MinimumVersions<'_>,
        settings: &UpdateSettings,
    ) -> Result<Self, UpdateError> {
        let held = match current {
            Some(current) => current.held_databases(settings)?,
            None => Vec::new(),
        };
        let current_version = |name: &str| {
            held.iter()
                .find(|held| held.record.name == name)
                .map(|held| held.record.version)
        };
        let mut taken = Vec::new();
        for database in offered {
            let record = &database.record;
            refuse_unless_the_format_lists(record)?;
            refuse_below_a_floor(
                record,
                [
                    (release_floor(&record.name), FloorSource::ThisRelease),
                    (
                        current_version(&record.name),
                        FloorSource::CurrentGeneration,
                    ),
                    (
                        minimum_versions.of(&record.name),
                        FloorSource::MinimumVersions,
                    ),
                ],
            )?;
            let already_held = held.iter().any(|held| {
                held.record.name == record.name
                    && held.record.version == record.version
                    && held.refused_signature.is_none()
            });
            if !already_held {
                taken.push(database);
            }
        }
        let mut kept = Vec::new();
        let mut done_without = Vec::new();
        for held in held {
            let database = &held.record.name;
            if taken.iter().any(|taken| taken.record.name == *database) {
                continue;
            }
            match held.refused_signature {
                None => kept.push(held.record),
                Some(file) => {
                    let refused = HeldSignatureRefused {
                        database: database.clone(),
                        file,
                    };
                    if !may_be_absent(database, settings) {
                        return Err(UpdateError::HeldSignatureRefused {
                            refused,
                            setting_would_do_without_it: true,
                        });
                    }
                    done_without.push(refused);
                }
            }
        }
        for record in &kept {
            refuse_unless_the_format_lists(record)?;
            refuse_below_a_floor(
                record,
                [
                    (release_floor(&record.name), FloorSource::ThisRelease),
                    (
                        minimum_versions.of(&record.name),
                        FloorSource::MinimumVersions,
                    ),
                ],
            )?;
        }
        if kept.is_empty() && taken.is_empty() {
            return Err(match done_without.into_iter().next() {
                Some(refused) => UpdateError::HeldSignatureRefused {
                    refused,
                    setting_would_do_without_it: false,
                },
                None => UpdateError::NoDatabases,
            });
        }
        let set = Self {
            kept,
            taken,
            done_without,
        };
        set.refuse_without_a_required_database(settings)?;
        Ok(set)
    }

    fn refuse_without_a_required_database(
        &self,
        settings: &UpdateSettings,
    ) -> Result<(), UpdateError> {
        let records = self.records();
        let missing: Vec<&'static str> = mirrored_databases()
            .filter(|database| !records.iter().any(|record| record.name == *database))
            .filter(|database| !may_be_absent(database, settings))
            .collect();
        if missing.is_empty() {
            Ok(())
        } else {
            Err(UpdateError::MissingDatabases { missing })
        }
    }

    pub(crate) fn differs_from_the_held_one(&self) -> bool {
        !self.taken.is_empty() || !self.done_without.is_empty()
    }

    pub(crate) fn done_without(&self) -> &[HeldSignatureRefused] {
        &self.done_without
    }

    pub(crate) fn kept(&self) -> &[DatabaseRecord] {
        &self.kept
    }

    pub(crate) fn taken(&self) -> &[TakenDatabase] {
        &self.taken
    }

    pub(crate) fn records(&self) -> Vec<DatabaseRecord> {
        let mut records: Vec<DatabaseRecord> = self
            .kept
            .iter()
            .cloned()
            .chain(self.taken.iter().map(|taken| taken.record.clone()))
            .collect();
        records.sort_by(|left, right| left.name.cmp(&right.name));
        records
    }
}

pub(crate) fn may_be_absent(database: &str, settings: &UpdateSettings) -> bool {
    settings
        .optional_databases
        .iter()
        .any(|name| name == database)
}

fn refuse_unless_the_format_lists(record: &DatabaseRecord) -> Result<(), UpdateError> {
    match release_floor(&record.name) {
        Some(_) => Ok(()),
        None => Err(UpdateError::NotAListedDatabase {
            database: record.name.clone(),
        }),
    }
}

fn release_floor(database: &str) -> Option<u32> {
    RELEASE_FLOORS
        .iter()
        .find(|(name, _)| *name == database)
        .map(|(_, version)| *version)
}

fn refuse_below_a_floor<const FLOORS: usize>(
    record: &DatabaseRecord,
    floors: [(Option<u32>, FloorSource); FLOORS],
) -> Result<(), UpdateError> {
    for (floor, floor_from) in floors {
        if let Some(floor) = floor.filter(|floor| record.version < *floor) {
            return Err(UpdateError::BelowItsFloor {
                database: record.name.clone(),
                version: record.version,
                floor,
                floor_from,
            });
        }
    }
    Ok(())
}

pub(crate) fn refuse_a_stale_set(
    set: &DatabaseSet,
    max_age: Option<Duration>,
    now: Duration,
) -> Result<(), UpdateError> {
    let Some(max_age) = max_age else {
        return Ok(());
    };
    let newest = set
        .records()
        .iter()
        .filter_map(|record| match record.signed_time {
            SignedTime::SecondsSinceTheEpoch(seconds) => Some(seconds),
            SignedTime::Unknown => None,
        })
        .max()
        .ok_or(UpdateError::NoSignedTime)?;
    let newest_age = now.saturating_sub(Duration::from_secs(newest));
    if newest_age > max_age {
        return Err(UpdateError::TooOld {
            newest_age,
            max_age,
        });
    }
    for record in set.records() {
        if !DATABASES_EXPECTED_TO_MOVE.contains(&record.name.as_str()) {
            continue;
        }
        let SignedTime::SecondsSinceTheEpoch(seconds) = record.signed_time else {
            return Err(UpdateError::NoSignedTimeFor {
                database: record.name,
            });
        };
        let age = now.saturating_sub(Duration::from_secs(seconds));
        if age > max_age {
            return Err(UpdateError::DatabaseTooOld {
                database: record.name,
                age,
                max_age,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::Duration;

    use super::{DatabaseRecord, DatabaseSet, MinimumVersions, SignedTime, refuse_a_stale_set};
    use crate::UpdateSettings;
    use crate::staging::TakenDatabase;
    use crate::update_error::UpdateError;

    fn settings() -> UpdateSettings {
        UpdateSettings {
            image_path: "/nowhere/image".into(),
            directory: "/nowhere".into(),
            own_databases: None,
            minimum_versions: Vec::new(),
            optional_databases: vec!["bytecode".to_owned()],
            max_age: None,
            compile_memory: 0,
            compile_time: std::time::Duration::ZERO,
            download_size: 0,
            download_time: std::time::Duration::ZERO,
            image_size: 0,
            keep_previous: 0,
            shared_image_folder: false,
            keep_replaced_images_for: None,
            confinement_required: false,
            skip_unsupported_signatures: false,
            expired_database_certificates: crate::ExpiredCertificates::Refuse,
            program_proof_database_steps: 1,
        }
    }

    fn offered(name: &str, version: u32) -> TakenDatabase {
        offered_signed_at(name, version, 1)
    }

    fn offered_signed_at(name: &str, version: u32, seconds: u64) -> TakenDatabase {
        TakenDatabase {
            record: DatabaseRecord {
                name: name.to_owned(),
                version,
                signed_time: SignedTime::SecondsSinceTheEpoch(seconds),
                bytes: 1,
                files: vec![format!("{name}.cvd")],
            },
            files: Vec::new(),
        }
    }

    #[test]
    fn a_database_the_format_part_does_not_list_is_refused_however_new() {
        let refused = DatabaseSet::from_current_and_taken(
            None,
            vec![offered("daily", 30_000), offered("safebrowsing", 99_999)],
            &MinimumVersions::from_settings(&[]),
            &settings(),
        );
        assert!(matches!(
            refused,
            Err(UpdateError::NotAListedDatabase { database }) if database == "safebrowsing"
        ));
    }

    #[test]
    fn a_set_lacking_any_one_database_is_refused_unless_its_very_name_is_optional() {
        for missing in ["bytecode", "daily", "main"] {
            let set_with = |optional: &str| {
                DatabaseSet::from_current_and_taken(
                    None,
                    ["bytecode", "daily", "main"]
                        .into_iter()
                        .filter(|name| *name != missing)
                        .map(|name| offered(name, 99_999))
                        .collect(),
                    &MinimumVersions::from_settings(&[]),
                    &UpdateSettings {
                        optional_databases: vec![optional.to_owned()],
                        ..settings()
                    },
                )
            };
            assert!(set_with(missing).is_ok(), "{missing}");
            assert!(
                matches!(
                    set_with(&missing.to_uppercase()),
                    Err(UpdateError::MissingDatabases { missing: named }) if named == [missing]
                ),
                "{missing}"
            );
        }
    }

    #[test]
    fn every_database_is_held_to_its_own_floor() {
        let refused = DatabaseSet::from_current_and_taken(
            None,
            vec![offered("daily", 30_000), offered("main", 1)],
            &MinimumVersions::from_settings(&[]),
            &settings(),
        );
        assert!(matches!(
            refused,
            Err(UpdateError::BelowItsFloor { database, .. }) if database == "main"
        ));
    }

    #[test]
    fn a_stale_daily_beside_a_fresh_database_is_refused() {
        const DAY: u64 = 24 * 60 * 60;
        let now = 1_000 * DAY;
        let set = DatabaseSet::from_current_and_taken(
            None,
            vec![
                offered_signed_at("daily", 28_165, now - 30 * DAY),
                offered_signed_at("main", 64, now - DAY),
            ],
            &MinimumVersions::from_settings(&[]),
            &settings(),
        )
        .unwrap();

        let refused = refuse_a_stale_set(
            &set,
            Some(Duration::from_secs(3 * DAY)),
            Duration::from_secs(now),
        );

        assert!(matches!(
            refused,
            Err(UpdateError::DatabaseTooOld { database, .. }) if database == "daily"
        ));
    }

    #[test]
    fn a_database_not_expected_to_move_may_be_older_than_update_max_age() {
        const DAY: u64 = 24 * 60 * 60;
        let now = 1_000 * DAY;
        let set = DatabaseSet::from_current_and_taken(
            None,
            vec![
                offered_signed_at("daily", 28_165, now - DAY),
                offered_signed_at("main", 64, now - 300 * DAY),
            ],
            &MinimumVersions::from_settings(&[]),
            &settings(),
        )
        .unwrap();

        assert!(
            refuse_a_stale_set(
                &set,
                Some(Duration::from_secs(3 * DAY)),
                Duration::from_secs(now)
            )
            .is_ok()
        );
    }
}
