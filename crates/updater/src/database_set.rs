use std::time::Duration;

use debar_clamav_update_rules::RELEASE_FLOORS;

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

pub(crate) struct DatabaseSet {
    kept: Vec<DatabaseRecord>,
    taken: Vec<TakenDatabase>,
}

impl DatabaseSet {
    pub(crate) fn from_current_and_taken(
        current: Option<&Generation>,
        offered: Vec<TakenDatabase>,
        minimum_versions: &MinimumVersions<'_>,
        settings: &UpdateSettings,
    ) -> Result<Self, UpdateError> {
        let current_records = match current {
            Some(current) => current.records(settings)?,
            None => Vec::new(),
        };
        let current_version = |name: &str| {
            current_records
                .iter()
                .find(|record| record.name == name)
                .map(|record| record.version)
        };
        let mut taken = Vec::new();
        for database in offered {
            let record = &database.record;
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
            if current_version(&record.name) != Some(record.version) {
                taken.push(database);
            }
        }
        let kept: Vec<DatabaseRecord> = current_records
            .into_iter()
            .filter(|record| !taken.iter().any(|taken| taken.record.name == record.name))
            .collect();
        for record in &kept {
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
            return Err(UpdateError::NoDatabases);
        }
        Ok(Self { kept, taken })
    }

    pub(crate) fn takes_anything(&self) -> bool {
        !self.taken.is_empty()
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

    pub(crate) fn every_database_bytes(&self) -> u64 {
        self.records()
            .iter()
            .map(|record| record.bytes)
            .fold(0, u64::saturating_add)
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
    Ok(())
}
