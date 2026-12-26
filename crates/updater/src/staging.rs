use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use debar_clamav_update_rules::{
    CertificateDatesRule, DetachedSignatureFile, LONGEST_DETACHED_SIGNATURE_FILE, SignatureForm,
    UpdateFile, detached_signature_name, is_a_detached_signature_file, update_file,
    verify_whole_database,
};
use debar_platform::filesystem::{
    FilesystemError, TimedReadError, make_private_folder, names_in, names_in_within, read_file,
    read_file_or_pipe_within, remove_folder_and_contents, size_of, write_new_read_only_file,
};
use debar_platform::stopwatch::Stopwatch;

use crate::database_set::{DatabaseRecord, SignedTime};
use crate::random_names::random_name;
use crate::update_error::UpdateError;
use crate::{UpdateSettings, refuse_without_room};

pub(crate) const STAGING_PREFIX: &str = ".staging-";
const RECEIVED_FOLDER: &str = "received";

pub(crate) struct TakenDatabase {
    pub(crate) record: DatabaseRecord,
    pub(crate) files: Vec<PathBuf>,
}

pub(crate) struct Staging {
    folder: PathBuf,
    dates: CertificateDatesRule,
}

impl Staging {
    pub(crate) fn start(
        generations_root: &Path,
        dates: CertificateDatesRule,
    ) -> Result<Self, UpdateError> {
        let folder = generations_root.join(random_name(STAGING_PREFIX)?);
        make_private_folder(&folder).map_err(UpdateError::Filesystem)?;
        make_private_folder(&folder.join(RECEIVED_FOLDER)).map_err(UpdateError::Filesystem)?;
        Ok(Self { folder, dates })
    }

    pub(crate) const fn dates(&self) -> CertificateDatesRule {
        self.dates
    }

    pub(crate) fn discard(self) -> Result<(), FilesystemError> {
        remove_folder_and_contents(&self.folder)
    }

    pub(crate) fn start_receiving_again(&self) -> Result<(), UpdateError> {
        let received = self.folder.join(RECEIVED_FOLDER);
        remove_folder_and_contents(&received).map_err(UpdateError::Filesystem)?;
        make_private_folder(&received).map_err(UpdateError::Filesystem)
    }

    pub(crate) fn keep_received(
        &self,
        name: &str,
        contents: &[u8],
        settings: &UpdateSettings,
    ) -> Result<(), UpdateError> {
        keep(&self.folder.join(RECEIVED_FOLDER), name, contents, settings)
    }

    pub(crate) fn receive(
        &self,
        source: &Path,
        settings: &UpdateSettings,
    ) -> Result<(), UpdateError> {
        let received = self.folder.join(RECEIVED_FOLDER);
        let mut intake = Intake::of_one_source(settings);
        let names = intake.names_in(source)?;
        let mut databases = Vec::new();
        for name in &names {
            match update_file(name) {
                UpdateFile::WholeDatabase { .. } => databases.push(name),
                UpdateFile::NotWholeAndSigned => {
                    return Err(UpdateError::NotWholeAndSigned { file: name.clone() });
                }
                UpdateFile::DetachedSignature | UpdateFile::Patch | UpdateFile::NotADatabase => {}
            }
        }
        for database in databases {
            let contents = intake.read(&source.join(database))?;
            let signature =
                detached_signature_name(database, &contents).map_err(UpdateError::NotVerified)?;
            keep(&received, database, &contents, settings)?;
            if names.binary_search(&signature).is_ok() {
                let detached = intake.read(&source.join(&signature))?;
                keep(&received, &signature, &detached, settings)?;
            }
        }
        Ok(())
    }

    pub(crate) fn verify(&self) -> Result<Vec<TakenDatabase>, UpdateError> {
        let received = self.folder.join(RECEIVED_FOLDER);
        let names = text_names_in(&received)?;
        let mut taken = Vec::new();
        for file in &names {
            match update_file(file) {
                UpdateFile::WholeDatabase { .. } => {
                    taken.push(verified_database(&received, file, &names, self.dates)?);
                }
                UpdateFile::NotWholeAndSigned => {
                    return Err(UpdateError::NotWholeAndSigned { file: file.clone() });
                }
                UpdateFile::DetachedSignature | UpdateFile::Patch | UpdateFile::NotADatabase => {}
            }
        }
        Ok(taken)
    }
}

fn verified_database(
    received: &Path,
    file: &str,
    names: &[String],
    dates: CertificateDatesRule,
) -> Result<TakenDatabase, UpdateError> {
    let database_path = received.join(file);
    let contents = read_file(&database_path).map_err(UpdateError::Filesystem)?;
    let signature_name =
        detached_signature_name(file, &contents).map_err(UpdateError::NotVerified)?;
    let detached = if names.binary_search(&signature_name).is_ok() {
        Some(read_file(&received.join(&signature_name)).map_err(UpdateError::Filesystem)?)
    } else {
        None
    };
    let detached = detached
        .as_deref()
        .map(|detached| DetachedSignatureFile::new(&signature_name, detached))
        .transpose()
        .map_err(|refused| UpdateError::NotVerified(refused.into()))?;
    let verified = verify_whole_database(file, &contents, detached, dates)
        .map_err(UpdateError::NotVerified)?;
    let mut files = vec![database_path];
    if verified.form == SignatureForm::Detached {
        files.push(received.join(&signature_name));
    }
    let mut bytes = 0u64;
    for kept in &files {
        bytes = bytes.saturating_add(size_of(kept).map_err(UpdateError::Filesystem)?);
    }
    Ok(TakenDatabase {
        record: DatabaseRecord {
            name: verified.name,
            version: verified.version,
            signed_time: verified
                .signed_seconds
                .map_or(SignedTime::Unknown, SignedTime::SecondsSinceTheEpoch),
            bytes,
            files: files
                .iter()
                .filter_map(|kept| kept.file_name()?.to_str().map(str::to_owned))
                .collect(),
        },
        files,
    })
}

pub(crate) fn text_names_in(folder: &Path) -> Result<Vec<String>, UpdateError> {
    names_in(folder)
        .map_err(UpdateError::Filesystem)?
        .into_iter()
        .map(|name| {
            name.into_string()
                .map_err(|name| UpdateError::FileNameNotText(folder.join(name)))
        })
        .collect()
}

pub(crate) fn names_that_are_text_in(folder: &Path) -> Result<Vec<String>, UpdateError> {
    Ok(names_in(folder)
        .map_err(UpdateError::Filesystem)?
        .into_iter()
        .filter_map(|name| name.into_string().ok())
        .collect())
}

fn keep(
    received: &Path,
    name: &str,
    contents: &[u8],
    settings: &UpdateSettings,
) -> Result<(), UpdateError> {
    refuse_without_room(settings, u64::try_from(contents.len()).unwrap_or(u64::MAX))?;
    write_new_read_only_file(&received.join(name), contents).map_err(UpdateError::Filesystem)
}

pub(crate) struct Intake<'a> {
    settings: &'a UpdateSettings,
    stopwatch: Stopwatch,
    bytes_left: u64,
}

impl<'a> Intake<'a> {
    pub(crate) fn of_one_source(settings: &'a UpdateSettings) -> Self {
        Self {
            settings,
            stopwatch: Stopwatch::start(),
            bytes_left: settings.download_size,
        }
    }

    fn time_left(&self, path: &Path) -> Result<Duration, UpdateError> {
        time_left_of_one_deadline(self.settings.download_time, self.stopwatch.elapsed(), path)
    }

    fn against_the_whole_deadline(&self, error: UpdateError) -> UpdateError {
        match error {
            UpdateError::SourceRead(TimedReadError::OutOfTime { path, .. }) => {
                UpdateError::SourceRead(TimedReadError::OutOfTime {
                    path,
                    time: self.settings.download_time,
                })
            }
            other => other,
        }
    }

    pub(crate) fn names_in(&mut self, folder: &Path) -> Result<Vec<String>, UpdateError> {
        let mut names = text_names_in_within(folder, self.bytes_left, self.time_left(folder)?)
            .map_err(|error| self.against_the_whole_deadline(error))?;
        names.sort_unstable();
        let name_bytes = names
            .iter()
            .map(|name| {
                u64::try_from(name.len())
                    .unwrap_or(u64::MAX)
                    .saturating_add(1)
            })
            .fold(0, u64::saturating_add);
        self.bytes_left = self.bytes_left.saturating_sub(name_bytes);
        Ok(names)
    }

    fn most_bytes_of(&self, path: &Path) -> u64 {
        let is_a_signature = path
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(is_a_detached_signature_file);
        if is_a_signature {
            self.bytes_left.min(LONGEST_DETACHED_SIGNATURE_FILE)
        } else {
            self.bytes_left
        }
    }

    pub(crate) fn read(&mut self, path: &Path) -> Result<Vec<u8>, UpdateError> {
        let contents =
            read_file_or_pipe_within(path, self.most_bytes_of(path), self.time_left(path)?)
                .map_err(|error| self.against_the_whole_deadline(UpdateError::SourceRead(error)))?;
        self.bytes_left = self
            .bytes_left
            .saturating_sub(u64::try_from(contents.len()).unwrap_or(u64::MAX));
        Ok(contents)
    }
}

fn time_left_of_one_deadline(
    download_time: Duration,
    elapsed_since_the_source_was_opened: Duration,
    path: &Path,
) -> Result<Duration, UpdateError> {
    let left = download_time.saturating_sub(elapsed_since_the_source_was_opened);
    if left.is_zero() {
        return Err(UpdateError::SourceRead(TimedReadError::OutOfTime {
            path: path.to_path_buf(),
            time: download_time,
        }));
    }
    Ok(left)
}

fn text_names_in_within(
    folder: &Path,
    most_name_bytes: u64,
    time: Duration,
) -> Result<Vec<String>, UpdateError> {
    names_in_within(folder, most_name_bytes, time)
        .map_err(UpdateError::SourceRead)?
        .into_iter()
        .map(|name| {
            name.into_string()
                .map_err(|name| UpdateError::FileNameNotText(folder.join(name)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_read_from_one_source_shares_one_update_download_time() {
        let download_time = Duration::from_secs(3);
        let read_at = |elapsed: Duration| {
            time_left_of_one_deadline(download_time, elapsed, Path::new("daily.cvd"))
        };
        let left = |elapsed_seconds| read_at(Duration::from_secs(elapsed_seconds)).ok();
        assert_eq!(left(1), Some(Duration::from_secs(2)));
        assert_eq!(left(2), Some(Duration::from_secs(1)));
        let refused = read_at(Duration::from_millis(3_500));
        assert!(matches!(
            refused,
            Err(UpdateError::SourceRead(TimedReadError::OutOfTime { time, .. }))
                if time == download_time
        ));
    }
}
