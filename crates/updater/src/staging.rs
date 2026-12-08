use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use debar_clamav_update_rules::{
    SignatureForm, UpdateFile, detached_signature_name, update_file, verify_whole_database,
};
use debar_platform::filesystem::{
    FilesystemError, make_private_folder, names_in, names_in_within, read_file,
    read_regular_file_within, remove_folder_and_contents, size_of, size_of_within,
    write_new_read_only_file,
};
use debar_platform::randomness::fill_with_random_bytes;

use crate::UpdateSettings;
use crate::database_set::{DatabaseRecord, SignedTime};
use crate::update_error::UpdateError;

pub(crate) const STAGING_PREFIX: &str = ".staging-";
const RECEIVED_FOLDER: &str = "received";
const RANDOM_NAME_BYTES: usize = 8;

pub(crate) struct TakenDatabase {
    pub(crate) record: DatabaseRecord,
    pub(crate) files: Vec<PathBuf>,
}

pub(crate) struct Staging {
    folder: PathBuf,
}

impl Staging {
    pub(crate) fn start(generations_root: &Path) -> Result<Self, UpdateError> {
        let folder = generations_root.join(random_name(STAGING_PREFIX)?);
        make_private_folder(&folder).map_err(UpdateError::Filesystem)?;
        make_private_folder(&folder.join(RECEIVED_FOLDER)).map_err(UpdateError::Filesystem)?;
        Ok(Self { folder })
    }

    pub(crate) fn discard(self) -> Result<(), FilesystemError> {
        remove_folder_and_contents(&self.folder)
    }

    pub(crate) fn receive(
        &self,
        source: &Path,
        settings: &UpdateSettings,
    ) -> Result<(), UpdateError> {
        let received = self.folder.join(RECEIVED_FOLDER);
        for name in text_names_in_within(source, settings.download_time)? {
            let contents = read_regular_file_within(
                &source.join(&name),
                settings.download_size,
                settings.download_time,
            )
            .map_err(UpdateError::SourceRead)?;
            write_new_read_only_file(&received.join(&name), &contents)
                .map_err(UpdateError::Filesystem)?;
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
                    taken.push(verified_database(&received, file, &names)?);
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
) -> Result<TakenDatabase, UpdateError> {
    let database_path = received.join(file);
    let contents = read_file(&database_path).map_err(UpdateError::Filesystem)?;
    let signature_name =
        detached_signature_name(file, &contents).map_err(UpdateError::NotVerified)?;
    let detached = if names.contains(&signature_name) {
        Some(read_file(&received.join(&signature_name)).map_err(UpdateError::Filesystem)?)
    } else {
        None
    };
    let verified = verify_whole_database(file, &contents, detached.as_deref())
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

pub(crate) fn text_names_in_within(
    folder: &Path,
    time: Duration,
) -> Result<Vec<String>, UpdateError> {
    names_in_within(folder, time)
        .map_err(UpdateError::SourceRead)?
        .into_iter()
        .map(|name| {
            name.into_string()
                .map_err(|name| UpdateError::FileNameNotText(folder.join(name)))
        })
        .collect()
}

pub(crate) fn random_name(prefix: &str) -> Result<String, UpdateError> {
    let mut random = [0u8; RANDOM_NAME_BYTES];
    fill_with_random_bytes(&mut random).map_err(UpdateError::Randomness)?;
    Ok(random.iter().fold(prefix.to_owned(), |mut name, byte| {
        let _ = write!(name, "{byte:02x}");
        name
    }))
}

pub(crate) fn bytes_in(source: &Path, time: Duration) -> Result<u64, UpdateError> {
    let mut bytes = 0u64;
    for name in text_names_in_within(source, time)? {
        let size = size_of_within(&source.join(name), time).map_err(UpdateError::SourceRead)?;
        bytes = bytes.saturating_add(size);
    }
    Ok(bytes)
}
