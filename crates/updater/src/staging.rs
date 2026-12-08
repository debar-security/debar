use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use debar_platform::filesystem::{
    FilesystemError, PlainFileName, make_private_folder, names_in, read_regular_file_within,
    remove_folder_and_contents, size_of, write_new_read_only_file,
};
use debar_platform::randomness::fill_with_random_bytes;

use crate::UpdateSettings;
use crate::compiler_child::verify_in_a_child;
use crate::database_set::{DatabaseRecord, SignedTime};
use crate::update_error::UpdateError;

pub(crate) const STAGING_PREFIX: &str = ".staging-";
const RECEIVED_FOLDER: &str = "received";
const VERIFIED_FOLDER: &str = "verified";
const VERIFIED_LIST_FILE: &str = "verified.list";
const TEST_OBJECT_FILE: &str = "test-object";
const DATABASE_LINE: &str = "database";
const IMAGE_RATIO_LINE: &str = "image-bytes-per-database-byte";
const UNKNOWN: &str = "unknown";
const NONE: &str = "none";
const MOST_LIST_BYTES: u64 = 1024 * 1024;
const MOST_TEST_OBJECT_BYTES: u64 = 64 * 1024;
const CHILD_OUTPUT_READ_TIME: Duration = Duration::from_secs(60);
const RANDOM_NAME_BYTES: usize = 8;

pub(crate) struct TakenDatabase {
    pub(crate) record: DatabaseRecord,
    pub(crate) release_floor: Option<u32>,
    pub(crate) files: Vec<PathBuf>,
}

pub(crate) struct Verified {
    pub(crate) taken: Vec<TakenDatabase>,
    pub(crate) image_bytes_per_database_byte: u64,
    pub(crate) test_object: Vec<u8>,
}

pub(crate) struct Staging {
    folder: PathBuf,
}

impl Staging {
    pub(crate) fn start(generations_root: &Path) -> Result<Self, UpdateError> {
        let folder = generations_root.join(random_name(STAGING_PREFIX)?);
        make_private_folder(&folder).map_err(UpdateError::Filesystem)?;
        for inner in [RECEIVED_FOLDER, VERIFIED_FOLDER] {
            make_private_folder(&folder.join(inner)).map_err(UpdateError::Filesystem)?;
        }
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
        for name in text_names_in(source)? {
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

    pub(crate) fn verify(&self, settings: &UpdateSettings) -> Result<Verified, UpdateError> {
        let received = self.folder.join(RECEIVED_FOLDER);
        let verified = self.folder.join(VERIFIED_FOLDER);
        verify_in_a_child(&received, &verified, settings)?;
        let list_path = verified.join(VERIFIED_LIST_FILE);
        let list = read_regular_file_within(&list_path, MOST_LIST_BYTES, CHILD_OUTPUT_READ_TIME)
            .map_err(UpdateError::SourceRead)?;
        let test_object = read_regular_file_within(
            &verified.join(TEST_OBJECT_FILE),
            MOST_TEST_OBJECT_BYTES,
            CHILD_OUTPUT_READ_TIME,
        )
        .map_err(UpdateError::SourceRead)?;
        let received_names = text_names_in(&received)?;
        let mut taken = Vec::new();
        let mut ratio = None;
        let text = String::from_utf8(list).map_err(|_| malformed(&list_path, 0))?;
        for (index, line) in text.lines().enumerate() {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                [DATABASE_LINE, file, name, version, signed, floor, detached] => {
                    let database = taken_database(
                        &received,
                        &received_names,
                        [file, name, version, signed, floor, detached],
                    )
                    .ok_or_else(|| malformed(&list_path, index))?;
                    taken.push(database);
                }
                [IMAGE_RATIO_LINE, value] if ratio.is_none() => {
                    ratio = Some(value.parse().map_err(|_| malformed(&list_path, index))?);
                }
                _ => return Err(malformed(&list_path, index)),
            }
        }
        Ok(Verified {
            taken,
            image_bytes_per_database_byte: ratio.ok_or_else(|| malformed(&list_path, 0))?,
            test_object,
        })
    }
}

fn malformed(path: &Path, index: usize) -> UpdateError {
    UpdateError::VerifiedListMalformed {
        path: path.to_path_buf(),
        line: index.saturating_add(1),
    }
}

fn taken_database(
    received: &Path,
    received_names: &[String],
    [file, name, version, signed, floor, detached]: [&&str; 6],
) -> Option<TakenDatabase> {
    let present = |file: &str| {
        PlainFileName::new(file).is_ok() && received_names.iter().any(|held| held == file)
    };
    if !present(file) || PlainFileName::new(name).is_err() {
        return None;
    }
    let mut files = vec![received.join(file)];
    if *detached != NONE {
        if !present(detached) {
            return None;
        }
        files.push(received.join(detached));
    }
    let bytes = files
        .iter()
        .map(|file| size_of(file).ok())
        .sum::<Option<u64>>()?;
    Some(TakenDatabase {
        record: DatabaseRecord {
            name: (*name).to_owned(),
            version: version.parse().ok()?,
            signed_time: match *signed {
                UNKNOWN => SignedTime::Unknown,
                seconds => SignedTime::SecondsSinceTheEpoch(seconds.parse().ok()?),
            },
            bytes,
            files: files
                .iter()
                .filter_map(|file| file.file_name()?.to_str().map(str::to_owned))
                .collect(),
        },
        release_floor: match *floor {
            NONE => None,
            version => Some(version.parse().ok()?),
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

pub(crate) fn random_name(prefix: &str) -> Result<String, UpdateError> {
    let mut random = [0u8; RANDOM_NAME_BYTES];
    fill_with_random_bytes(&mut random).map_err(UpdateError::Randomness)?;
    Ok(random.iter().fold(prefix.to_owned(), |mut name, byte| {
        let _ = write!(name, "{byte:02x}");
        name
    }))
}

pub(crate) fn bytes_in(source: &Path) -> Result<u64, UpdateError> {
    let mut bytes = 0u64;
    for name in text_names_in(source)? {
        bytes = bytes.saturating_add(size_of(&source.join(name)).map_err(UpdateError::Filesystem)?);
    }
    Ok(bytes)
}
