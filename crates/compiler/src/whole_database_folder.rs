use std::fmt;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use debar_clamav_signatures::{
    IMAGE_BYTES_PER_DATABASE_BYTE, RELEASE_FLOORS, SignatureForm, TEST_OBJECT, UpdateFile,
    VerificationError, detached_signature_name, update_file, verify_whole_database,
};
use debar_platform::filesystem::{
    FilesystemError, read_file, regular_files_in, write_file_atomically,
};

const VERIFIED_LIST_FILE: &str = "verified.list";
const TEST_OBJECT_FILE: &str = "test-object";
const DATABASE_LINE: &str = "database";
const IMAGE_RATIO_LINE: &str = "image-bytes-per-database-byte";
const UNKNOWN: &str = "unknown";
const NONE: &str = "none";

#[derive(Debug)]
pub enum FolderRefused {
    Filesystem(FilesystemError),
    FileNameNotText(PathBuf),
    NotWholeAndSigned { file: String },
    Verification(VerificationError),
}

impl fmt::Display for FolderRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Filesystem(error) => write!(formatter, "{error}"),
            Self::FileNameNotText(path) => {
                write!(formatter, "{} has a name that is not UTF-8", path.display())
            }
            Self::NotWholeAndSigned { file } => write!(
                formatter,
                "{file} is not a whole database its publisher signed, so the folder is refused"
            ),
            Self::Verification(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for FolderRefused {}

pub fn verify_whole_database_folder(folder: &Path, into: &Path) -> Result<(), FolderRefused> {
    let names = file_names_in(folder)?;
    let mut listing = String::new();
    for file in &names {
        match update_file(file) {
            UpdateFile::WholeDatabase { .. } => {
                listing.push_str(&verified_line(folder, file, &names)?);
            }
            UpdateFile::NotWholeAndSigned => {
                return Err(FolderRefused::NotWholeAndSigned { file: file.clone() });
            }
            UpdateFile::DetachedSignature | UpdateFile::Patch | UpdateFile::NotADatabase => {}
        }
    }
    let _ = writeln!(
        listing,
        "{IMAGE_RATIO_LINE}\t{IMAGE_BYTES_PER_DATABASE_BYTE}"
    );
    write_file_atomically(&into.join(TEST_OBJECT_FILE), TEST_OBJECT)
        .map_err(FolderRefused::Filesystem)?;
    write_file_atomically(&into.join(VERIFIED_LIST_FILE), listing.as_bytes())
        .map_err(FolderRefused::Filesystem)
}

fn file_names_in(folder: &Path) -> Result<Vec<String>, FolderRefused> {
    regular_files_in(folder)
        .map_err(FolderRefused::Filesystem)?
        .into_iter()
        .map(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)
                .ok_or(FolderRefused::FileNameNotText(path))
        })
        .collect()
}

fn verified_line(folder: &Path, file: &str, names: &[String]) -> Result<String, FolderRefused> {
    let contents = read_file(&folder.join(file)).map_err(FolderRefused::Filesystem)?;
    let signature_name =
        detached_signature_name(file, &contents).map_err(FolderRefused::Verification)?;
    let detached = if names.contains(&signature_name) {
        Some(read_file(&folder.join(&signature_name)).map_err(FolderRefused::Filesystem)?)
    } else {
        None
    };
    let verified = verify_whole_database(file, &contents, detached.as_deref())
        .map_err(FolderRefused::Verification)?;
    let signed = verified
        .signed_seconds
        .map_or_else(|| UNKNOWN.to_owned(), |seconds| seconds.to_string());
    let floor = RELEASE_FLOORS
        .iter()
        .find(|(name, _)| *name == verified.name)
        .map_or_else(|| NONE.to_owned(), |(_, version)| version.to_string());
    let detached_kept = match verified.form {
        SignatureForm::Detached => signature_name.as_str(),
        SignatureForm::Header => NONE,
    };
    Ok(format!(
        "{DATABASE_LINE}\t{file}\t{}\t{}\t{signed}\t{floor}\t{detached_kept}\n",
        verified.name, verified.version
    ))
}
