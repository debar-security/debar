use std::fmt;

use crate::database_names::is_a_database_name;
use crate::header::{
    ContainerHeader, HEADER_LENGTH, HeaderError, SignatureForm, SignatureRefused, read_header,
    verify_signature,
};
use crate::signed_index::{SignedIndexError, SignedIndexLine, signed_index_line};

const WHOLE_DATABASE_SUFFIX: &str = ".cvd";
const DETACHED_SIGNATURE_SUFFIX: &str = ".cvd.sign";
const PATCH_SUFFIX: &str = ".cdiff";
const PATCH_SIGNATURE_SUFFIX: &str = ".cdiff.sign";

pub const RELEASE_FLOORS: [(&str, u32); 3] = [("bytecode", 339), ("daily", 28_165), ("main", 63)];

pub const DATABASES_EXPECTED_TO_MOVE: [&str; 1] = ["daily"];

pub const IMAGE_BYTES_PER_DATABASE_BYTE: u64 = 4;

pub const TEST_OBJECT: &[u8] =
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateFile {
    WholeDatabase { name: String },
    DetachedSignature,
    Patch,
    NotWholeAndSigned,
    NotADatabase,
}

#[must_use]
pub fn update_file(file_name: &str) -> UpdateFile {
    if file_name.ends_with(DETACHED_SIGNATURE_SUFFIX) {
        return UpdateFile::DetachedSignature;
    }
    if file_name.ends_with(PATCH_SUFFIX) || file_name.ends_with(PATCH_SIGNATURE_SUFFIX) {
        return UpdateFile::Patch;
    }
    if let Some(name) = file_name.strip_suffix(WHOLE_DATABASE_SUFFIX) {
        return UpdateFile::WholeDatabase {
            name: name.to_owned(),
        };
    }
    if is_a_database_name(file_name) {
        UpdateFile::NotWholeAndSigned
    } else {
        UpdateFile::NotADatabase
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDatabase {
    pub name: String,
    pub version: u32,
    pub signed_seconds: Option<u64>,
    pub form: SignatureForm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationError {
    NotAWholeDatabase {
        file: String,
    },
    Header {
        file: String,
        reason: HeaderError,
    },
    NotSigned {
        file: String,
        reason: SignatureRefused,
    },
    SignedIndex {
        file: String,
        reason: SignedIndexError,
    },
    VersionNotSigned {
        file: String,
        in_header: u32,
        signed: Option<u64>,
    },
    NameNotSigned {
        file: String,
        signed: String,
    },
}

impl fmt::Display for VerificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAWholeDatabase { file } => {
                write!(formatter, "{file} is not a whole database")
            }
            Self::Header { file, reason } => write!(formatter, "{file}: {reason}"),
            Self::NotSigned { file, reason } => {
                write!(formatter, "{file} is not signed by its publisher: {reason}")
            }
            Self::SignedIndex { file, reason } => write!(formatter, "{file}: {reason}"),
            Self::VersionNotSigned {
                file,
                in_header,
                signed,
            } => match signed {
                Some(signed) => write!(
                    formatter,
                    "{file}: the header says version {in_header}, but the signed .info line says {signed}"
                ),
                None => write!(
                    formatter,
                    "{file}: the header says version {in_header}, but the signed .info line names none"
                ),
            },
            Self::NameNotSigned { file, signed } => write!(
                formatter,
                "{file} is named for another database than the one its signed contents hold ({signed})"
            ),
        }
    }
}

impl std::error::Error for VerificationError {}

pub fn detached_signature_name(
    file_name: &str,
    contents: &[u8],
) -> Result<String, VerificationError> {
    let name = whole_database_name(file_name)?;
    let version_hint = read_header(contents)
        .map_err(|reason| VerificationError::Header {
            file: file_name.to_owned(),
            reason,
        })?
        .version;
    Ok(format!("{name}-{version_hint}{DETACHED_SIGNATURE_SUFFIX}"))
}

pub fn verify_whole_database(
    file_name: &str,
    contents: &[u8],
    detached_signature: Option<&[u8]>,
) -> Result<VerifiedDatabase, VerificationError> {
    let name = whole_database_name(file_name)?;
    let (header, form) =
        verify_signature(contents, detached_signature).map_err(|reason| match reason {
            SignatureRefused::Header(reason) => VerificationError::Header {
                file: file_name.to_owned(),
                reason,
            },
            reason => VerificationError::NotSigned {
                file: file_name.to_owned(),
                reason,
            },
        })?;
    let index = signed_index(file_name, contents, &header)?;
    if index.database != name {
        return Err(VerificationError::NameNotSigned {
            file: file_name.to_owned(),
            signed: index.database,
        });
    }
    let signed_seconds = match form {
        SignatureForm::Detached => Some(header.build_seconds),
        SignatureForm::Header => index.build_seconds,
    };
    Ok(VerifiedDatabase {
        name,
        version: header.version,
        signed_seconds,
        form,
    })
}

fn whole_database_name(file_name: &str) -> Result<String, VerificationError> {
    match update_file(file_name) {
        UpdateFile::WholeDatabase { name } => Ok(name),
        _ => Err(VerificationError::NotAWholeDatabase {
            file: file_name.to_owned(),
        }),
    }
}

fn signed_index(
    file_name: &str,
    contents: &[u8],
    header: &ContainerHeader,
) -> Result<SignedIndexLine, VerificationError> {
    let payload = contents.get(HEADER_LENGTH..).unwrap_or_default();
    let index = signed_index_line(payload).map_err(|reason| VerificationError::SignedIndex {
        file: file_name.to_owned(),
        reason,
    })?;
    if index.version != Some(u64::from(header.version)) {
        return Err(VerificationError::VersionNotSigned {
            file: file_name.to_owned(),
            in_header: header.version,
            signed: index.version,
        });
    }
    Ok(index)
}
