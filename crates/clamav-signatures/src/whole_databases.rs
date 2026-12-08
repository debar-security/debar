use std::fmt;

use debar_image::Provenance;

use crate::container::{self, ContainerError, ContainerKind};

const WHOLE_DATABASE_SUFFIX: &str = ".cvd";
const DETACHED_SIGNATURE_SUFFIX: &str = ".cvd.sign";
const PATCH_SUFFIX: &str = ".cdiff";
const PATCH_SIGNATURE_SUFFIX: &str = ".cdiff.sign";
const OTHER_DATABASE_SUFFIXES: [&str; 2] = [".cld", ".cud"];

pub const RELEASE_FLOORS: [(&str, u32); 3] = [("bytecode", 339), ("daily", 28_165), ("main", 63)];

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
    let other_database = OTHER_DATABASE_SUFFIXES
        .iter()
        .any(|suffix| file_name.ends_with(suffix))
        || crate::database_files::is_a_database_name(file_name);
    if other_database {
        UpdateFile::NotWholeAndSigned
    } else {
        UpdateFile::NotADatabase
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureForm {
    Detached,
    Header,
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
    Container {
        file: String,
        reason: ContainerError,
    },
    NotSigned {
        file: String,
    },
}

impl fmt::Display for VerificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAWholeDatabase { file } => {
                write!(formatter, "{file} is not a whole database")
            }
            Self::Container { file, reason } => write!(formatter, "{file}: {reason}"),
            Self::NotSigned { file } => {
                write!(formatter, "{file} is not signed by its publisher")
            }
        }
    }
}

impl std::error::Error for VerificationError {}

pub fn detached_signature_name(
    file_name: &str,
    contents: &[u8],
) -> Result<String, VerificationError> {
    let UpdateFile::WholeDatabase { name } = update_file(file_name) else {
        return Err(VerificationError::NotAWholeDatabase {
            file: file_name.to_owned(),
        });
    };
    let version_hint =
        container::header_version(contents).map_err(|reason| VerificationError::Container {
            file: file_name.to_owned(),
            reason,
        })?;
    Ok(format!("{name}-{version_hint}{DETACHED_SIGNATURE_SUFFIX}"))
}

pub fn verify_whole_database(
    file_name: &str,
    contents: &[u8],
    detached_signature: Option<&[u8]>,
) -> Result<VerifiedDatabase, VerificationError> {
    let UpdateFile::WholeDatabase { name } = update_file(file_name) else {
        return Err(VerificationError::NotAWholeDatabase {
            file: file_name.to_owned(),
        });
    };
    let opened = container::open(contents, ContainerKind::HeaderSigned, detached_signature)
        .map_err(|reason| VerificationError::Container {
            file: file_name.to_owned(),
            reason,
        })?;
    let (form, signed_seconds) = match opened.provenance {
        Provenance::DetachedSignatureVerified => {
            (SignatureForm::Detached, Some(opened.header.build_seconds))
        }
        Provenance::HeaderSignatureVerified => {
            (SignatureForm::Header, opened.index.build_seconds())
        }
        Provenance::IndexSignatureVerified | Provenance::UnsignedContainer => {
            return Err(VerificationError::NotSigned {
                file: file_name.to_owned(),
            });
        }
    };
    Ok(VerifiedDatabase {
        name,
        version: opened.header.version,
        signed_seconds,
        form,
    })
}
