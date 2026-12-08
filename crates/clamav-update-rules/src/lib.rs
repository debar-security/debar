#![forbid(unsafe_code)]

mod database_names;
mod header;
mod signatures;
mod signed_index;
mod tar_header;
mod whole_databases;

pub use database_names::DATABASE_EXTENSIONS;
pub use header::{
    ContainerHeader, FUNCTIONALITY_LEVEL, HEADER_LENGTH, HeaderError, SignatureForm,
    SignatureRefused, read_header, verify_signature,
};
pub use signatures::{DetachedSignatureInvalid, index_signature_holds};
pub use signed_index::{SignedIndexError, SignedIndexLine, signed_index_line};
pub use tar_header::{TAR_BLOCK, TarBlock, TarHeaderError, TarMemberHeader, tar_block};
pub use whole_databases::{
    DATABASES_EXPECTED_TO_MOVE, IMAGE_BYTES_PER_DATABASE_BYTE, RELEASE_FLOORS, TEST_OBJECT,
    UpdateFile, VerificationError, VerifiedDatabase, detached_signature_name, update_file,
    verify_whole_database,
};
