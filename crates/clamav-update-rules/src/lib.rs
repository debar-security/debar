#![forbid(unsafe_code)]

mod database_names;
mod header;
mod mirror_versions;
mod signatures;
mod signed_index;
mod tar_header;
mod whole_databases;

pub use database_names::{DATABASE_EXTENSIONS, NamedAs, named_as};
pub use header::{
    ContainerHeader, FUNCTIONALITY_LEVEL, HEADER_LENGTH, HeaderError, SignatureForm,
    SignatureRefused, read_header, verify_signature,
};
pub use mirror_versions::{
    VERSION_ANSWER_LENGTH, mirrored_databases, version_answer, whole_database_file,
};
pub use signatures::{DetachedSignatureInvalid, index_signature_holds};
pub use signed_index::{SignedIndexError, SignedIndexLine, signed_index_line};
pub use tar_header::{TAR_BLOCK, TarBlock, TarHeaderError, TarMemberHeader, tar_block};
pub use whole_databases::{
    DATABASES_EXPECTED_TO_MOVE, RELEASE_FLOORS, TEST_OBJECT, UpdateFile, VerificationError,
    VerifiedDatabase, detached_signature_name, update_file, verify_whole_database,
};
