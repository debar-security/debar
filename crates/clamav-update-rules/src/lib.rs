#![forbid(unsafe_code)]

mod certificate_chains;
mod certificate_dates;
mod certificate_limits;
#[cfg(test)]
#[path = "tests/database_certificates_lazyspec.rs"]
mod database_certificates_lazyspec;
mod database_names;
mod detached_signature_file;
mod header;
mod mirror_versions;
mod most_to_decode;
mod signatures;
#[cfg(test)]
mod signatures_by_a_chain;
mod signed_index;
mod tar_header;
mod whole_databases;

pub use certificate_chains::CertificateAgainstItsLimit;
pub use certificate_dates::{
    CertificateDatesRule, DatabaseAllowedOutOfDate, DatabaseValidityMoment, ExpiredCertificates,
    OutOfDateCertificate,
};
pub use certificate_limits::CertificateLimit;
pub use database_names::{DATABASE_EXTENSIONS, NamedAs, named_as};
pub use detached_signature_file::{
    DetachedSignatureFile, DetachedSignatureFileTooLong, LONGEST_DETACHED_SIGNATURE_FILE,
    is_a_detached_signature_file,
};
pub use header::{
    ContainerHeader, FUNCTIONALITY_LEVEL, HEADER_LENGTH, HeaderError, SignatureForm,
    SignatureRefused, VerifiedSignature, read_header, verify_signature,
};
pub use mirror_versions::{
    VERSION_ANSWER_LENGTH, mirrored_databases, version_answer, whole_database_file,
};
pub use signatures::{
    DetachedSignatureInvalid, detached_signature_is_refused_unread, index_signature_holds,
};
pub use signed_index::{SignedIndexError, SignedIndexLine, signed_index_line};
pub use tar_header::{TAR_BLOCK, TarBlock, TarHeaderError, TarMemberHeader, tar_block};
pub use whole_databases::{
    DATABASES_EXPECTED_TO_MOVE, RELEASE_FLOORS, TEST_OBJECT, UpdateFile, VerificationError,
    VerifiedDatabase, allowed_out_of_date, container_signed_by_its_header,
    detached_signature_beside, detached_signature_name, update_file, verify_whole_database,
};
