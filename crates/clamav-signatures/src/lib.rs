#![forbid(unsafe_code)]

mod account;
mod body_pattern;
mod byte_comparison_subsignatures;
mod certificate_lines;
mod container;
mod container_lines;
mod container_verification;
mod database_files;
mod engine_alert_names;
mod engine_switches;
mod extended_lines;
mod file_type_lines;
mod hash_duplicates;
mod hash_lines;
mod icon_lines;
mod ignore_list;
mod line_text;
mod logical_expression;
mod logical_lines;
mod numbers;
mod parsed_program;
mod posix_expression_syntax;
mod program_interface;
mod program_lowering;
mod program_text;
mod regular_expression_classes;
mod regular_expression_subsignatures;
mod regular_expression_syntax;
mod type_names;
mod url_lines;
mod whole_databases;

pub use account::{
    Account, FileAccount, LineOutcome, ProgramAccount, ProgramNeed, ProgramReadiness,
};
pub use body_pattern::MalformedBody;
pub use byte_comparison_subsignatures::MalformedByteComparison;
pub use certificate_lines::MalformedCertificateLine;
pub use container::ContainerError;
pub use container_lines::MalformedContainerLine;
pub use container_verification::DetachedSignatureInvalid;
pub use database_files::{DatabaseError, DatabaseFile, compile};
pub use engine_switches::MalformedSwitchLine;
pub use extended_lines::MalformedExtendedLine;
pub use file_type_lines::MalformedFileTypeLine;
pub use hash_lines::MalformedLine;
pub use icon_lines::MalformedIconLine;
pub use logical_expression::MalformedExpression;
pub use logical_lines::{MalformedLogicalLine, MalformedSubsignature};
pub use posix_expression_syntax::MalformedPosixExpression;
pub use program_text::MalformedProgram;
pub use regular_expression_subsignatures::MalformedRegularExpressionSubsignature;
pub use regular_expression_syntax::{MalformedRegularExpression, UnsupportedConstruct};
pub use url_lines::MalformedUrlLine;
pub use whole_databases::{
    IMAGE_BYTES_PER_DATABASE_BYTE, RELEASE_FLOORS, SignatureForm, TEST_OBJECT, UpdateFile,
    VerificationError, VerifiedDatabase, detached_signature_name, update_file,
    verify_whole_database,
};

pub const FUNCTIONALITY_LEVEL: i64 = 234;
