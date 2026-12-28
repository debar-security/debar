#![forbid(unsafe_code)]

mod account;
mod address_endings;
mod archive_entry_lines;
mod ascii_extensions;
mod beyond_ascii;
mod body_pattern;
mod byte_comparison_subsignatures;
mod certificate_lines;
mod container;
mod container_lines;
mod database_files;
mod default_file_types;
mod disassembled_instructions;
mod document_text;
mod ebcdic;
mod ebcdic_code_pages;
mod engine_alert_names;
mod engine_switches;
mod extended_lines;
mod file_type_lines;
mod hash_duplicates;
mod hash_lines;
mod icon_lines;
mod ignore_list;
mod indicator_documents;
mod iso_2022;
mod line_text;
mod logical_expression;
mod logical_lines;
mod macro_subsignatures;
mod name_classes;
mod numbers;
mod parsed_program;
mod posix_character_names;
mod posix_expression_syntax;
mod program_inertness;
mod program_interface;
mod program_lowering;
mod program_text;
mod ranked_entries;
mod regular_expression_class_reader;
mod regular_expression_classes;
mod regular_expression_conditions;
mod regular_expression_escapes;
mod regular_expression_groups;
mod regular_expression_items;
mod regular_expression_lookbehinds;
mod regular_expression_numbers;
mod regular_expression_options;
mod regular_expression_reader;
mod regular_expression_settings;
mod regular_expression_subsignatures;
mod regular_expression_syntax;
mod regular_expression_translation;
mod regular_expression_written_bytes;
mod regular_expression_zero_width;
mod top_level_domains;
mod type_names;
mod unicode_properties;
mod unicode_property_values;
mod url_lines;
mod utf_7;
mod xml_attributes;
mod xml_declaration;
mod xml_definitions;
mod xml_entities;
mod xml_markup;
mod xml_type_definition;

pub use account::{
    Account, DamagedDocument, FileAccount, LineOutcome, ProgramAccount, ProgramNeed,
    ProgramReadiness,
};
pub use archive_entry_lines::{MalformedArchiveEntryLine, NumberField};
pub use body_pattern::MalformedBody;
pub use byte_comparison_subsignatures::MalformedByteComparison;
pub use certificate_lines::MalformedCertificateLine;
pub use container::ContainerError;
pub use container_lines::MalformedContainerLine;
pub use database_files::{DatabaseError, DatabaseFile, compile, compile_within};
pub use debar_clamav_update_rules::{
    CertificateDatesRule, DatabaseAllowedOutOfDate, DatabaseValidityMoment,
    DetachedSignatureFileTooLong, DetachedSignatureInvalid, ExpiredCertificates,
    FUNCTIONALITY_LEVEL, LONGEST_DETACHED_SIGNATURE_FILE, NamedAs, OutOfDateCertificate,
    is_a_detached_signature_file, named_as,
};
pub use document_text::TextDamage;
pub use engine_switches::MalformedSwitchLine;
pub use extended_lines::MalformedExtendedLine;
pub use file_type_lines::MalformedFileTypeLine;
pub use hash_lines::MalformedLine;
pub use icon_lines::MalformedIconLine;
pub use indicator_documents::DocumentDamage;
pub use logical_expression::MalformedExpression;
pub use logical_lines::{MalformedLogicalLine, MalformedSubsignature};
pub use posix_expression_syntax::MalformedPosixExpression;
pub use program_text::{BeyondThisDebar, MalformedProgram};
pub use regular_expression_subsignatures::MalformedRegularExpressionSubsignature;
pub use regular_expression_syntax::{MalformedRegularExpression, UnsupportedConstruct};
pub use url_lines::MalformedUrlLine;
pub use xml_markup::MarkupDamage;
