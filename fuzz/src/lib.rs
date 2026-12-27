#![forbid(unsafe_code)]

#[path = "../../acceptance/src/bzip2_files.rs"]
pub mod bzip2_files;
#[path = "../../acceptance/src/hangul3_document.rs"]
pub mod hangul3_document;
mod hangul3_document_from_fuzz_input;
#[path = "../../acceptance/src/hangul_document.rs"]
pub mod hangul_document;
mod hangul_document_from_fuzz_input;
#[path = "../../acceptance/src/held_bytes_losses.rs"]
mod held_bytes_losses;
#[path = "../../acceptance/src/hfs_plus_volume.rs"]
pub mod hfs_plus_volume;
mod mail_message_from_fuzz_input;
#[path = "../../acceptance/src/nullsoft_installers.rs"]
pub mod nullsoft_installers;
mod objects_within_the_limits;
#[path = "../../acceptance/src/ole2_document.rs"]
pub mod ole2_document;
mod ole2_workbook_from_fuzz_input;
#[path = "../../acceptance/src/partition_tables.rs"]
pub mod partition_tables;
#[path = "../../acceptance/src/prefix_code_lengths.rs"]
mod prefix_code_lengths;
mod produced_bytes_oracle;
mod rar5_archive_from_fuzz_input;
#[path = "../../acceptance/src/scan_time_stop.rs"]
mod scan_time_stop;
mod settings_for_few_objects;
mod spilled_chunk_length;
#[path = "../../crates/scan/tests/modules/test_container.rs"]
pub mod test_container;
mod within_the_allocator_bound;

pub use hangul_document_from_fuzz_input::hangul_document_from;
pub use hangul3_document_from_fuzz_input::hangul3_document_from;
pub use mail_message_from_fuzz_input::{
    MAIL_MARKER, MailShape, STARTS_OF_MAIL, mail_message_with_a_marker_from,
};
pub use objects_within_the_limits::ObjectsWithinTheLimits;
pub use ole2_workbook_from_fuzz_input::ole2_workbook_from;
pub use produced_bytes_oracle::seen_alike_however_many_produced_bytes_are_held;
pub use rar5_archive_from_fuzz_input::{RAR5_SETTINGS_BYTES, rar5_archive_from};
pub use settings_for_few_objects::SettingsForFewObjects;
pub use spilled_chunk_length::spilled_chunk_length;
