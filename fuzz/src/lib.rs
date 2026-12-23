#![forbid(unsafe_code)]

#[path = "../../acceptance/src/held_bytes_losses.rs"]
mod held_bytes_losses;
#[path = "../../acceptance/src/hfs_plus_volume.rs"]
pub mod hfs_plus_volume;
mod ole2_workbook_from_fuzz_input;
#[path = "../../acceptance/src/partition_tables.rs"]
pub mod partition_tables;
mod produced_bytes_oracle;
mod rar5_archive_from_fuzz_input;
#[path = "../../acceptance/src/scan_time_stop.rs"]
mod scan_time_stop;
mod spilled_chunk_length;
#[path = "../../crates/scan/tests/modules/test_container.rs"]
pub mod test_container;
mod within_the_allocator_bound;

pub use ole2_workbook_from_fuzz_input::ole2_workbook_from;
pub use produced_bytes_oracle::seen_alike_however_many_produced_bytes_are_held;
pub use rar5_archive_from_fuzz_input::{RAR5_SETTINGS_BYTES, rar5_archive_from};
pub use spilled_chunk_length::spilled_chunk_length;
