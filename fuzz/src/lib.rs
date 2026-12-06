#![forbid(unsafe_code)]

#[path = "../../acceptance/src/held_bytes_losses.rs"]
mod held_bytes_losses;
mod produced_bytes_oracle;
#[path = "../../acceptance/src/scan_time_stop.rs"]
mod scan_time_stop;
mod spilled_chunk_length;
#[path = "../../crates/scan/tests/modules/test_container.rs"]
pub mod test_container;
mod within_the_allocator_bound;

pub use produced_bytes_oracle::seen_alike_however_many_produced_bytes_are_held;
pub use spilled_chunk_length::spilled_chunk_length;
