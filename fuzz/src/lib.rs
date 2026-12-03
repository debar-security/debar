#![forbid(unsafe_code)]

#[path = "../../acceptance/src/held_bytes_losses.rs"]
mod held_bytes_losses;
mod produced_bytes_oracle;
#[cfg(test)]
#[path = "../../crates/scan/tests/modules/test_container.rs"]
mod test_container;
#[cfg(test)]
mod within_the_allocator_bound;

pub use produced_bytes_oracle::seen_alike_however_many_produced_bytes_are_held;
