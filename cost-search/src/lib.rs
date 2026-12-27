#![forbid(unsafe_code)]

#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "a builder the tests share; a file it cannot write is one try left out"
)]
#[path = "../../acceptance/tests/builders/alz_archive.rs"]
pub mod alz_archive;
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "a builder the tests share; a file it cannot write is one try left out"
)]
#[path = "../../acceptance/tests/builders/arj_archive.rs"]
pub mod arj_archive;
pub mod assembling;
pub mod choice_by_number;
#[allow(
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::unwrap_used,
    reason = "a builder the tests share; a file it cannot write is one try left out"
)]
#[path = "../../acceptance/tests/builders/cpio_archive.rs"]
pub mod cpio_archive;
pub mod directory_chunk;
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "a builder the tests share; a file it cannot write is one try left out"
)]
#[path = "../../acceptance/tests/builders/egg_archive.rs"]
pub mod egg_archive;
pub mod elites;
pub mod formats;
pub mod found_stretches;
pub mod help_file_of_chunks;
pub mod help_file_of_intervals;
pub mod help_file_of_pages;
pub mod help_files_together;
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "a builder the tests share; a file it cannot write is one try left out"
)]
#[path = "../../acceptance/tests/builders/lha_archive.rs"]
pub mod lha_archive;
pub mod lzx_interval;
pub mod lzx_steps;
pub mod moves;
pub mod ole2_streams;
pub mod opened_seeds;
pub mod piece_lists;
pub mod projection;
pub mod random_choices;
#[allow(
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::unwrap_used,
    reason = "a builder the tests share; a file it cannot write is one try left out"
)]
#[path = "../../acceptance/tests/builders/rar_archive.rs"]
pub mod rar_archive;
pub mod recipe;
pub mod recipe_json;
pub mod scan_cost;
pub mod search;
pub mod smallest_recipe;
pub mod stretches;
