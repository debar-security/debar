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
#[allow(
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::unwrap_used,
    reason = "a builder the tests share; a file it cannot write is one try left out"
)]
#[path = "../../acceptance/tests/builders/cpio_archive.rs"]
pub mod cpio_archive;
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
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "a builder the tests share; a file it cannot write is one try left out"
)]
#[path = "../../acceptance/tests/builders/lha_archive.rs"]
pub mod lha_archive;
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
