use debar_matching::{HashSettings, UnwantedCategories};

use crate::scan_time::{DEFAULT_LONGEST_SCAN, ScanTime};

const MEBIBYTE: u64 = 1024 * 1024;
pub const DEFAULT_LARGEST_FILE: u64 = 100 * MEBIBYTE;
pub const DEFAULT_LARGEST_SCAN: u64 = 400 * MEBIBYTE;
pub const DEFAULT_MOST_FILES: u64 = 10_000;
pub const DEFAULT_DEEPEST_LEVEL: u32 = 16;
pub const DEFAULT_MOST_DECODED_SCRIPT_BYTES: u64 = 16 * MEBIBYTE;
pub const DEFAULT_LARGEST_VBA_MODULE: u64 = 1024 * MEBIBYTE;
pub const DEFAULT_SECTION_HASH_BYTES_PER_OBJECT_BYTE: u64 = 4;
pub const DEFAULT_LARGEST_OBJECT_FOR_REGULAR_EXPRESSIONS: u64 = 100 * MEBIBYTE;
const READS_OF_EACH_COUNTED_BYTE: u64 = 8;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Matching {
    #[default]
    FirstMatch,
    EveryMatch,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Facts {
    #[default]
    NotGathered,
    Gathered,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ObjectSteps {
    #[default]
    Every,
    RawOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub longest_scan: Option<ScanTime>,
    pub largest_file: Option<u64>,
    pub largest_scan: Option<u64>,
    pub most_files: Option<u64>,
    pub deepest_level: u32,
    pub most_decoded_script_bytes: Option<u64>,
    pub largest_vba_module: Option<u64>,
    pub section_hash_bytes_per_object_byte: Option<u64>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            longest_scan: Some(DEFAULT_LONGEST_SCAN),
            largest_file: Some(DEFAULT_LARGEST_FILE),
            largest_scan: Some(DEFAULT_LARGEST_SCAN),
            most_files: Some(DEFAULT_MOST_FILES),
            deepest_level: DEFAULT_DEEPEST_LEVEL,
            most_decoded_script_bytes: Some(DEFAULT_MOST_DECODED_SCRIPT_BYTES),
            largest_vba_module: Some(DEFAULT_LARGEST_VBA_MODULE),
            section_hash_bytes_per_object_byte: Some(DEFAULT_SECTION_HASH_BYTES_PER_OBJECT_BYTE),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanSettings<'s> {
    pub matching: Matching,
    pub heuristic_precedence: bool,
    pub potentially_unwanted: bool,
    pub unwanted_categories: UnwantedCategories<'s>,
    pub largest_object_for_regular_expressions: Option<u64>,
    pub limits: Limits,
    pub alert_on_limits: bool,
    pub facts: Facts,
    pub object_steps: ObjectSteps,
}

impl<'s> ScanSettings<'s> {
    #[must_use]
    pub fn read_allowance(&self) -> u64 {
        self.limits.largest_scan.map_or(u64::MAX, |largest| {
            largest.saturating_mul(READS_OF_EACH_COUNTED_BYTE)
        })
    }

    pub(crate) fn hashes(&self) -> HashSettings<'s> {
        HashSettings {
            potentially_unwanted: self.potentially_unwanted,
            unwanted_categories: self.unwanted_categories,
        }
    }
}
