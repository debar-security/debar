#![forbid(unsafe_code)]

mod admission;
mod comparison_report;
mod effective_settings;
mod file_results;
mod held_image;
mod image_check;
mod image_handle;
mod matched_content_lines;
mod measuring_tools;
mod scan_measurement;
mod scan_stop;
mod scanner;
mod setting_values;
mod settings_listing;
mod settings_table;
pub mod update;

pub mod command_line {
    pub use debar_platform::command_line::{arguments, environment_variables};
}

pub mod confinement {
    pub use debar_platform::process::{
        Confinement, InheritedDescriptors, MissingFilter, OnlyTheStandardStreams, ProcessError,
        ScannerReach, close_the_inherited_descriptors, confine_this_scanner,
    };
    pub use debar_platform::spill::{PrivateSpillDirectory, SpillSetupError};
}

pub mod directory {
    pub use debar_platform::directory::{Directory, Entries, Entry, EntryKind, OpenFileError};
    pub use debar_platform::filesystem::FileIdentity;
}

pub use debar_platform::threads::{Continue, ThreadsError};
pub use debar_platform::walk::SkipReason;
pub use effective_settings::{
    EffectiveSetting, EffectiveSettings, GivenSettings, PerScanRefusal, SettingsError,
    SettingsWarning, Source, SpillDirectoryShortOfSpace, SpillSpaceWritten,
};
pub use file_results::{
    Content, FileErrorKind, FileResult, FileVerdict, NotScanned, NotScannedCause, ObjectInTheScan,
    Outcome, PathsScanError, Provenance, WhatWasNotScanned, json_line, terminal_safe, text_line,
};
pub use image_handle::{Image, ImageCheck, ImageError};
pub use measuring_tools::run_measuring_tool;
pub use scan_stop::{ScanStop, StopReason};
pub use scanner::{PerScanSettings, Scanner};
pub use setting_values::{
    Amount, Kind, Level, OutputFormat, SpillMode, Threads, Value, ValueNotTaken, WrittenValue,
};
pub use settings_listing::{Listing, settings_listing};
pub use settings_table::{
    Applies, Bound, DEFAULT_IMAGE_COPY_DIRECTORY, PerRequest, Scope, Setting, SettingId,
    settings_table,
};

#[doc(hidden)]
pub mod for_the_crates_own_tests {
    pub use crate::comparison_report::{ComparisonReportError, write_comparison_report};
    pub use crate::file_results::file_result;
}
