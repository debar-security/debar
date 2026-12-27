#![forbid(unsafe_code)]

mod admission;
mod auto_from_the_environment;
mod command_output;
mod comparison_report;
pub mod confinement;
mod database_versions;
mod detection_name;
pub mod directory;
mod effective_settings;
mod file_results;
mod following;
mod held_image;
mod image_check;
mod image_handle;
mod matched_content_lines;
mod measuring_tools;
mod memory_ended_scans_keep;
mod most_scans_at_once;
mod scan_measurement;
mod scan_stop;
mod scanner;
mod setting_values;
mod settings_guidance;
mod settings_listing;
mod settings_table;
mod standard_input;
mod start_check;
pub mod update;
mod walking;
mod written_enum;

pub mod command_line {
    use std::ffi::OsString;

    #[must_use]
    pub fn arguments() -> Vec<OsString> {
        debar_platform::command_line::arguments()
    }

    #[must_use]
    pub fn environment_variables() -> Vec<(OsString, OsString)> {
        debar_platform::command_line::environment_variables()
    }
}

pub use auto_from_the_environment::{
    AutoFromTheEnvironment, AutoUnresolved, BudgetTaken, Environment, FreeSpaceUnread,
    MemoryThisProcessMayUse, READY_PROCESS_BYTES, ResolvedFromTheEnvironment, SpillShare,
    SpillShareBelowOneStep, ThisProcess,
};
pub use detection_name::DetectionName;
pub use effective_settings::{
    EffectiveSetting, EffectiveSettings, GivenSettings, PeakMemory, PerScanRefusal, SettingsError,
    SettingsWarning, Source, SpillDirectoryShortOfSpace, SpillSpaceShortfall, SpillSpaceWritten,
    StepsNeeded, UnreadableSettingsFile,
};
pub use file_results::{
    Content, FileErrorKind, FileLeftOut, FileResult, FileVerdict, LeftOutBecause, NotScanned,
    NotScannedCause, ObjectInTheScan, Outcome, PathsScanError, PathsScanned, Provenance,
    SignaturesLeftOut, WhatWasNotScanned, json_line, terminal_safe, text_line,
};
pub use following::{Followed, Taken, TakenFromIt};
pub use image_handle::{Image, ImageCheck, ImageError, NewerImageDelay};
pub use most_scans_at_once::{MostScansAtOnce, ScansAtOnceSetBy};
pub use scan_stop::{ScanStop, StopReason};
pub use scanner::{PerScanSettings, Scanner, ScannerRefusal};
pub use setting_values::{
    Amount, ExcludedPaths, Kind, Level, MemoryBudget, OutputFormat, SecondsSinceTheEpoch,
    SpillSpace, Threads, ValidityMoment, Value, ValueNotTaken, WebAddress, WrittenValue,
};
pub use settings_guidance::Guidance;
pub use settings_listing::{Listing, settings_json, settings_listing};
pub use settings_table::{
    Applies, Bound, DEFAULT_IMAGE_COPY_DIRECTORY, PerRequest, SETTINGS_NO_LONGER_TAKEN, Scope,
    Setting, SettingId, SettingNoLongerTaken, settings_table,
};
pub use standard_input::{StandardInput, StandardInputAtStart, standard_input_at_start};
pub use start_check::{MemoryNeeded, MemorySetBy, SERVERLESS_RECIPE, SpillNeeded, StartRefusal};
pub use walking::{Continue, SkipReason, ThreadsError};

#[doc(hidden)]
pub mod for_the_debar_program {
    pub use crate::command_output::{
        RESULTS_UNWRITABLE, StandardOutput, ended_with_results, exit_codes_json, say,
        say_the_results_are_unwritable,
    };
    pub use crate::measuring_tools::run_measuring_tool;
    pub use crate::memory_ended_scans_keep::MemoryEndedScansKeep;
}

#[doc(hidden)]
pub mod for_the_crates_own_tests {
    pub use crate::comparison_report::{ComparisonReportError, write_comparison_report};
    pub use crate::file_results::file_result;
    pub use crate::scanner::scan_stream_holding_its_image_while_the_stream_is_read;
}
