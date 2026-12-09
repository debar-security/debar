#![forbid(unsafe_code)]

mod comparison_report;
mod effective_settings;
mod file_results;
mod held_image;
mod image_check;
mod image_handle;
mod matched_content_lines;
mod scan_measurement;
mod scan_permits;
mod scanner;
mod setting_values;
mod settings_listing;
mod settings_table;

pub use debar_platform::threads::{Continue, ThreadsError};
pub use debar_platform::walk::SkipReason;
pub use effective_settings::{
    EffectiveSetting, EffectiveSettings, GivenSettings, PerScanRefusal, SettingsError, Source,
};
pub use file_results::{
    Content, FileErrorKind, FileResult, FileVerdict, NotScanned, NotScannedCause, ObjectInTheScan,
    Outcome, Provenance, WhatWasNotScanned, json_line, text_line,
};
pub use image_handle::{Image, ImageCheck, ImageError};
pub use scanner::{PerScanSettings, Scanner};
pub use setting_values::{
    Amount, Kind, Level, OutputFormat, Threads, Value, ValueNotTaken, WrittenValue,
};
pub use settings_listing::{Listing, settings_listing};
pub use settings_table::{
    Applies, Bound, DEFAULT_IMAGE_COPY_DIRECTORY, PerRequest, Scope, Setting, SettingId,
    settings_table,
};

#[doc(hidden)]
pub mod commands {
    pub use crate::comparison_report::{
        ComparisonReportError, ReadyImageError, ready_image, write_comparison_report,
    };
    pub use crate::effective_settings::CommandSettings;
    pub use crate::file_results::{ScanEnd, file_result, scan_exit_code, terminal_safe};
    pub use crate::image_check::{
        check_image_as_a_scanner_would, check_image_opens_as_a_scanner_would,
    };
    pub use crate::matched_content_lines::{MatchedContentError, matched_content_lines};
    pub use crate::scan_measurement::{ScanMeasurementError, measure_scan};
}
