#![forbid(unsafe_code)]

mod comparison_report;
mod effective_settings;
mod file_results;
mod image_check;
mod matched_content_lines;
mod scan_measurement;
mod setting_values;
mod settings_listing;
mod settings_table;

pub use comparison_report::{
    ComparisonReportError, ReadyImageError, ready_image, write_comparison_report,
};
pub use effective_settings::{
    CommandSettings, EffectiveSetting, EffectiveSettings, GivenSettings, SettingsError, Source,
};
pub use file_results::{
    FileErrorKind, FileResult, NotScanned, Outcome, Provenance, ScanEnd, file_result, image_digest,
    json_line, scan_exit_code, scan_paths, terminal_safe, text_line,
};
pub use image_check::{check_image_as_a_scanner_would, check_image_opens_as_a_scanner_would};
pub use matched_content_lines::{MatchedContentError, matched_content_lines};
pub use scan_measurement::{ScanMeasurementError, measure_scan};
pub use setting_values::{Amount, Kind, OutputFormat, Threads, Value, ValueNotTaken};
pub use settings_listing::{Listing, settings_listing};
pub use settings_table::{
    Applies, Bound, DEFAULT_IMAGE_COPY_DIRECTORY, PerRequest, Scope, Setting, SettingId,
    settings_table,
};
