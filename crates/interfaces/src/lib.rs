#![forbid(unsafe_code)]

mod comparison_report;
mod effective_settings;
mod matched_content_lines;
mod scan_measurement;
mod setting_values;
mod settings_listing;
mod settings_table;

pub use comparison_report::{ComparisonReportError, write_comparison_report};
pub use effective_settings::{
    EffectiveSetting, EffectiveSettings, GivenSettings, SettingsError, Source,
};
pub use matched_content_lines::{MatchedContentError, matched_content_lines};
pub use scan_measurement::{ScanMeasurementError, measure_scan};
pub use setting_values::{Amount, Kind, Value, ValueNotTaken};
pub use settings_listing::{Listing, settings_listing};
pub use settings_table::{Applies, Bound, PerRequest, Scope, Setting, SettingId, settings_table};
