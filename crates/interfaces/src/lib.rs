#![forbid(unsafe_code)]

mod comparison_report;
mod matched_content_lines;
mod scan_measurement;

pub use comparison_report::{ComparisonReportError, write_comparison_report};
pub use matched_content_lines::{MatchedContentError, matched_content_lines};
pub use scan_measurement::{ScanMeasurementError, measure_scan};
