use std::fmt;
use std::path::Path;

use debar_platform::input::{InputError, ScannedFile};
use debar_platform::mapped_file::{MappedFile, MappingError};
use debar_scan::{
    ContentDigest, Limits, Matching, ScanEnding, ScanSettings, Unobserved, matched_content, scan,
};
use serde_json::json;

use crate::comparison_report::{ReadyImageError, lowercase_hex, ready_image};

#[derive(Debug)]
pub enum MatchedContentError {
    Mapping(MappingError),
    Image(ReadyImageError),
    Input(InputError),
}

impl fmt::Display for MatchedContentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mapping(error) => write!(formatter, "cannot map the image: {error}"),
            Self::Image(error) => write!(formatter, "cannot use the image: {error:?}"),
            Self::Input(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for MatchedContentError {}

pub fn matched_content_lines(
    image_path: &Path,
    input: &Path,
    most_produced_bytes_held: Option<u64>,
) -> Result<String, MatchedContentError> {
    let mapped = MappedFile::open(image_path).map_err(MatchedContentError::Mapping)?;
    let image = ready_image(&mapped).map_err(MatchedContentError::Image)?;
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        limits: Limits {
            most_produced_bytes_held,
            ..Limits::default()
        },
        ..ScanSettings::default()
    };
    let file =
        ScannedFile::open(input, settings.read_allowance()).map_err(MatchedContentError::Input)?;
    let matched = matched_content(&mut Unobserved, |observer| {
        scan(&image, &file, &settings, observer)
    });
    let mut lines = String::new();
    for handed in matched.handed {
        let (sha256, unreadable) = match handed.content {
            ContentDigest::Sha256(sha256) => (Some(lowercase_hex(&sha256)), None),
            ContentDigest::Unreadable(reason) => (None, Some(reason)),
        };
        let ancestors: Vec<String> = handed
            .ancestors
            .iter()
            .map(|kind| format!("{kind:?}"))
            .collect();
        lines.push_str(
            &json!({
                "depth": handed.depth,
                "ancestors": ancestors,
                "within": format!("{:?}", handed.within),
                "matched_as": format!("{:?}", handed.matched_as),
                "length": handed.length,
                "sha256": sha256,
                "unreadable": unreadable,
            })
            .to_string(),
        );
        lines.push('\n');
    }
    let ending = match matched.ending {
        ScanEnding::Complete => json!({ "ending": "complete" }),
        ScanEnding::Incomplete(failure) => json!({ "ending": "incomplete", "failure": failure }),
    };
    lines.push_str(&ending.to_string());
    lines.push('\n');
    Ok(lines)
}
