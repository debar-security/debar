use std::fmt;

use serde_json::Value;

use crate::github_responses::{ResponseError, pages};
use crate::response_fields::{MalformedResponse, member, text};

const CRASH_INPUT_ARTIFACT_PREFIX: &str = "crashes-";

#[derive(Debug, PartialEq, Eq)]
pub enum CrashInputsPublished {
    ListingUnreadable(String),
    StillDownloadable { artifacts: Vec<String> },
}

impl fmt::Display for CrashInputsPublished {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ListingUnreadable(reason) => write!(
                formatter,
                "cannot tell whether fuzzing crash inputs are published, so a release is refused: {reason}"
            ),
            Self::StillDownloadable { artifacts } => write!(
                formatter,
                "fuzzing crash inputs are still downloadable from this repository's workflow artifacts, and each is a working exploit (SECURITY.md); report the finding privately, fix it, then delete them before a release: {}",
                artifacts.join(", ")
            ),
        }
    }
}

impl From<ResponseError> for CrashInputsPublished {
    fn from(error: ResponseError) -> Self {
        Self::ListingUnreadable(error.to_string())
    }
}

impl From<MalformedResponse> for CrashInputsPublished {
    fn from(error: MalformedResponse) -> Self {
        Self::ListingUnreadable(error.to_string())
    }
}

pub fn no_crash_inputs_published(artifact_listing: &str) -> Result<(), CrashInputsPublished> {
    let mut downloadable = Vec::new();
    for artifact in pages(artifact_listing)? {
        let name = text(&artifact, "name")?;
        if name.starts_with(CRASH_INPUT_ARTIFACT_PREFIX) && !has_expired(&artifact)? {
            downloadable.push(name.to_owned());
        }
    }
    if downloadable.is_empty() {
        Ok(())
    } else {
        downloadable.sort();
        Err(CrashInputsPublished::StillDownloadable {
            artifacts: downloadable,
        })
    }
}

fn has_expired(artifact: &Value) -> Result<bool, MalformedResponse> {
    member(artifact, "expired")?
        .as_bool()
        .ok_or_else(|| MalformedResponse {
            expected: "expired as true or false".to_owned(),
        })
}
