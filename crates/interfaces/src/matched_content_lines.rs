use std::fmt;
use std::path::Path;

use debar_platform::input::{InputError, ScannedFile};
use debar_platform::mapped_file::{MappedFile, MappingError, MappingRules};
use debar_scan::{
    Facts, Limits, Matching, ScanEnding, ScanSettings, Sight, Sighting, matched_content, scan,
};
use serde_json::{Map, Value, json};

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
            Self::Image(error) => write!(formatter, "cannot use the image: {error}"),
            Self::Input(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for MatchedContentError {}

pub fn matched_content_lines(
    image_path: &Path,
    input: &Path,
    limits: &Limits,
    mapping_rules: &MappingRules<'_>,
) -> Result<String, MatchedContentError> {
    let mapped =
        MappedFile::open(image_path, mapping_rules).map_err(MatchedContentError::Mapping)?;
    let image = ready_image(&mapped).map_err(MatchedContentError::Image)?;
    let settings = ScanSettings {
        matching: Matching::EveryMatch,
        facts: Facts::Gathered,
        limits: *limits,
        ..ScanSettings::default()
    };
    let file =
        ScannedFile::open(input, settings.read_allowance()).map_err(MatchedContentError::Input)?;
    let matched = matched_content(|observer| scan(&image, &file, &settings, observer));
    let mut lines = String::new();
    for sighting in &matched.seen {
        lines.push_str(&sighting_line(sighting).to_string());
        lines.push('\n');
    }
    let limits: Vec<String> = matched
        .limits
        .iter()
        .map(|limit| format!("{limit:?}"))
        .collect();
    let report = json!({
        "verdict": format!("{:?}", matched.verdict),
        "reported": matched.reported,
        "limits": limits,
    });
    lines.push_str(&report.to_string());
    lines.push('\n');
    let mut ending = match matched.ending {
        ScanEnding::Complete => json!({ "ending": "complete" }),
        ScanEnding::LimitReached => json!({ "ending": "limit-reached" }),
        ScanEnding::Incomplete(failure) => json!({ "ending": "incomplete", "failure": failure }),
    };
    if let Some(fields) = ending.as_object_mut() {
        fields.insert(
            PAGES_OPENED_FROM_THE_SPILL.to_owned(),
            json!(matched.pages_opened_from_the_spill),
        );
    }
    lines.push_str(&ending.to_string());
    lines.push('\n');
    Ok(lines)
}

const PAGES_OPENED_FROM_THE_SPILL: &str = "pages-opened-from-the-spill";

fn sighting_line(sighting: &Sighting) -> Value {
    let ancestors: Vec<String> = sighting
        .ancestors
        .iter()
        .map(|kind| format!("{kind:?}"))
        .collect();
    let mut line = Map::new();
    line.insert("object".to_owned(), sighting.object.0.into());
    line.insert(
        "parent".to_owned(),
        sighting.parent.map(|parent| parent.0).into(),
    );
    line.insert("depth".to_owned(), sighting.depth.into());
    line.insert("ancestors".to_owned(), ancestors.into());
    line.insert("within".to_owned(), format!("{:?}", sighting.within).into());
    line.insert("kind".to_owned(), format!("{:?}", sighting.kind).into());
    let (sight, fields) = sight_fields(&sighting.sight);
    line.insert("sight".to_owned(), sight.into());
    line.extend(into_map(fields));
    Value::Object(line)
}

fn sight_fields(sight: &Sight) -> (&'static str, Value) {
    match sight {
        Sight::Matched {
            matched_as,
            length,
            reads,
        } => {
            let reads: Vec<Value> = reads
                .iter()
                .map(|read| {
                    json!({
                        "offset": read.offset,
                        "length": read.length,
                        "sha256": lowercase_hex(&read.sha256),
                    })
                })
                .collect();
            (
                "matched",
                json!({ "matched_as": format!("{matched_as:?}"), "length": length, "reads": reads }),
            )
        }
        Sight::TrustTested(digests) => (
            "trust-tested",
            json!({
                "md5": digests.md5.as_ref().map(|digest| lowercase_hex(digest)),
                "sha1": digests.sha1.as_ref().map(|digest| lowercase_hex(digest)),
                "sha256": digests.sha256.as_ref().map(|digest| lowercase_hex(digest)),
            }),
        ),
        Sight::Hashed(digests) => (
            "hashed",
            json!({
                "md5": digests.md5.as_ref().map(|digest| lowercase_hex(digest)),
                "sha1": digests.sha1.as_ref().map(|digest| lowercase_hex(digest)),
                "sha256": digests.sha256.as_ref().map(|digest| lowercase_hex(digest)),
            }),
        ),
        Sight::SectionHashed {
            start,
            length,
            digests,
        } => (
            "section-hashed",
            json!({
                "start": start,
                "length": length,
                "md5": digests.md5.as_ref().map(|digest| lowercase_hex(digest)),
                "sha1": digests.sha1.as_ref().map(|digest| lowercase_hex(digest)),
                "sha256": digests.sha256.as_ref().map(|digest| lowercase_hex(digest)),
            }),
        ),
        Sight::ImportsHashed {
            text_length,
            digests,
        } => (
            "imports-hashed",
            json!({
                "text_length": text_length,
                "md5": digests.md5.as_ref().map(|digest| lowercase_hex(digest)),
                "sha1": digests.sha1.as_ref().map(|digest| lowercase_hex(digest)),
                "sha256": digests.sha256.as_ref().map(|digest| lowercase_hex(digest)),
            }),
        ),
        Sight::Entry(entry) => (
            "entry",
            json!({
                "container": format!("{:?}", entry.container),
                "container_size": entry.container_size,
                "name": entry.name.as_deref().map(lowercase_hex),
                "compressed_size": entry.compressed_size,
                "real_size": entry.real_size,
                "encrypted": entry.encrypted,
                "position": entry.position,
            }),
        ),
        Sight::Fact(fact) => ("fact", json!({ "fact": format!("{fact:?}") })),
        Sight::Alert {
            name,
            class,
            trusted,
        } => {
            let mut fields = Map::new();
            fields.insert("name".to_owned(), json!(name));
            fields.insert("class".to_owned(), json!(format!("{class:?}")));
            if let Some(trusted) = trusted {
                fields.insert("trusted".to_owned(), json!(trusted));
            }
            ("alert", Value::Object(fields))
        }
        Sight::Limit(limit) => ("limit", json!({ "limit": format!("{limit:?}") })),
    }
}

fn into_map(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}
