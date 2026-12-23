use std::fmt;

use debar_image::{
    AutomatonMalformed, ContainerSignatureRecord, Image, ImageError, Indicator, ObjectKind,
};

use crate::pattern_scan::PatternDetection;
use crate::work_meter::{SetupWork, WorkMeter};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainerEntry<'e> {
    pub container: ObjectKind,
    pub container_size: u64,
    pub name: Option<&'e [u8]>,
    pub compressed_size: u64,
    pub real_size: u64,
    pub encrypted: bool,
    pub position: u64,
}

#[derive(Debug)]
pub enum ContainerEntryError {
    Image(ImageError),
    EntryNameExpression,
}

impl fmt::Display for ContainerEntryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Image(error) => write!(formatter, "{error}"),
            Self::EntryNameExpression => {
                formatter.write_str("a container signature's entry name expression is malformed")
            }
        }
    }
}

impl std::error::Error for ContainerEntryError {}

impl From<ImageError> for ContainerEntryError {
    fn from(error: ImageError) -> Self {
        Self::Image(error)
    }
}

pub fn container_entry_detections(
    image: &Image<'_>,
    entry: &ContainerEntry<'_>,
    every_match: bool,
    work: &WorkMeter,
) -> Result<Vec<PatternDetection>, ContainerEntryError> {
    let Some(signatures) = image.container_signatures() else {
        return Ok(Vec::new());
    };
    let mut detections = Vec::new();
    for record in signatures.testing_in_order(entry.container) {
        let record = record.map_err(|_| ImageError::ContainerSignaturesMalformed)?;
        if !holds(image, &record, entry, work)? {
            continue;
        }
        let name = image.signature_name(record.name)?;
        let strong = name.indicator == Indicator::Strong;
        detections.push(PatternDetection {
            name: name.text,
            indicator: name.indicator,
        });
        if strong && !every_match {
            break;
        }
    }
    Ok(detections)
}

fn holds(
    image: &Image<'_>,
    record: &ContainerSignatureRecord,
    entry: &ContainerEntry<'_>,
    work: &WorkMeter,
) -> Result<bool, ContainerEntryError> {
    let facts_hold = record
        .encrypted
        .is_none_or(|encrypted| encrypted == entry.encrypted)
        && record.container_size.holds(entry.container_size)
        && record.compressed_size.holds(entry.compressed_size)
        && record.real_size.holds(entry.real_size)
        && record.position.holds(entry.position);
    if !facts_hold {
        return Ok(false);
    }
    match (record.entry_name, entry.name) {
        (None, _) => Ok(true),
        (Some(_), None) => Ok(false),
        (Some(expression), Some(name)) => {
            work.charge_setup(SetupWork::EntryNameTested { bytes: name.len() });
            image
                .entry_name_search(expression)
                .and_then(|search| search.finds_a_match_in(name))
                .map_err(|AutomatonMalformed| ContainerEntryError::EntryNameExpression)
        }
    }
}
