use std::fmt;
use std::path::Path;

use debar_image::{Image, ImageError, ObjectKind};
use debar_platform::filesystem::{
    FileNamedWhenWritten, FilesystemError, InvalidFileName, PlainFileName, write_file_atomically,
};
use debar_platform::input::{InputError, ScannedFile};
use debar_platform::mapped_file::{ExpectedAccess, MappedFile, MappingError, MappingRules};
use debar_scan::{
    Completion, FinishedObject, LayerId, Limit, ObjectBytes, ObjectObserver, OmittedContent,
    ScanFailure, ScanReport, ScanSettings, UnprovedExtraContent, Verdict,
    scan_for_a_comparison_report,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const REPORT_SCHEMA_VERSION: u32 = 1;
const SCANNER_NAME: &str = "Debar";
const HASHED_CHUNK_LENGTH: usize = 128 * 1024;

#[derive(Debug)]
pub enum ComparisonReportError {
    Mapping(MappingError),
    Image(ImageError),
    NoSignature,
    Scan(ScanFailure),
    KindNotDescribed(ObjectKind),
    Input(InputError),
    Report(FilesystemError),
    Object(FilesystemError),
    ObjectName(InvalidFileName),
}

impl fmt::Display for ComparisonReportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mapping(error) => write!(formatter, "cannot map the image: {error}"),
            Self::Image(error) => write!(formatter, "cannot use the image: {error}"),
            Self::NoSignature => write!(
                formatter,
                "cannot use the image: {}",
                ReadyImageError::NoSignature
            ),
            Self::Scan(error) => write!(formatter, "the scan could not finish: {error}"),
            Self::KindNotDescribed(kind) => {
                write!(formatter, "the image does not describe the kind {kind:?}")
            }
            Self::Input(error) => write!(formatter, "{error}"),
            Self::Report(error) => write!(formatter, "cannot write the report: {error}"),
            Self::Object(error) => write!(formatter, "cannot write an object: {error}"),
            Self::ObjectName(error) => write!(formatter, "cannot name an object: {error}"),
        }
    }
}

impl std::error::Error for ComparisonReportError {}

pub fn write_comparison_report(
    image_path: &Path,
    input: &Path,
    report: &Path,
    objects: Option<&Path>,
    settings: &ScanSettings<'_>,
    unproved_extra_content: UnprovedExtraContent,
    mapping_rules: &MappingRules<'_>,
) -> Result<(), ComparisonReportError> {
    let mapped =
        MappedFile::open(image_path, mapping_rules).map_err(ComparisonReportError::Mapping)?;
    let image = ready_image(&mapped).map_err(|error| match error {
        ReadyImageError::Mapping(error) => ComparisonReportError::Mapping(error),
        ReadyImageError::Image(error) => ComparisonReportError::Image(error),
        ReadyImageError::NoSignature => ComparisonReportError::NoSignature,
    })?;
    let file = ScannedFile::open(input, settings.read_allowance())
        .map_err(ComparisonReportError::Input)?;
    let mut records = ObjectRecords {
        objects: Vec::new(),
        views: Vec::new(),
        objects_directory: objects,
    };
    let scanned = scan_for_a_comparison_report(
        &image,
        &file,
        settings,
        unproved_extra_content,
        &mut records,
    );
    if let Completion::Incomplete(failure) = scanned.completion {
        return Err(ComparisonReportError::Scan(failure));
    }
    let lines = report_lines(&image, records, &scanned)?;
    write_file_atomically(report, lines.as_bytes()).map_err(ComparisonReportError::Report)
}

#[derive(Debug)]
pub enum ReadyImageError {
    Mapping(MappingError),
    Image(ImageError),
    NoSignature,
}

impl fmt::Display for ReadyImageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mapping(error) => write!(formatter, "{error}"),
            Self::Image(error) => write!(formatter, "{error}"),
            Self::NoSignature => formatter.write_str(
                "it holds no signature, so every file would scan clean; compile a folder that holds one",
            ),
        }
    }
}

impl std::error::Error for ReadyImageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Mapping(error) => Some(error),
            Self::Image(error) => Some(error),
            Self::NoSignature => None,
        }
    }
}

pub fn ready_image(mapped: &MappedFile) -> Result<Image<'_>, ReadyImageError> {
    mapped
        .advise(0..mapped.bytes().len(), ExpectedAccess::Random)
        .map_err(ReadyImageError::Mapping)?;
    let image = Image::open(mapped.bytes()).map_err(ReadyImageError::Image)?;
    if image.holds_a_signature().map_err(ReadyImageError::Image)? {
        Ok(image)
    } else {
        Err(ReadyImageError::NoSignature)
    }
}

struct ObjectRecord {
    layer: LayerId,
    parent: Option<LayerId>,
    depth: u32,
    kind: Option<ObjectKind>,
    size: u64,
    sha256: Result<String, ComparisonReportError>,
}

impl ObjectRecord {
    fn is_reached(&self) -> bool {
        is_reached(self.parent, self.kind)
    }
}

fn is_reached(parent: Option<LayerId>, kind: Option<ObjectKind>) -> bool {
    let is_raw_data_of_its_parent = kind == Some(ObjectKind::Untyped);
    parent.is_none() || kind.is_some() && !is_raw_data_of_its_parent
}

struct PlaceInTheReport {
    parent: Option<LayerId>,
    depth: u32,
}

struct ObjectRecords<'a> {
    objects: Vec<ObjectRecord>,
    views: Vec<(LayerId, LayerId)>,
    objects_directory: Option<&'a Path>,
}

impl ObjectRecords<'_> {
    fn in_the_order_of_their_layers(mut self) -> Self {
        self.objects.sort_by_key(|record| record.layer);
        self
    }

    fn record_of(&self, layer: LayerId) -> Option<&ObjectRecord> {
        let at = self
            .objects
            .binary_search_by_key(&layer, |record| record.layer)
            .ok()?;
        self.objects.get(at)
    }

    fn nearest_reached(&self, layer: LayerId) -> Option<LayerId> {
        let mut looking_at = Some(self.object_holding(layer));
        while let Some(layer) = looking_at {
            let record = self.record_of(layer)?;
            if record.is_reached() {
                return Some(layer);
            }
            looking_at = record.parent;
        }
        None
    }

    fn place_in_the_report(&self, record: &ObjectRecord) -> PlaceInTheReport {
        let mut place = PlaceInTheReport {
            parent: record.parent,
            depth: record.depth,
        };
        while let Some(left_out) = place
            .parent
            .and_then(|parent| self.record_of(parent))
            .filter(|parent| !parent.is_reached())
        {
            place.parent = left_out.parent;
            place.depth = place.depth.saturating_sub(1);
        }
        place
    }

    fn object_holding(&self, layer: LayerId) -> LayerId {
        let mut holding = layer;
        while let Some((_, of)) = self.views.iter().find(|(view, _)| *view == holding) {
            holding = *of;
        }
        holding
    }
}

impl ObjectObserver for ObjectRecords<'_> {
    fn view_pushed(&mut self, view: LayerId, of: LayerId) {
        self.views.push((view, of));
    }

    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        if object.only_examined_before_trust {
            return;
        }
        let sha256 = match self.objects_directory {
            Some(directory) if is_reached(object.parent, object.kind) => {
                write_object_named_by_sha256(object.bytes, directory)
            }
            _ => sha256_of(object.bytes, |_| Ok(())),
        };
        self.objects.push(ObjectRecord {
            layer: object.layer,
            parent: object.parent.map(|parent| self.object_holding(parent)),
            depth: object.depth,
            kind: object.kind,
            size: object.bytes.length(),
            sha256,
        });
    }
}

fn write_object_named_by_sha256(
    bytes: &dyn ObjectBytes,
    directory: &Path,
) -> Result<String, ComparisonReportError> {
    let mut file =
        FileNamedWhenWritten::create_in(directory).map_err(ComparisonReportError::Object)?;
    let sha256 = sha256_of(bytes, |chunk| {
        file.append(chunk).map_err(ComparisonReportError::Object)
    })?;
    let name = PlainFileName::new(&sha256).map_err(ComparisonReportError::ObjectName)?;
    file.name(&name).map_err(ComparisonReportError::Object)?;
    Ok(sha256)
}

fn sha256_of(
    bytes: &dyn ObjectBytes,
    mut also_given: impl FnMut(&[u8]) -> Result<(), ComparisonReportError>,
) -> Result<String, ComparisonReportError> {
    let mut digest = Sha256::new();
    let mut chunk = vec![0u8; HASHED_CHUNK_LENGTH];
    let mut offset = 0u64;
    while offset < bytes.length() {
        let wanted = bytes
            .length()
            .saturating_sub(offset)
            .min(u64::try_from(HASHED_CHUNK_LENGTH).unwrap_or(u64::MAX));
        let filled = chunk
            .get_mut(..usize::try_from(wanted).unwrap_or(HASHED_CHUNK_LENGTH))
            .unwrap_or_default();
        bytes
            .read_again_at(offset, filled)
            .map_err(ComparisonReportError::Input)?;
        digest.update(&*filled);
        also_given(filled)?;
        offset = offset.saturating_add(wanted);
    }
    Ok(lowercase_hex(&digest.finalize()))
}

fn report_lines(
    image: &Image<'_>,
    records: ObjectRecords,
    scanned: &ScanReport,
) -> Result<String, ComparisonReportError> {
    let records = records.in_the_order_of_their_layers();
    let attributed: Vec<Option<LayerId>> = scanned
        .reported
        .iter()
        .map(|reported| records.nearest_reached(reported.object))
        .collect();
    let reached: Vec<PlaceInTheReport> = records
        .objects
        .iter()
        .filter(|record| record.is_reached())
        .map(|record| records.place_in_the_report(record))
        .collect();
    let mut lines = String::new();
    let listed = records.objects.into_iter().filter(ObjectRecord::is_reached);
    for (record, place) in listed.zip(reached) {
        let detections: Vec<&str> = scanned
            .reported
            .iter()
            .zip(&attributed)
            .filter(|(_, object)| **object == Some(record.layer))
            .map(|(reported, _)| reported.name.as_str())
            .collect();
        let type_name = record
            .kind
            .map(|kind| format_name(image, kind))
            .transpose()?;
        let mut line = json!({
            "schema": REPORT_SCHEMA_VERSION,
            "id": record.layer.0,
            "parent": place.parent.map(|parent| parent.0),
            "depth": place.depth,
            "type": type_name,
            "size": record.size,
            "sha256": record.sha256?,
            "detections": detections,
        });
        if record.parent.is_none()
            && let Some(fields) = line.as_object_mut()
        {
            fields.insert("verdict".to_owned(), verdict_name(scanned.verdict).into());
            fields.insert("limits".to_owned(), limits_reached(scanned).into());
            fields.insert(
                "scanner".to_owned(),
                scanner(image).map_err(ComparisonReportError::Image)?,
            );
        }
        lines.push_str(&line.to_string());
        lines.push('\n');
    }
    Ok(lines)
}

fn limits_reached(scanned: &ScanReport) -> Vec<&'static str> {
    let mut names: Vec<&'static str> = Vec::new();
    let of_the_reference = scanned.limits.iter().filter(|reached| {
        reached.limit != Limit::LargestScan || reached.omitted == OmittedContent::Required
    });
    for reached in of_the_reference {
        let name = limit_name(reached.limit);
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

pub(crate) const fn limit_name(limit: Limit) -> &'static str {
    match limit {
        Limit::ScanTime => "scan-time",
        Limit::LargestFile => "file-size",
        Limit::LargestScan => "scan-size",
        Limit::MostFiles => "files",
        Limit::DeepestLevel => "recursion",
        Limit::LargestVbaModule => "vba-module-size",
        Limit::MostDecodedScriptBytes => "decoded-script-size",
        Limit::LargestNormalisedPage => "normalised-page-size",
        Limit::LargestPageWithoutTags => "page-without-tags-size",
        Limit::LargestNormalisedText => "normalised-text-size",
        Limit::MostProducedBytesHeld => "held-bytes",
        Limit::SignatureTrustMemory => "signature-trust-memory",
        Limit::RegeneratedReadingMemory => "regenerated-reading-memory",
        Limit::SpillSpace => "spill-space",
        Limit::LargestDecoderHistory => "decoder",
        Limit::LargestSolidBlocks => "solid-blocks-kept",
        Limit::LargestDecodedFolder => "decoded-folder-size",
        Limit::UndecodedCompression => "undecoded-compression",
        Limit::NotBuilt => "not-built",
        Limit::DamagedStructure => "damaged-structure",
        Limit::MissingVolume => "missing-volume",
        Limit::AlternateDataStream => "alternate-data-stream",
        Limit::ServiceData => "service-data",
        Limit::Encrypted | Limit::EncryptedExtraContent => "encrypted",
        Limit::ExtraSize => "extra-size",
        Limit::ExtraFiles => "extra-files",
        Limit::AddedScanTime => "added-scan-time",
        Limit::ExtraContentFailed => "extra-content-failed",
        Limit::ExtraDepth => "extra-depth",
        Limit::SectionHashBytesPerObjectByte => "section-hash-bytes-per-object-byte",
        Limit::LargestHashedSection => "largest-hashed-section",
        Limit::IconGroupEntries => "icon-group-entries",
        Limit::ExecutableImports => "executable-imports",
        Limit::RtfObjectDataDepth => "rtf-object-data-depth",
        Limit::EmailLineFolds => "email-line-folds",
        Limit::EmailHeaderBytes => "email-header-bytes",
        Limit::EmailHeaders => "email-headers",
        Limit::EmailMimeArguments => "email-mime-arguments",
        Limit::EmailMimeParts => "email-mime-parts",
        Limit::LargestRegularExpressionObject => "regular-expression-object-size",
        Limit::RegularExpressionSteps => "regular-expression-steps",
        Limit::RegularExpressionChoices => "regular-expression-choices",
        Limit::RegularExpressionStack => "regular-expression-stack",
        Limit::WaitingCandidates => "waiting-candidates",
        Limit::HeldTypeFinds => "type-finds",
        Limit::ResultsMemory => "results",
        Limit::TypeFindsLeftOut => "type-finds-left-out",
        Limit::ProgramWork => "program-work",
        Limit::ProgramTime => "program-time",
        Limit::ProgramState => "program-state",
        Limit::ProgramBuffers => "program-buffers",
        Limit::PictureMemory => "picture",
        Limit::ScriptMemory => "script",
        Limit::LargestEmbeddedExecutable => "embedded-executable-size",
    }
}

pub(crate) fn verdict_name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::NothingFound | Verdict::NotWhollyScanned => "nothing_found",
        Verdict::Trusted => "trusted",
        Verdict::StrongIndicator => "strong_indicator",
        Verdict::PotentiallyUnwanted => "potentially_unwanted",
    }
}

fn format_name(image: &Image<'_>, kind: ObjectKind) -> Result<String, ComparisonReportError> {
    image
        .object_kinds()
        .map_err(ComparisonReportError::Image)?
        .and_then(|kinds| kinds.describe(kind).ok().flatten())
        .and_then(|description| description.format_name().ok())
        .map(str::to_owned)
        .ok_or(ComparisonReportError::KindNotDescribed(kind))
}

fn scanner(image: &Image<'_>) -> Result<Value, ImageError> {
    let mut databases = image.databases()?;
    databases.sort_by(|left, right| left.name.cmp(&right.name));
    let databases: Vec<Value> = databases
        .iter()
        .map(|database| json!({ "name": database.name, "version": database.version }))
        .collect();
    Ok(json!({
        "name": SCANNER_NAME,
        "version": env!("CARGO_PKG_VERSION"),
        "databases": databases,
    }))
}

pub(crate) fn lowercase_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        use std::fmt::Write as _;
        let _ = write!(text, "{byte:02x}");
        text
    })
}
