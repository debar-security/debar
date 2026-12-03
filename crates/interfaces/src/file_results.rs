use std::fmt::Write as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use debar_image::Image;
use debar_platform::input::{InputError, ScannedFile};
use debar_platform::threads::{ThreadsError, each_as_it_finishes};
use debar_platform::walk::{WalkFailure, walk};
use debar_scan::{Completion, Limit, ScanFailure, ScanReport, Unobserved, Verdict, scan};
use serde_json::{Map, Value, json};

use crate::comparison_report::{limit_name, lowercase_hex};
use crate::effective_settings::EffectiveSettings;
use crate::settings_table::{SettingId, settings_table};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    Clean,
    Incomplete,
    Detected,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotScanned {
    pub limit: &'static str,
    pub setting: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileErrorKind {
    Unopenable,
    UnreadableDirectory,
    DeeperThanWalkDepth,
    Unreadable,
    ChangedWhileScanned,
    ScanFailed,
}

impl FileErrorKind {
    const fn name(self) -> &'static str {
        match self {
            Self::Unopenable => "unopenable",
            Self::UnreadableDirectory => "unreadable-directory",
            Self::DeeperThanWalkDepth => "deeper-than-walk-depth",
            Self::Unreadable => "unreadable",
            Self::ChangedWhileScanned => "changed-while-scanned",
            Self::ScanFailed => "scan-failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileResult {
    Scanned {
        path: PathBuf,
        outcome: Outcome,
        detections: Vec<String>,
        not_scanned: Vec<NotScanned>,
    },
    Unscanned {
        path: PathBuf,
        kind: FileErrorKind,
        message: String,
        retryable: bool,
        detections: Vec<String>,
    },
}

impl FileResult {
    #[must_use]
    pub const fn outcome(&self) -> Outcome {
        match self {
            Self::Scanned { outcome, .. } => *outcome,
            Self::Unscanned { .. } => Outcome::Error,
        }
    }
}

pub fn scan_paths(
    image: &Image<'_>,
    paths: Vec<PathBuf>,
    effective: &EffectiveSettings,
    mut finished: impl FnMut(&FileResult) -> bool,
) -> Result<(), ThreadsError> {
    let settings = effective.scan_settings();
    let stopped = AtomicBool::new(false);
    each_as_it_finishes(
        walk(paths, effective.walk_depth()),
        effective.scans_at_once(),
        |walked| {
            if stopped.load(Ordering::Relaxed) {
                return None;
            }
            Some(match walked {
                Ok(opened) => {
                    let path = opened.path().to_path_buf();
                    match ScannedFile::from_walk(opened, settings.read_allowance()) {
                        Ok(file) => result_of(path, scan(image, &file, &settings, &mut Unobserved)),
                        Err(error) => unscanned_by_input(path, &error, Vec::new()),
                    }
                }
                Err(unwalked) => unwalked_result(unwalked.path, &unwalked.failure),
            })
        },
        |result| {
            if let Some(result) = result
                && !finished(&result)
            {
                stopped.store(true, Ordering::Relaxed);
            }
        },
    )
}

fn result_of(path: PathBuf, report: ScanReport) -> FileResult {
    let detections: Vec<String> = report
        .reported
        .into_iter()
        .map(|reported| reported.name)
        .collect();
    let mut not_scanned: Vec<NotScanned> = Vec::new();
    let mut add = |limit: &'static str, setting: Option<String>| {
        let finding = NotScanned { limit, setting };
        if !not_scanned.contains(&finding) {
            not_scanned.push(finding);
        }
    };
    for reached in &report.limits {
        add(limit_name(reached.limit), setting_bounding(reached.limit));
    }
    if let Completion::Incomplete(failure) = report.completion {
        match bound_that_ended(&failure) {
            Some((limit, setting)) => add(limit, Some(setting_name(setting))),
            None => {
                return match failure {
                    ScanFailure::Input(error) => unscanned_by_input(path, &error, detections),
                    failure => FileResult::Unscanned {
                        path,
                        kind: FileErrorKind::ScanFailed,
                        message: failure.to_string(),
                        retryable: false,
                        detections,
                    },
                };
            }
        }
    }
    let outcome = match report.verdict {
        Verdict::StrongIndicator | Verdict::PotentiallyUnwanted => Outcome::Detected,
        Verdict::NotWhollyScanned => Outcome::Incomplete,
        Verdict::NothingFound | Verdict::Trusted => Outcome::Clean,
    };
    FileResult::Scanned {
        path,
        outcome,
        detections,
        not_scanned,
    }
}

fn bound_that_ended(failure: &ScanFailure) -> Option<(&'static str, SettingId)> {
    match failure {
        ScanFailure::Input(InputError::AllowanceSpent { .. }) => {
            Some(("reads-per-scanned-byte", SettingId::ReadsPerScannedByte))
        }
        ScanFailure::Input(InputError::WorkSpent) => Some(("scan-time", SettingId::ScanTime)),
        ScanFailure::ModuleOutputsBeyondBound { .. } => {
            Some(("module-outputs", SettingId::ModuleOutputs))
        }
        ScanFailure::Input(_)
        | ScanFailure::Image(_)
        | ScanFailure::Patterns(_)
        | ScanFailure::Typing(_)
        | ScanFailure::KindNotDescribed(_)
        | ScanFailure::ContainerEntries(_)
        | ScanFailure::PartOutsideItsObject { .. }
        | ScanFailure::ProducedBeyondRoom { .. } => None,
    }
}

fn setting_bounding(limit: Limit) -> Option<String> {
    let id = match limit {
        Limit::ScanTime => SettingId::ScanTime,
        Limit::LargestFile => SettingId::FileSize,
        Limit::LargestScan => SettingId::ScanSize,
        Limit::MostFiles => SettingId::Files,
        Limit::DeepestLevel => SettingId::Depth,
        Limit::LargestVbaModule => SettingId::VbaModuleSize,
        Limit::MostDecodedScriptBytes => SettingId::DecodedScriptSize,
        Limit::MostProducedBytesHeld => SettingId::ProducedBytes,
        Limit::SectionHashBytesPerObjectByte => SettingId::SectionHashBytesPerObjectByte,
        Limit::LargestHashedSection
        | Limit::EmailLineFolds
        | Limit::EmailHeaderBytes
        | Limit::EmailHeaders
        | Limit::EmailMimeArguments
        | Limit::EmailMimeParts => return None,
    };
    Some(setting_name(id))
}

fn setting_name(id: SettingId) -> String {
    settings_table()
        .iter()
        .find(|setting| setting.id == id)
        .map_or_else(String::new, crate::settings_table::Setting::name)
}

fn unscanned_by_input(path: PathBuf, error: &InputError, detections: Vec<String>) -> FileResult {
    let kind = match error {
        InputError::Unopenable { .. } | InputError::Directory { .. } => FileErrorKind::Unopenable,
        InputError::ChangedWhileScanned { .. } => FileErrorKind::ChangedWhileScanned,
        InputError::Unreadable { .. }
        | InputError::StreamTooLarge { .. }
        | InputError::BeyondTheEnd { .. }
        | InputError::AllowanceSpent { .. }
        | InputError::WorkSpent => FileErrorKind::Unreadable,
    };
    FileResult::Unscanned {
        path,
        kind,
        message: error.to_string(),
        retryable: false,
        detections,
    }
}

fn unwalked_result(path: PathBuf, failure: &WalkFailure) -> FileResult {
    let (kind, message) = match failure {
        WalkFailure::Unopenable(_) => (FileErrorKind::Unopenable, failure.to_string()),
        WalkFailure::UnreadableDirectory(_) => {
            (FileErrorKind::UnreadableDirectory, failure.to_string())
        }
        WalkFailure::DeeperThanAllowed { .. } => (
            FileErrorKind::DeeperThanWalkDepth,
            format!("{failure}; walk.depth bounds how deep a walk goes"),
        ),
    };
    FileResult::Unscanned {
        path,
        kind,
        message,
        retryable: false,
        detections: Vec::new(),
    }
}

pub struct Provenance {
    pub image: String,
    pub settings: String,
}

#[must_use]
pub fn json_line(result: &FileResult, provenance: &Provenance) -> String {
    let mut record = Map::new();
    let path = match result {
        FileResult::Scanned { path, .. } | FileResult::Unscanned { path, .. } => path,
    };
    record.insert("path".to_owned(), json!(path.to_string_lossy()));
    if path.to_str().is_none() {
        record.insert(
            "path_bytes".to_owned(),
            json!(lowercase_hex(path.as_os_str().as_bytes())),
        );
    }
    match result {
        FileResult::Scanned {
            outcome,
            detections,
            not_scanned,
            ..
        } => {
            record.insert("verdict".to_owned(), json!(verdict_word(*outcome)));
            record.insert("detections".to_owned(), detection_records(detections));
            let findings: Vec<Value> = not_scanned
                .iter()
                .map(|finding| {
                    let mut entry = Map::new();
                    entry.insert("kind".to_owned(), json!("not-scanned"));
                    entry.insert("limit".to_owned(), json!(finding.limit));
                    if let Some(setting) = &finding.setting {
                        entry.insert("setting".to_owned(), json!(setting));
                    }
                    Value::Object(entry)
                })
                .collect();
            record.insert("findings".to_owned(), Value::Array(findings));
        }
        FileResult::Unscanned {
            kind,
            message,
            retryable,
            detections,
            ..
        } => {
            record.insert(
                "error".to_owned(),
                json!({ "kind": kind.name(), "message": message, "retryable": retryable }),
            );
            record.insert("detections".to_owned(), detection_records(detections));
        }
    }
    record.insert("image".to_owned(), json!(provenance.image));
    record.insert("settings".to_owned(), json!(provenance.settings));
    Value::Object(record)
        .to_string()
        .chars()
        .fold(String::new(), |mut line, character| {
            if is_unsafe_for_a_terminal(character) {
                let mut units = [0_u16; 2];
                for unit in character.encode_utf16(&mut units) {
                    let _ = write!(line, "\\u{unit:04x}");
                }
            } else {
                line.push(character);
            }
            line
        })
}

#[must_use]
pub fn text_line(result: &FileResult) -> String {
    match result {
        FileResult::Scanned {
            path,
            outcome,
            detections,
            not_scanned,
        } => {
            let mut line = format!("{}: {}", text_of_path(path), verdict_word(*outcome));
            if !detections.is_empty() {
                let _ = write!(line, " {}", escaped_for_text(&detections.join(", ")));
            }
            if !not_scanned.is_empty() {
                let parts: Vec<&str> = not_scanned
                    .iter()
                    .map(|finding| finding.setting.as_deref().unwrap_or(finding.limit))
                    .collect();
                let _ = write!(line, " (not scanned: {})", parts.join(", "));
            }
            line
        }
        FileResult::Unscanned { path, message, .. } => {
            format!(
                "{}: error: {}",
                text_of_path(path),
                escaped_for_text(message)
            )
        }
    }
}

const fn verdict_word(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Clean => "clean",
        Outcome::Incomplete => "incomplete",
        Outcome::Detected => "detected",
        Outcome::Error => "error",
    }
}

fn detection_records(detections: &[String]) -> Value {
    Value::Array(
        detections
            .iter()
            .map(|name| json!({ "name": name }))
            .collect(),
    )
}

fn is_unsafe_for_a_terminal(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

fn escaped_for_text(text: &str) -> String {
    text.chars().fold(String::new(), |mut escaped, character| {
        if character == '\\' {
            escaped.push_str("\\\\");
        } else if is_unsafe_for_a_terminal(character) {
            let _ = write!(escaped, "\\u{{{:x}}}", u32::from(character));
        } else {
            escaped.push(character);
        }
        escaped
    })
}

fn text_of_path(path: &Path) -> String {
    path.as_os_str()
        .as_bytes()
        .utf8_chunks()
        .fold(String::new(), |mut text, chunk| {
            text.push_str(&escaped_for_text(chunk.valid()));
            for byte in chunk.invalid() {
                let _ = write!(text, "\\x{byte:02x}");
            }
            text
        })
}

#[must_use]
pub fn image_digest(image: &Image<'_>) -> String {
    lowercase_hex(image.digest())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_json_line_escapes_every_character_a_terminal_acts_on() {
        let result = FileResult::Scanned {
            path: PathBuf::from("a\nb\u{1b}[31m\u{202e}\u{9b}\u{7f}c"),
            outcome: Outcome::Clean,
            detections: Vec::new(),
            not_scanned: Vec::new(),
        };
        let provenance = Provenance {
            image: String::new(),
            settings: String::new(),
        };
        let line = json_line(&result, &provenance);
        assert!(
            line.chars()
                .all(|character| !is_unsafe_for_a_terminal(character)),
            "{line}"
        );
        let parsed: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["path"], "a\nb\u{1b}[31m\u{202e}\u{9b}\u{7f}c");
    }

    #[test]
    fn a_text_line_escapes_controls_backslashes_and_bytes_that_are_not_text() {
        use std::ffi::OsStr;
        let path = PathBuf::from(OsStr::from_bytes(b"a\\b\n\xff"));
        assert_eq!(text_of_path(&path), "a\\\\b\\u{a}\\xff");
    }
}
