use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use debar_matching::UnwantedCategories;
use debar_platform::command_line::environment_variables;
use debar_platform::terminal::terminal_safe;
use debar_platform::threads::ThreadCount;
use debar_scan::{
    CertificateTrust, DeepestLevel, Facts, Limits, Matching, NotScannedRecords, ObjectSteps,
    PictureHashes, ScanSettings, ScanTime, SignaturePrograms, SpillOfTheProcess,
    UnprovedExtraContent, UnsignedPrograms, ValidityMoment,
};

use crate::command_output::{ended_with_results, say};
use crate::comparison_report::write_comparison_report;
use crate::effective_settings::{
    EffectiveSettings, GivenSettings, refusal_of_a_setting_no_longer_taken,
};
use crate::matched_content_lines::matched_content_lines;
use crate::scan_measurement::measure_scan;
use crate::setting_values::{Kind, Value};

const DEFAULT_RECURSION_LEVELS: u32 = 17;
const MOST_RECURSION_LEVELS: u32 = 100;

const USAGE: &str = "usage: debar comparison-report --image IMAGE [--objects DIRECTORY] [--certificate-validity-time MOMENT] [--every-match] [--heuristic-precedence] [LIMIT] [SCAN OPTION]... [UNWANTED] INPUT REPORT\n\
  Scans INPUT as one top-level object with the compiled IMAGE and writes REPORT in the\n\
  comparison harness's report schema, version 1. It is for comparison runs, not for users.\n\
  --objects writes the content of every object in REPORT into DIRECTORY, which must exist, as\n\
  a file named by the object's SHA-256.\n\
  --certificate-validity-time judges a Windows executable's signer at MOMENT, written as\n\
  matching.certificate-validity-time takes it, instead of at the time of the scan.\n\
  The scan stops at its first strong detection unless --every-match is given.\n\
  --heuristic-precedence records a potentially unwanted detection as a strong one.\n\
  UNWANTED is --potentially-unwanted, which also reports potentially unwanted signatures,\n\
  optionally followed by --unwanted-category-containing TEXT or\n\
  --unwanted-category-not-containing TEXT to keep only those whose category does or does not\n\
  contain TEXT. LIMIT is --largest-regular-expression-object BYTES: regular expressions are\n\
  not matched in an object larger than BYTES (default 104857600; 0 matches them in any object).\n\
  SCAN OPTION is --raw-only, which types each object and matches it once against the\n\
  signatures for any kind, with no other pass, no object found inside it and no limit alert,\n\
  or a limit, in place of its default. No option changes three defaults, those of the scanner\n\
  the signatures were written for: a web page over 40 MiB is not matched, one over 8 MiB is\n\
  not matched without its tags, and text over 20 MiB is not normalised. The limits are\n\
  --max-scan-time MILLISECONDS (default 300000, counted as work done, never on a\n\
  clock), --max-files COUNT, --max-scan-size BYTES, --max-file-size BYTES,\n\
  --max-decoded-script-size BYTES (the bytes decoding may add to one script of a web page,\n\
  default 16777216) (0 switches each off),\n\
  --max-recursion LEVELS (0 is the default of 17, at most 100), --max-embeddedpe BYTES (the\n\
  most bytes from an executable found inside another file to its end, default 41943040, 0\n\
  for any), --max-iconspe COUNT (the icon\n\
  group entries measured for icon signatures, default 100, 0 measures the first), or\n\
  --alert-exceeds-max, which\n\
  reports the first limit reached as a potentially unwanted detection, or\n\
  --unproved-extra-content, which also scans extra content no comparison has proved yet, such\n\
  as a RAR comment the reference drops; no scan setting does.\n\
       debar measure-scan --image IMAGE [--threads COUNT] [--every-match]\n\
         [--memory.container-reading=SIZE] PATH...\n\
  Scans every regular file under each PATH as a top-level object, COUNT files at once (default\n\
  1), each to its first strong detection unless --every-match is given, and prints how many bytes were scanned, how many were read and read again, how fast, how\n\
  much of the scan work limit's work they took under the default limits and the\n\
  memory.container-reading given, a size as debar settings takes it, and the verdict and detections of every file\n\
  with any, as JSON. It is for measuring throughput, not for users.\n\
  comparison-report and measure-scan take image.copy-directory, image.largest-copied and\n\
  image.map-overlay-in-place from the environment, as debar settings does.\n\
       debar matched-content --image IMAGE [--SETTING=VALUE]... INPUT\n\
  Scans INPUT for every detection, gathering facts, under the default limits, and prints as one\n\
  JSON line each everything a signature sees, in order: each object and view handed to matching\n\
  (with every run of bytes matching read and its SHA-256), the digests hash signatures were\n\
  tested with, container entry, fact, signature match and limit reached, each with its depth, the kinds holding it and its kind; then\n\
  the verdict, reported names and limits, and how the scan ended. Each SETTING is written as\n\
  debar settings takes it: memory.produced-bytes, the most produced bytes the scan holds at\n\
  once, a size such as 0B or 16MiB, or unbounded (default 16MiB); memory.read-ahead, the most\n\
  bytes of pages opened from the spill the scan keeps open, from 4MiB to 1GiB (default 4MiB);\n\
  memory.decoder, the most\n\
  history the MSZIP CAB folders being decoded hold together at every depth, and that each\n\
  PPMd or BCJ2 7z folder or xz block with more than one filter holds on its own, a size such\n\
  as 1MiB (default as debar settings prints it); limits.scan-work, the work one scan may do, a duration such as 1ms\n\
  or 2s (0ms allows no work; unbounded switches the limit off; default 300000ms);\n\
  limits.depth, a level such as 0; limits.reads-per-scanned-byte, a count such as 4;\n\
  limits.decoded-solid-archive-size, the most decoded bytes the solid blocks a scan keeps at once hold\n\
  together, a size such as 1MiB, or unbounded (default 2GiB); limits.objects, the most objects\n\
  one scan covers, a count such as 2; image.copy-directory,\n\
  image.largest-copied and image.map-overlay-in-place, as debar settings describes\n\
  them, which the environment may also give. It is for checking that what is held never changes what a signature sees,\n\
  and what a scan reports at a limit, not for users.";

enum Unwanted {
    Off,
    Every,
    Containing(String),
    NotContaining(String),
}

impl Unwanted {
    fn settings(
        &self,
        matching: Matching,
        heuristic_precedence: bool,
        largest_object_for_regular_expressions: Option<u64>,
        scan_limits: &ScanLimits,
        validity_moment: ValidityMoment,
    ) -> ScanSettings<'_> {
        let (potentially_unwanted, unwanted_categories) = match self {
            Self::Off => (false, UnwantedCategories::Every),
            Self::Every => (true, UnwantedCategories::Every),
            Self::Containing(text) => (true, UnwantedCategories::Containing(text)),
            Self::NotContaining(text) => (true, UnwantedCategories::NotContaining(text)),
        };
        ScanSettings {
            matching,
            heuristic_precedence,
            potentially_unwanted,
            unwanted_categories,
            largest_object_for_regular_expressions,
            limits: scan_limits.limits,
            alert_on_limits: scan_limits.alert_on_limits,
            spill: SpillOfTheProcess::default(),
            facts: Facts::NotGathered,
            not_scanned: NotScannedRecords::Dropped,
            object_steps: scan_limits.object_steps,
            validity_moment,
            certificate_trust: CertificateTrust::ByTrustingRules,
            programs: SignaturePrograms::default(),
            picture_hashes: PictureHashes::default(),
            unsigned_programs: UnsignedPrograms::default(),
        }
    }
}

const MEBIBYTE: u64 = 1024 * 1024;
const LARGEST_PAGE_THE_FORMATS_SCANNER_NORMALISES: u64 = 40 * MEBIBYTE;
const LARGEST_PAGE_THE_FORMATS_SCANNER_MATCHES_WITHOUT_TAGS: u64 = 8 * MEBIBYTE;
const LARGEST_OBJECT_THE_FORMATS_SCANNER_MATCHES_EXPRESSIONS_IN: u64 = 100 * MEBIBYTE;
const LARGEST_TEXT_THE_FORMATS_SCANNER_NORMALISES: u64 = 20 * MEBIBYTE;

#[derive(Clone, Copy)]
struct ScanLimits {
    limits: Limits,
    alert_on_limits: bool,
    object_steps: ObjectSteps,
    unproved_extra_content: UnprovedExtraContent,
}

impl ScanLimits {
    fn of_the_formats_scanner() -> Self {
        Self {
            limits: Limits {
                largest_page_normalised: Some(LARGEST_PAGE_THE_FORMATS_SCANNER_NORMALISES),
                largest_page_without_tags: Some(
                    LARGEST_PAGE_THE_FORMATS_SCANNER_MATCHES_WITHOUT_TAGS,
                ),
                largest_text_normalised: Some(LARGEST_TEXT_THE_FORMATS_SCANNER_NORMALISES),
                most_held_for_a_script: None,
                ..Limits::default()
            },
            alert_on_limits: false,
            object_steps: ObjectSteps::default(),
            unproved_extra_content: UnprovedExtraContent::default(),
        }
    }
}

enum Request {
    ComparisonReport {
        image: PathBuf,
        objects: Option<PathBuf>,
        validity_moment: ValidityMoment,
        matching: Matching,
        heuristic_precedence: bool,
        largest_object_for_regular_expressions: Option<u64>,
        scan_limits: Box<ScanLimits>,
        unwanted: Unwanted,
        input: PathBuf,
        report: PathBuf,
    },
    MeasureScan {
        image: PathBuf,
        threads: ThreadCount,
        matching: Matching,
        given_settings: Result<Vec<(String, String)>, String>,
        inputs: Vec<PathBuf>,
    },
    MatchedContent {
        image: PathBuf,
        given_settings: Result<Vec<(String, String)>, String>,
        input: PathBuf,
    },
}

pub fn run_measuring_tool(arguments: &[OsString]) -> ExitCode {
    let Some(request) = request_from(arguments) else {
        say(USAGE);
        return ExitCode::from(2);
    };
    let outcome = match request {
        Request::ComparisonReport {
            image,
            objects,
            validity_moment,
            matching,
            heuristic_precedence,
            largest_object_for_regular_expressions,
            scan_limits,
            unwanted,
            input,
            report,
        } => tool_settings(Vec::new()).and_then(|effective| {
            write_comparison_report(
                &image,
                &input,
                &report,
                objects.as_deref(),
                &unwanted.settings(
                    matching,
                    heuristic_precedence,
                    largest_object_for_regular_expressions,
                    &scan_limits,
                    validity_moment,
                ),
                scan_limits.unproved_extra_content,
                &effective.command_settings().mapping_rules(),
            )
            .map(|()| String::new())
            .map_err(|error| error.to_string())
        }),
        Request::MeasureScan {
            image,
            threads,
            matching,
            given_settings,
            inputs,
        } => given_settings
            .and_then(tool_settings)
            .and_then(|effective| {
                let limits = Limits {
                    most_regenerated_reading_memory: effective
                        .scan_settings()
                        .limits
                        .most_regenerated_reading_memory,
                    ..Limits::default()
                };
                measure_scan(
                    &image,
                    threads,
                    matching,
                    &limits,
                    &inputs,
                    &effective.command_settings().mapping_rules(),
                )
                .map(|measurement| format!("{measurement}\n"))
                .map_err(|error| error.to_string())
            }),
        Request::MatchedContent {
            image,
            given_settings,
            input,
        } => given_settings
            .and_then(tool_settings)
            .and_then(|effective| {
                matched_content_lines(
                    &image,
                    &input,
                    &effective.scan_settings().limits,
                    &effective.command_settings().mapping_rules(),
                )
                .map_err(|error| error.to_string())
            }),
    };
    match outcome {
        Ok(results) => ended_with_results(&results, ExitCode::SUCCESS),
        Err(error) => {
            say(&format!("debar: {}", terminal_safe(&error)));
            ExitCode::FAILURE
        }
    }
}

fn request_from(arguments: &[OsString]) -> Option<Request> {
    match arguments {
        [command, flag, image, rest @ .., input, report]
            if command == "comparison-report" && flag == "--image" =>
        {
            let (objects, rest) = objects_from(rest);
            let (validity_moment, rest) = validity_moment_from(rest)?;
            let (matching, rest) = matching_from(rest);
            let (heuristic_precedence, rest) = heuristic_precedence_from(rest);
            let (largest_object_for_regular_expressions, rest) = regular_expression_limit(rest)?;
            let (scan_limits, rest) = scan_limits_from(rest)?;
            Some(Request::ComparisonReport {
                image: PathBuf::from(image),
                objects,
                validity_moment,
                matching,
                heuristic_precedence,
                largest_object_for_regular_expressions,
                scan_limits: Box::new(scan_limits),
                unwanted: unwanted_from(rest)?,
                input: PathBuf::from(input),
                report: PathBuf::from(report),
            })
        }
        [command, flag, image, rest @ ..] if command == "measure-scan" && flag == "--image" => {
            let (threads, rest) = threads_from(rest)?;
            let (matching, rest) = matching_from(rest);
            let is_a_setting = |given: &&OsString| {
                given
                    .to_str()
                    .is_some_and(|given| given.starts_with("--memory."))
            };
            let settings = rest.iter().take_while(is_a_setting).count();
            let (settings, inputs) = rest.split_at_checked(settings)?;
            let given_settings = settings_from(settings, &MEASURE_SCAN_SETTINGS)?;
            (!inputs.is_empty()).then(|| Request::MeasureScan {
                image: PathBuf::from(image),
                threads,
                matching,
                given_settings,
                inputs: inputs.iter().map(PathBuf::from).collect(),
            })
        }
        [command, flag, image, rest @ .., input]
            if command == "matched-content" && flag == "--image" =>
        {
            Some(Request::MatchedContent {
                image: PathBuf::from(image),
                given_settings: settings_from(rest, &MATCHED_CONTENT_SETTINGS)?,
                input: PathBuf::from(input),
            })
        }
        _ => None,
    }
}

const MATCHED_CONTENT_SETTINGS: [&str; 11] = [
    "image.copy-directory",
    "image.largest-copied",
    "image.map-overlay-in-place",
    "memory.produced-bytes",
    "memory.read-ahead",
    "memory.decoder",
    "limits.scan-work",
    "limits.depth",
    "limits.reads-per-scanned-byte",
    "limits.decoded-solid-archive-size",
    "limits.objects",
];

const MEASURE_SCAN_SETTINGS: [&str; 1] = ["memory.container-reading"];

fn settings_from(
    mut options: &[OsString],
    taken: &[&str],
) -> Option<Result<Vec<(String, String)>, String>> {
    let mut given = Vec::new();
    while let Some((option, rest)) = options.split_first() {
        let option = option.to_str()?;
        let setting = option.strip_prefix("--")?;
        match setting.split_once('=') {
            Some((name, value)) if taken.contains(&name) => {
                given.push((name.to_owned(), value.to_owned()));
            }
            None if taken.contains(&setting) => {
                return Some(Err(the_value_is_not_joined(
                    option,
                    rest.first().and_then(|next| next.to_str()),
                )));
            }
            Some((name, _)) => return refusal_of_a_setting_no_longer_taken(name).map(Err),
            None => return refusal_of_a_setting_no_longer_taken(setting).map(Err),
        }
        options = rest;
    }
    Some(Ok(given))
}

fn the_value_is_not_joined(option: &str, next: Option<&str>) -> String {
    let example = next
        .filter(|next| !next.starts_with("--"))
        .unwrap_or("VALUE");
    format!("{option} has no value; join the value to it with =, as in {option}={example}")
}

fn tool_settings(command_line: Vec<(String, String)>) -> Result<EffectiveSettings, String> {
    let given = GivenSettings {
        settings_file: None,
        environment: environment_variables(),
        command_line,
    };
    EffectiveSettings::from_given(&given).map_err(|error| error.to_string())
}

fn threads_from(options: &[OsString]) -> Option<(ThreadCount, &[OsString])> {
    match options {
        [flag, count, rest @ ..] if flag == "--threads" => {
            Some((ThreadCount::new(count.to_str()?.parse().ok()?)?, rest))
        }
        _ => Some((ThreadCount::ONE, options)),
    }
}

fn objects_from(options: &[OsString]) -> (Option<PathBuf>, &[OsString]) {
    match options {
        [flag, directory, rest @ ..] if flag == "--objects" => {
            (Some(PathBuf::from(directory)), rest)
        }
        _ => (None, options),
    }
}

fn validity_moment_from(options: &[OsString]) -> Option<(ValidityMoment, &[OsString])> {
    match options {
        [flag, moment, rest @ ..] if flag == "--certificate-validity-time" => {
            match Kind::Moment.parse(moment.to_str()?).ok()? {
                Value::Moment(moment) => Some((moment.for_the_scan(), rest)),
                Value::Amount(_)
                | Value::Count(_)
                | Value::Depth(_)
                | Value::Switch(_)
                | Value::OutputFormat(_)
                | Value::Threads(_)
                | Value::Path(_)
                | Value::Absent
                | Value::Versions(_)
                | Value::DatabaseNames(_)
                | Value::SpillSpace(_)
                | Value::WebAddresses(_)
                | Value::WebAddress(_)
                | Value::ExcludedPaths(_)
                | Value::MemoryBudget(_)
                | Value::OfAnotherSetting => None,
            }
        }
        _ => Some((ValidityMoment::ScanTime, options)),
    }
}

fn matching_from(options: &[OsString]) -> (Matching, &[OsString]) {
    match options {
        [flag, rest @ ..] if flag == "--every-match" => (Matching::EveryMatch, rest),
        _ => (Matching::FirstMatch, options),
    }
}

fn heuristic_precedence_from(options: &[OsString]) -> (bool, &[OsString]) {
    match options {
        [flag, rest @ ..] if flag == "--heuristic-precedence" => (true, rest),
        _ => (false, options),
    }
}

fn regular_expression_limit(options: &[OsString]) -> Option<(Option<u64>, &[OsString])> {
    match options {
        [flag, value, rest @ ..] if flag == "--largest-regular-expression-object" => {
            let bytes: u64 = value.to_str()?.parse().ok()?;
            Some(((bytes != 0).then_some(bytes), rest))
        }
        _ => Some((
            Some(LARGEST_OBJECT_THE_FORMATS_SCANNER_MATCHES_EXPRESSIONS_IN),
            options,
        )),
    }
}

fn scan_limits_from(mut options: &[OsString]) -> Option<(ScanLimits, &[OsString])> {
    let mut scan_limits = ScanLimits::of_the_formats_scanner();
    loop {
        match options {
            [flag, rest @ ..] if flag == "--alert-exceeds-max" => {
                scan_limits.alert_on_limits = true;
                options = rest;
            }
            [flag, rest @ ..] if flag == "--raw-only" => {
                scan_limits.object_steps = ObjectSteps::RawOnly;
                options = rest;
            }
            [flag, rest @ ..] if flag == "--unproved-extra-content" => {
                scan_limits.unproved_extra_content = UnprovedExtraContent::Scanned;
                options = rest;
            }
            [flag, value, rest @ ..] if flag.to_str()?.starts_with("--max-") => {
                let number: u64 = value.to_str()?.parse().ok()?;
                let limit = (number != 0).then_some(number);
                let limits = &mut scan_limits.limits;
                match flag.to_str()? {
                    "--max-scan-time" => {
                        limits.longest_scan = limit.map(ScanTime::from_milliseconds);
                    }
                    "--max-files" => limits.most_files = limit,
                    "--max-scan-size" => limits.largest_scan = limit,
                    "--max-file-size" => limits.largest_file = limit,
                    "--max-decoded-script-size" => limits.most_decoded_script_bytes = limit,
                    "--max-vba-module-size" => limits.largest_vba_module = limit,
                    "--max-iconspe" => limits.most_icon_group_entries = number.max(1),
                    "--max-embeddedpe" => limits.largest_embedded_executable = limit,
                    "--max-recursion" => {
                        let levels = match u32::try_from(number).ok()? {
                            0 => DEFAULT_RECURSION_LEVELS,
                            levels => levels.min(MOST_RECURSION_LEVELS),
                        };
                        limits.deepest_level = DeepestLevel::new(levels.saturating_sub(1))?;
                    }
                    _ => return None,
                }
                options = rest;
            }
            _ => return Some((scan_limits, options)),
        }
    }
}

fn unwanted_from(options: &[OsString]) -> Option<Unwanted> {
    let text = |value: &OsString| value.to_str().map(str::to_owned);
    match options {
        [] => Some(Unwanted::Off),
        [flag] if flag == "--potentially-unwanted" => Some(Unwanted::Every),
        [flag, filter, value] if flag == "--potentially-unwanted" => {
            if filter == "--unwanted-category-containing" {
                Some(Unwanted::Containing(text(value)?))
            } else if filter == "--unwanted-category-not-containing" {
                Some(Unwanted::NotContaining(text(value)?))
            } else {
                None
            }
        }
        _ => None,
    }
}
