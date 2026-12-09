#![forbid(unsafe_code)]

use std::cell::Cell;
use std::ffi::OsString;
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use debar::commands::{
    ScanEnd, check_image_as_a_scanner_would, matched_content_lines, measure_scan, scan_exit_code,
    terminal_safe, write_comparison_report,
};
use debar::{
    Continue, EffectiveSettings, FileResult, GivenSettings, Image, Listing, Outcome, OutputFormat,
    Provenance, Scanner, json_line, settings_listing, text_line,
};
use debar_matching::UnwantedCategories;
use debar_platform::command_line::{arguments, environment_variables};
use debar_platform::process::{
    Confinement, InheritedDescriptors, MissingFilter, ScannerReach,
    close_the_inherited_descriptors, confine_this_scanner, reading_that_holds_the_spill_or_copies,
};
use debar_platform::threads::ThreadCount;
use debar_scan::{
    DEFAULT_LARGEST_OBJECT_FOR_REGULAR_EXPRESSIONS, DeepestLevel, Facts, Limits, Matching,
    NotScannedRecords, ObjectSteps, ScanSettings, ScanTime, SpillOfTheProcess,
};
use debar_updater::{
    CompileConfinement, DatabaseRecord, Publication, SignedTime, UnaccountedImage, UpdateOutcome,
    update_from_folder,
};

const DEFAULT_RECURSION_LEVELS: u32 = 17;
const MOST_RECURSION_LEVELS: u32 = 100;

const SETTINGS_REFUSED: u8 = 4;
const SETTINGS_USAGE: &str = "usage: debar settings [--settings-file FILE] [--describe] [--help] [--SCOPE.SETTING=VALUE]...\n\
  Prints every setting's effective value and where it came from, as a settings file. A setting\n\
  is taken from the command line, then the DEBAR_SCOPE__SETTING environment variable, then the\n\
  settings file, then its default. --describe also prints what each setting does. --help prints\n\
  this text.";

const SCAN_USAGE: &str = "usage: debar scan [--image IMAGE] [--settings-file FILE] [--SCOPE.SETTING=VALUE]... [--] PATH...\n\
  Scans each file named, and each regular file under each directory named, with the compiled\n\
  IMAGE, or without --image the one at image.path that debar update publishes, and writes one result per file as that file finishes: as JSON Lines, or as text on a\n\
  terminal (output.format). A symbolic link is followed only when it is named. Settings are\n\
  given as debar settings takes them. A link or an entry that is not a file met inside a\n\
  directory gets a skipped record. Exits 1 when any file is detected; otherwise 3 when any file\n\
  could not be scanned; otherwise 2 when any is incomplete; otherwise 0. Exits 4 when the\n\
  options, the settings or the image are refused, or when this system cannot confine the scan\n\
  while confinement.required is on, and 5 when the results cannot be written. On Linux with\n\
  Landlock and seccomp, it closes the descriptors it inherited beyond the standard streams and,\n\
  once its image is mapped, starts no program, opens no socket and reaches no file but those\n\
  under the image's directory and the paths named, read only, and its own private directory in\n\
  spill.directory. Where the system offers less, it refuses to start unless confinement.required\n\
  is off.";

const UPDATE_USAGE: &str = "usage: debar update --from FOLDER [--replace-unaccounted-image] [--settings-file FILE]\n\
                    [--SCOPE.SETTING=VALUE]...\n\
  Takes the whole databases their publisher signed from FOLDER, which the publisher's mirroring\n\
  tool fills, verifies each before it is parsed, refuses one below its floor or a set older than\n\
  update.max-age, compiles them in a separate process bounded by update.compile-memory and\n\
  update.compile-time and confined to its folders, checks the new image as a scanner opens it,\n\
  and publishes it at image.path by one rename, as a new generation in update.directory. It\n\
  refuses to publish over an image at image.path that no generation in update.directory accounts\n\
  for, as one another update directory published, unless --replace-unaccounted-image is given.\n\
  Settings are given as debar settings takes them. Exits 0 when it publishes a new image or\n\
  finds nothing new, 1 when the update is refused or fails, leaving the current image as it\n\
  was, 2 when it published the new image but a step after the publishing rename failed (the\n\
  image is published; the warning says what may need attention), and 4 when the options or\n\
  settings are refused.";

const UPDATE_REFUSED: u8 = 1;
const UPDATE_PUBLISHED_WITH_WARNINGS: u8 = 2;
const FROM_OPTION: &str = "--from";
const REPLACE_UNACCOUNTED_IMAGE_OPTION: &str = "--replace-unaccounted-image";

const USAGE: &str = "usage: debar comparison-report --image IMAGE [--objects DIRECTORY] [--every-match] [--heuristic-precedence] [LIMIT] [SCAN OPTION]... [UNWANTED] INPUT REPORT\n\
  Scans INPUT as one top-level object with the compiled IMAGE and writes REPORT in the\n\
  comparison harness's report schema, version 1. It is for comparison runs, not for users.\n\
  --objects writes the content of every object in REPORT into DIRECTORY, which must exist, as\n\
  a file named by the object's SHA-256.\n\
  The scan stops at its first strong detection unless --every-match is given.\n\
  --heuristic-precedence records a potentially unwanted detection as a strong one.\n\
  UNWANTED is --potentially-unwanted, which also reports potentially unwanted signatures,\n\
  optionally followed by --unwanted-category-containing TEXT or\n\
  --unwanted-category-not-containing TEXT to keep only those whose category does or does not\n\
  contain TEXT. LIMIT is --largest-regular-expression-object BYTES: regular expressions are\n\
  not matched in an object larger than BYTES (default 104857600; 0 matches them in any object).\n\
  SCAN OPTION is --raw-only, which types each object and matches it once against the\n\
  signatures for any kind, with no other pass, no object found inside it and no limit alert,\n\
  or a limit: --max-scan-time MILLISECONDS (default 120000, counted as work done, never on a\n\
  clock), --max-files COUNT, --max-scan-size BYTES, --max-file-size BYTES,\n\
  --max-decoded-script-size BYTES (the bytes decoding may add to one script of a web page,\n\
  default 16777216) (0 switches each off),\n\
  --max-recursion LEVELS (0 is the default of 17, at most 100), --max-iconspe COUNT (the icon\n\
  group entries measured for icon signatures, default 100, 0 measures the first), or\n\
  --alert-exceeds-max, which\n\
  reports the first limit reached as a potentially unwanted detection.\n\
       debar measure-scan --image IMAGE [--threads COUNT] [--every-match] PATH...\n\
  Scans every regular file under each PATH as a top-level object, COUNT files at once (default\n\
  1), each to its first strong detection unless --every-match is given, and prints how many bytes were scanned, how many were read and read again, how fast, how\n\
  much of the scan time limit's work they took, and the verdict and detections of every file\n\
  with any, as JSON. It is for measuring throughput, not for users.\n\
  comparison-report and measure-scan take image.copy-directory and image.largest-copied from\n\
  the environment, as debar settings does.\n\
       debar matched-content --image IMAGE [--SETTING=VALUE]... INPUT\n\
  Scans INPUT for every detection, gathering facts, under the default limits, and prints as one\n\
  JSON line each everything a signature sees, in order: each object and view handed to matching\n\
  (with every run of bytes matching read and its SHA-256), the digests hash signatures were\n\
  tested with, container entry, fact, signature match and limit reached, each with its depth, the kinds holding it and its kind; then\n\
  the verdict, reported names and limits, and how the scan ended. Each SETTING is written as\n\
  debar settings takes it: memory.produced-bytes, the most produced bytes the scan holds at\n\
  once, a size such as 0B or 16MiB, or unbounded (default 16MiB); memory.decoder, the most\n\
  history the CAB folders being decoded hold together at every depth, and that each xz block\n\
  or 7z folder holds on its own, a size such as 1MiB (default 64MiB); limits.scan-time, the work one\n\
  scan may do, a duration such as 1ms or 2s (0ms allows no work; unbounded switches the limit\n\
  off; default 120000ms); limits.depth, a level such as 0; limits.reads-per-scanned-byte, a\n\
  count such as 4; image.copy-directory and image.largest-copied, as debar settings describes\n\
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
        }
    }
}

#[derive(Clone, Copy, Default)]
struct ScanLimits {
    limits: Limits,
    alert_on_limits: bool,
    object_steps: ObjectSteps,
}

enum Request {
    ComparisonReport {
        image: PathBuf,
        objects: Option<PathBuf>,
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
        inputs: Vec<PathBuf>,
    },
    MatchedContent {
        image: PathBuf,
        given_settings: Result<Vec<(String, String)>, String>,
        input: PathBuf,
    },
}

fn main() -> ExitCode {
    let arguments = arguments();
    if let Some((command, options)) = arguments.split_first()
        && command == "settings"
    {
        return print_settings(options);
    }
    if let Some((command, options)) = arguments.split_first()
        && command == "scan"
    {
        return scan_command(options);
    }
    if let Some((command, options)) = arguments.split_first()
        && command == "update"
    {
        return update_command(options);
    }
    let Some(request) = request_from(&arguments) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let outcome = match request {
        Request::ComparisonReport {
            image,
            objects,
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
                ),
                &effective.command_settings().mapping_rules(),
            )
            .map_err(|error| error.to_string())
        }),
        Request::MeasureScan {
            image,
            threads,
            matching,
            inputs,
        } => tool_settings(Vec::new()).and_then(|effective| {
            measure_scan(
                &image,
                threads,
                matching,
                &inputs,
                &effective.command_settings().mapping_rules(),
            )
            .map(|measurement| println!("{measurement}"))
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
                    effective.scan_settings().limits,
                    &effective.command_settings().mapping_rules(),
                )
                .map(|lines| print!("{lines}"))
                .map_err(|error| error.to_string())
            }),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("debar: {error}");
            ExitCode::FAILURE
        }
    }
}

fn print_settings(options: &[OsString]) -> ExitCode {
    let (listing, given) = match settings_request_from(options) {
        Ok(SettingsRequest::Help) => {
            println!("{SETTINGS_USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(SettingsRequest::List(listing, given)) => (listing, given),
        Err(refusal) => {
            eprintln!("debar: {refusal}\n{SETTINGS_USAGE}");
            return ExitCode::from(SETTINGS_REFUSED);
        }
    };
    match EffectiveSettings::from_given(&given) {
        Ok(effective) => {
            print!("{}", settings_listing(&effective, listing));
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("debar: {error}");
            ExitCode::from(SETTINGS_REFUSED)
        }
    }
}

enum ScanRequest {
    Help,
    Scan {
        image: Option<PathBuf>,
        given: GivenSettings,
        paths: Vec<PathBuf>,
    },
}

fn scan_request_from(mut options: &[OsString]) -> Result<ScanRequest, String> {
    let mut image = None;
    let mut given = given_from_the_environment();
    let mut paths = Vec::new();
    while let Some((option, rest)) = options.split_first() {
        options = rest;
        if option == "--" {
            paths.extend(options.iter().map(PathBuf::from));
            break;
        }
        if !option.as_encoded_bytes().starts_with(b"--") {
            paths.push(PathBuf::from(option));
            continue;
        }
        let option = option_text(option)?;
        if option == "--help" {
            return Ok(ScanRequest::Help);
        } else if option == IMAGE_OPTION {
            if image.is_some() {
                return Err(format!("{IMAGE_OPTION} is given more than once"));
            }
            let Some((file, rest)) = options.split_first() else {
                return Err(format!("{IMAGE_OPTION} has no image after it"));
            };
            image = Some(PathBuf::from(file));
            options = rest;
        } else if !read_setting_option(option, &mut options, &mut given)? {
            return Err(format!("{option} is not an option of debar scan"));
        }
    }
    if paths.is_empty() {
        return Err("no path to scan is given".to_owned());
    }
    Ok(ScanRequest::Scan {
        image,
        given,
        paths,
    })
}

const IMAGE_OPTION: &str = "--image";

type ScanAsked = (
    Option<PathBuf>,
    GivenSettings,
    Vec<PathBuf>,
    InheritedDescriptors,
);

fn scan_asked_with_only_the_standard_streams(options: &[OsString]) -> Result<ScanAsked, ExitCode> {
    let asked = match scan_request_from(options) {
        Ok(ScanRequest::Help) => {
            println!("{SCAN_USAGE}");
            return Err(ExitCode::SUCCESS);
        }
        Ok(ScanRequest::Scan {
            image,
            given,
            paths,
        }) => (image, given, paths),
        Err(refusal) => {
            eprintln!("debar: {refusal}\n{SCAN_USAGE}");
            return Err(ExitCode::from(SETTINGS_REFUSED));
        }
    };
    let (image, given, paths) = asked;
    let kept: Vec<PathBuf> = paths
        .iter()
        .chain(given.settings_file.as_ref())
        .cloned()
        .collect();
    match close_the_inherited_descriptors(&kept) {
        Ok(inherited) => Ok((image, given, paths, inherited)),
        Err(error) => {
            eprintln!("debar: {}", terminal_safe(&error.to_string()));
            Err(ExitCode::from(SETTINGS_REFUSED))
        }
    }
}

fn scan_command(options: &[OsString]) -> ExitCode {
    let (image_path, given, paths, inherited) =
        match scan_asked_with_only_the_standard_streams(options) {
            Ok(asked) => asked,
            Err(ended) => return ended,
        };
    let effective = match EffectiveSettings::from_given(&given) {
        Ok(effective) => effective,
        Err(error) => {
            eprintln!("debar: {error}");
            return ExitCode::from(SETTINGS_REFUSED);
        }
    };
    let output_format = effective.output_format();
    let named_by_the_option = image_path.is_some();
    let image_path = image_path.unwrap_or_else(|| effective.image_path());
    let image = match Image::open(&image_path, &effective) {
        Ok(image) => image,
        Err(error) if error.image_does_not_exist() => {
            let path = terminal_safe(&error.path().display().to_string());
            if named_by_the_option {
                eprintln!("debar: the image {path} that {IMAGE_OPTION} names does not exist");
            } else {
                eprintln!(
                    "debar: there is no image at {path} (image.path); publish one with debar update --from FOLDER"
                );
            }
            return ExitCode::from(SETTINGS_REFUSED);
        }
        Err(error) => {
            eprintln!("debar: {error}");
            return ExitCode::from(SETTINGS_REFUSED);
        }
    };
    let scanner = match Scanner::new(&image, effective) {
        Ok(scanner) => scanner,
        Err(error) => {
            eprintln!("debar: {error}");
            return ExitCode::from(SETTINGS_REFUSED);
        }
    };
    let per_scan = match scanner.per_scan_settings(&[]) {
        Ok(per_scan) => per_scan,
        Err(error) => {
            eprintln!("debar: {error}");
            return ExitCode::from(SETTINGS_REFUSED);
        }
    };
    let as_text = match output_format {
        OutputFormat::Text => true,
        OutputFormat::JsonLines => false,
        OutputFormat::Auto => std::io::stdout().is_terminal(),
    };
    let worst = Cell::new(Outcome::Clean);
    let fold = |result: &FileResult| worst.set(worst.get().max(result.outcome()));
    let mut unwritable = None;
    let mut output = std::io::stdout().lock();
    let written = |result: &FileResult, provenance: &Provenance| {
        fold(result);
        let line = if as_text {
            text_line(result, provenance)
        } else {
            json_line(result, provenance)
        };
        match writeln!(output, "{line}").and_then(|()| output.flush()) {
            Ok(()) => Continue::Next,
            Err(error) => {
                unwritable = Some(error);
                Continue::Stop
            }
        }
    };
    if let Err(refused) = confine_the_scan(&scanner, &paths, &inherited) {
        eprintln!("debar: {}", terminal_safe(&refused));
        return ExitCode::from(SETTINGS_REFUSED);
    }
    let walk_ended = per_scan.scan_paths(paths, written, |result, _| fold(result));
    let end = match (walk_ended, unwritable) {
        (_, Some(error)) => {
            eprintln!("debar: cannot write the results: {error}");
            ScanEnd::ResultsUnwritable
        }
        (Err(error), None) => {
            eprintln!("debar: {error}");
            ScanEnd::ScanFailed
        }
        (Ok(()), None) => ScanEnd::Finished,
    };
    ExitCode::from(scan_exit_code(worst.get(), end))
}

fn confine_the_scan(
    scanner: &Scanner,
    paths: &[PathBuf],
    inherited: &InheritedDescriptors,
) -> Result<(), String> {
    let process = scanner.settings().command_settings();
    let image_directory = directory_holding(scanner.image().path());
    let private_spill_directory = match scanner.make_the_private_spill_directory() {
        Ok(private) => Some(private),
        Err(error) => {
            eprintln!(
                "debar: {}; a file whose scan needs the spill is not scanned whole",
                terminal_safe(&error.to_string())
            );
            None
        }
    };
    let reach = ScannerReach {
        image_directory: &image_directory,
        spill_directory: &process.spill_directory,
        image_copy_directory: &process.image_copy_directory,
        private_spill_directory: private_spill_directory.as_deref(),
        named: paths,
        inherited,
    };
    if let InheritedDescriptors::LeftOpen { reason } = inherited {
        eprintln!("debar: {}", terminal_safe(reason));
    }
    for holding in reading_that_holds_the_spill_or_copies(&reach) {
        eprintln!(
            "debar: {} is read by the scan and holds {}, where scans spill or images are copied; choose a spill.directory and an image.copy-directory outside every directory scanned and the image's directory",
            terminal_safe(&holding.read.display().to_string()),
            terminal_safe(&holding.held.display().to_string())
        );
    }
    match confine_this_scanner(&reach) {
        Ok(Confinement::Whole { .. }) => Ok(()),
        Ok(Confinement::Unconfined { missing }) if process.confinement_required => Err(format!(
            "refusing to scan unconfined: its confinement lacks {}; set confinement.required to false to scan unconfined",
            missing_filters(&missing)
        )),
        Ok(Confinement::Unconfined { missing }) => {
            eprintln!(
                "debar: scanning unconfined, as confinement.required is off: its confinement lacks {}",
                missing_filters(&missing)
            );
            Ok(())
        }
        Err(error) if process.confinement_required => Err(error.to_string()),
        Err(error) => {
            eprintln!(
                "debar: scanning unconfined, as confinement.required is off: {}",
                terminal_safe(&error.to_string())
            );
            Ok(())
        }
    }
}

fn directory_holding(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if parent.as_os_str().is_empty() => PathBuf::from("."),
        Some(parent) => parent.to_path_buf(),
        None => path.to_path_buf(),
    }
}

fn missing_filters(missing: &[MissingFilter]) -> String {
    let names: Vec<&str> = missing
        .iter()
        .map(|filter| match filter {
            MissingFilter::FilesystemRules => "filesystem rules (Landlock)",
            MissingFilter::SystemCallFilter => "a system call filter (seccomp)",
            MissingFilter::InheritedDescriptorClosing => {
                "a way to close the descriptors it inherited"
            }
            MissingFilter::ReadingApartFromSpillAndCopies => {
                "a spill directory and an image copy directory outside every directory it reads"
            }
        })
        .collect();
    names.join(" and ")
}

enum UpdateRequest {
    Help,
    Update {
        from: PathBuf,
        unaccounted: UnaccountedImage,
        given: GivenSettings,
    },
}

fn update_request_from(mut options: &[OsString]) -> Result<UpdateRequest, String> {
    let mut from = None;
    let mut unaccounted = UnaccountedImage::Refuse;
    let mut given = given_from_the_environment();
    while let Some((option, rest)) = options.split_first() {
        options = rest;
        let option = option_text(option)?;
        if option == "--help" {
            return Ok(UpdateRequest::Help);
        } else if option == FROM_OPTION {
            if from.is_some() {
                return Err(format!("{FROM_OPTION} is given more than once"));
            }
            let Some((folder, rest)) = options.split_first() else {
                return Err(format!("{FROM_OPTION} has no folder after it"));
            };
            from = Some(PathBuf::from(folder));
            options = rest;
        } else if option == REPLACE_UNACCOUNTED_IMAGE_OPTION {
            unaccounted = UnaccountedImage::Replace;
        } else if !read_setting_option(option, &mut options, &mut given)? {
            return Err(format!("{option} is not an option of debar update"));
        }
    }
    let from = from.ok_or_else(|| format!("{FROM_OPTION} FOLDER is needed"))?;
    Ok(UpdateRequest::Update {
        from,
        unaccounted,
        given,
    })
}

fn update_command(options: &[OsString]) -> ExitCode {
    let (from, unaccounted, given) = match update_request_from(options) {
        Ok(UpdateRequest::Help) => {
            println!("{UPDATE_USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(UpdateRequest::Update {
            from,
            unaccounted,
            given,
        }) => (from, unaccounted, given),
        Err(refusal) => {
            eprintln!("debar: {}\n{UPDATE_USAGE}", terminal_safe(&refusal));
            return ExitCode::from(SETTINGS_REFUSED);
        }
    };
    let effective = match EffectiveSettings::from_given(&given) {
        Ok(effective) => effective,
        Err(error) => {
            eprintln!("debar: {}", terminal_safe(&error.to_string()));
            return ExitCode::from(SETTINGS_REFUSED);
        }
    };
    let settings = effective.update_settings();
    let command_settings = effective.command_settings();
    let mapping_rules = command_settings.mapping_rules();
    match update_from_folder(
        &settings,
        &from,
        unaccounted,
        &|image: &Path, test_object: &[u8]| {
            check_image_as_a_scanner_would(image, test_object, &mapping_rules)
        },
    ) {
        Ok(outcome) => {
            println!("{}", terminal_safe(&update_outcome_line(&outcome)));
            if let UpdateOutcome::PublishedWithWarnings { warnings, .. } = &outcome {
                for warning in warnings {
                    eprintln!("debar: warning: {}", terminal_safe(&warning.to_string()));
                }
                ExitCode::from(UPDATE_PUBLISHED_WITH_WARNINGS)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(error) => {
            eprintln!(
                "{}",
                terminal_safe(&format!(
                    "debar: the update is refused, and {} is unchanged: {error}",
                    settings.image_path.display()
                ))
            );
            ExitCode::from(UPDATE_REFUSED)
        }
    }
}

fn update_outcome_line(outcome: &UpdateOutcome) -> String {
    let versions = |databases: &[DatabaseRecord]| {
        databases
            .iter()
            .map(|database| {
                let signed = match database.signed_time {
                    SignedTime::SecondsSinceTheEpoch(seconds) => format!("signed at {seconds}"),
                    SignedTime::Unknown => "signed at an unknown time".to_owned(),
                };
                format!("{} {} ({signed})", database.name, database.version)
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    match outcome {
        UpdateOutcome::Published(Publication {
            generation,
            databases,
            confinement,
        })
        | UpdateOutcome::PublishedWithWarnings {
            publication:
                Publication {
                    generation,
                    databases,
                    confinement,
                },
            ..
        } => {
            let confinement = match confinement {
                CompileConfinement::Confined => "compiled confined".to_owned(),
                CompileConfinement::Unconfined { reported } => format!("compiled {reported}"),
            };
            format!(
                "debar: published generation {generation}, {confinement}: {}",
                versions(databases)
            )
        }
        UpdateOutcome::NothingNew { databases } => {
            format!("debar: nothing new: {}", versions(databases))
        }
    }
}

enum SettingsRequest {
    Help,
    List(Listing, GivenSettings),
}

const SETTINGS_FILE_OPTION: &str = "--settings-file";

fn settings_request_from(mut options: &[OsString]) -> Result<SettingsRequest, String> {
    let mut listing = Listing::Values;
    let mut given = given_from_the_environment();
    loop {
        let Some((option, rest)) = options.split_first() else {
            return Ok(SettingsRequest::List(listing, given));
        };
        let option = option_text(option)?;
        options = rest;
        if option == "--help" {
            return Ok(SettingsRequest::Help);
        } else if option == "--describe" {
            listing = Listing::Described;
        } else if !read_setting_option(option, &mut options, &mut given)? {
            return Err(format!("{option} is not an option of debar settings"));
        }
    }
}

fn given_from_the_environment() -> GivenSettings {
    GivenSettings {
        settings_file: None,
        environment: environment_variables(),
        command_line: Vec::new(),
    }
}

fn option_text(option: &OsString) -> Result<&str, String> {
    option
        .to_str()
        .ok_or_else(|| format!("the option {} is not UTF-8 text", option.to_string_lossy()))
}

fn read_setting_option(
    option: &str,
    options: &mut &[OsString],
    given: &mut GivenSettings,
) -> Result<bool, String> {
    if option == SETTINGS_FILE_OPTION {
        if given.settings_file.is_some() {
            return Err(format!("{SETTINGS_FILE_OPTION} is given more than once"));
        }
        let Some((file, rest)) = options.split_first() else {
            return Err(format!("{SETTINGS_FILE_OPTION} has no file after it"));
        };
        given.settings_file = Some(PathBuf::from(file));
        *options = rest;
    } else if option.starts_with(&format!("{SETTINGS_FILE_OPTION}=")) {
        return Err(format!(
            "{SETTINGS_FILE_OPTION} takes its file as the next argument: {SETTINGS_FILE_OPTION} FILE"
        ));
    } else if let Some(setting) = option.strip_prefix("--") {
        let Some((name, value)) = setting.split_once('=') else {
            return Err(the_value_is_not_joined(
                option,
                options.first().and_then(|next| next.to_str()),
            ));
        };
        given.command_line.push((name.to_owned(), value.to_owned()));
    } else {
        return Ok(false);
    }
    Ok(true)
}

fn request_from(arguments: &[OsString]) -> Option<Request> {
    match arguments {
        [command, flag, image, rest @ .., input, report]
            if command == "comparison-report" && flag == "--image" =>
        {
            let (objects, rest) = objects_from(rest);
            let (matching, rest) = matching_from(rest);
            let (heuristic_precedence, rest) = heuristic_precedence_from(rest);
            let (largest_object_for_regular_expressions, rest) = regular_expression_limit(rest)?;
            let (scan_limits, rest) = scan_limits_from(rest)?;
            Some(Request::ComparisonReport {
                image: PathBuf::from(image),
                objects,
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
            let (matching, inputs) = matching_from(rest);
            (!inputs.is_empty()).then(|| Request::MeasureScan {
                image: PathBuf::from(image),
                threads,
                matching,
                inputs: inputs.iter().map(PathBuf::from).collect(),
            })
        }
        [command, flag, image, rest @ .., input]
            if command == "matched-content" && flag == "--image" =>
        {
            Some(Request::MatchedContent {
                image: PathBuf::from(image),
                given_settings: matched_content_settings_from(rest)?,
                input: PathBuf::from(input),
            })
        }
        _ => None,
    }
}

const MATCHED_CONTENT_SETTINGS: [&str; 7] = [
    "image.copy-directory",
    "image.largest-copied",
    "memory.produced-bytes",
    "memory.decoder",
    "limits.scan-time",
    "limits.depth",
    "limits.reads-per-scanned-byte",
];

fn matched_content_settings_from(
    mut options: &[OsString],
) -> Option<Result<Vec<(String, String)>, String>> {
    let mut given = Vec::new();
    while let Some((option, rest)) = options.split_first() {
        let option = option.to_str()?;
        let setting = option.strip_prefix("--")?;
        match setting.split_once('=') {
            Some((name, value)) if MATCHED_CONTENT_SETTINGS.contains(&name) => {
                given.push((name.to_owned(), value.to_owned()));
            }
            None if MATCHED_CONTENT_SETTINGS.contains(&setting) => {
                return Some(Err(the_value_is_not_joined(
                    option,
                    rest.first().and_then(|next| next.to_str()),
                )));
            }
            Some(_) | None => return None,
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
            Some(DEFAULT_LARGEST_OBJECT_FOR_REGULAR_EXPRESSIONS),
            options,
        )),
    }
}

fn scan_limits_from(mut options: &[OsString]) -> Option<(ScanLimits, &[OsString])> {
    let mut scan_limits = ScanLimits::default();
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
