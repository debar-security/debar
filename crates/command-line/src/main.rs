#![forbid(unsafe_code)]

mod scan_exit_codes;

use std::cell::Cell;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use debar::command_line::{arguments, environment_variables};
use debar::confinement::{
    Confinement, InheritedDescriptors, MissingFilter, ScannerReach,
    close_the_inherited_descriptors, confine_this_scanner,
};
use debar::for_the_debar_program::{
    StandardOutput, ended_with_results, run_measuring_tool, say as write_message,
    say_the_results_are_unwritable,
};
use debar::update::{
    CompileConfinement, DatabaseRecord, MirrorWait, Publication, SignedTime, UnaccountedImage,
    UpdateOutcome, update_from_folder, update_from_mirrors,
};
use debar::{
    Continue, EffectiveSettings, FileResult, GivenSettings, Image, Listing, Outcome, OutputFormat,
    PathsScanError, PathsScanned, PerScanSettings, Provenance, Scanner, StandardInput,
    StandardInputAtStart, json_line, settings_listing, standard_input_at_start, terminal_safe,
    text_line,
};
use scan_exit_codes::{ScanEnd, scan_exit_code};

const VERSION: &str = concat!("debar ", env!("CARGO_PKG_VERSION"), "\n");
const WITHOUT_A_COMMAND: u8 = 2;
const HELP: [&str; 3] = ["--help", "-h", "help"];
const MEASURING_TOOLS: [&str; 3] = ["comparison-report", "measure-scan", "matched-content"];
const USAGE: &str = "usage: debar scan [OPTION]... PATH...\n\
       debar update [OPTION]...\n\
       debar settings [OPTION]...\n\
       debar --version\n\
  scan scans files, folders or standard input. update brings the signature databases up to date.\n\
  settings prints every setting's value. Each takes --help, which says what it takes and what its\n\
  exit codes mean. --version prints this program's name and version. --help prints this text.\n\
  comparison-report, measure-scan and matched-content are for measuring Debar, not for users.";

const SETTINGS_REFUSED: u8 = 4;
const SETTINGS_USAGE: &str = "usage: debar settings [--settings-file FILE] [--describe] [--help] [--SCOPE.SETTING=VALUE]...\n\
  Prints every setting's effective value and where it came from, as a settings file. A setting\n\
  is taken from the command line, then the DEBAR_SCOPE__SETTING environment variable, then the\n\
  settings file, then its default. --describe also prints what each setting does. --help prints\n\
  this text. Exits 0 when it prints them, 4 when the options or settings are refused, and 5 when\n\
  they cannot be written.";

const SCAN_USAGE: &str = "usage: debar scan [--image IMAGE] [--settings-file FILE] [--SCOPE.SETTING=VALUE]... [--] PATH...\n\
       debar scan [--image IMAGE] [--settings-file FILE] [--SCOPE.SETTING=VALUE]... [--stdin-length BYTES] -\n\
  Scans each file named, and each regular file under each directory named, with the compiled\n\
  IMAGE, or without --image the one at image.path that debar update publishes, and writes one result per file as that file finishes: as JSON Lines, or as text on a\n\
  terminal (output.format). A symbolic link is followed only when it is named. Settings are\n\
  given as debar settings takes them. A link or an entry that is not a file met inside a\n\
  directory gets a skipped record. Exits 1 when any file is detected; otherwise 3 when any file\n\
  could not be scanned; otherwise 2 when any is incomplete or walk.exclude left no file to\n\
  scan; otherwise 0. Exits 4 when the\n\
  options, the settings or the image are refused, when spill.check-at-start is on and this\n\
  machine has less memory or spill space than one scan needs, or when this system cannot confine\n\
  the scan while confinement.required is on, and 5 when the results cannot be written. On Linux with\n\
  Landlock and seccomp, it closes the descriptors it inherited beyond the standard streams and,\n\
  once its image is mapped, starts no program, opens no socket and reaches no file but those\n\
  under the image's directory and the paths named, read only, and its own private directory in\n\
  spill.directory. Where the system offers less, it refuses to start unless confinement.required\n\
  is off. With - alone in place of the paths, it scans standard input as one file named stdin,\n\
  held whole up to 16 MiB, and with --stdin-length a stream of exactly BYTES: one that ends\n\
  sooner gets an error record of kind stream-cut-short, one with more bytes after them one of\n\
  kind stream-longer-than-announced, and one announced longer than limits.file-size gets the result a file of that length gets, without a byte read. A standard\n\
  input that is closed or the null device gets an error record of kind unopenable.";

const UPDATE_USAGE: &str = "usage: debar update [--from FOLDER] [--replace-unaccounted-image] [--settings-file FILE]\n\
                    [--SCOPE.SETTING=VALUE]...\n\
  Takes the whole databases their publisher signed from FOLDER, which the publisher's mirroring\n\
  tool fills, or without --from from the mirrors update.mirrors names, which serve that tool's\n\
  output over HTTP or HTTPS, verifies each before it is parsed, refuses one below its floor, a set older than\n\
  update.max-age, or a set without one of the publisher's databases that update.optional-databases\n\
  does not name, compiles them in a separate process bounded by update.compile-memory and\n\
  update.compile-time and confined to its folders, checks the new image as a scanner opens it,\n\
  and publishes it at image.path by one rename, as a new generation in update.directory. It\n\
  refuses to publish over an image at image.path that no generation in update.directory accounts\n\
  for, as one another update directory published, unless --replace-unaccounted-image is given.\n\
  Settings are given as debar settings takes them. Exits 0 when it publishes a new image or\n\
  finds nothing new, 1 when the update is refused or fails, leaving the current image as it\n\
  was, 2 when it finished with warnings: it published the new image but a step after the\n\
  publishing rename failed, a mirror failed and a later one served the update, or the new image\n\
  lacks, or may lack, an own database the one before it had (the image is published or found\n\
  current; each warning says what happened), 3 when every mirror asked to be retried later\n\
  (nothing is taken and the current image stays; each mirror is left alone until the time it\n\
  named), 4 when the options or settings are refused, and 5 when what the update did cannot be\n\
  written to standard output, after it was done.";

const UPDATE_REFUSED: u8 = 1;
const UPDATE_FINISHED_WITH_WARNINGS: u8 = 2;
const UPDATE_WAITING_FOR_MIRRORS: u8 = 3;
const FROM_OPTION: &str = "--from";
const REPLACE_UNACCOUNTED_IMAGE_OPTION: &str = "--replace-unaccounted-image";

fn main() -> ExitCode {
    let arguments = arguments();
    match arguments.as_slice() {
        [] => {
            write_message(USAGE);
            ExitCode::from(WITHOUT_A_COMMAND)
        }
        [option] if option == "--version" => ended_with_results(VERSION, ExitCode::SUCCESS),
        [option] if HELP.iter().any(|help| option == help) => usage_asked_for(USAGE),
        [command, options @ ..] if command == "settings" => print_settings(options),
        [command, options @ ..] if command == "scan" => scan_command(options),
        [command, options @ ..] if command == "update" => update_command(options),
        [command, ..] if MEASURING_TOOLS.iter().any(|tool| command == tool) => {
            run_measuring_tool(&arguments)
        }
        [unknown, ..] => {
            say(&format!(
                "no command is called {}",
                unknown.to_string_lossy()
            ));
            write_message(USAGE);
            ExitCode::from(WITHOUT_A_COMMAND)
        }
    }
}

fn print_settings(options: &[OsString]) -> ExitCode {
    let (listing, given) = match settings_request_from(options) {
        Ok(SettingsRequest::Help) => {
            return usage_asked_for(SETTINGS_USAGE);
        }
        Ok(SettingsRequest::List(listing, given)) => (listing, given),
        Err(refusal) => {
            say(&refusal);
            write_message(SETTINGS_USAGE);
            return ExitCode::from(SETTINGS_REFUSED);
        }
    };
    match EffectiveSettings::listed_from_given(&given) {
        Ok(effective) => {
            warn_of(&effective);
            let listed: Vec<String> = settings_listing(&effective, listing)
                .split('\n')
                .map(terminal_safe)
                .collect();
            ended_with_results(&listed.join("\n"), ExitCode::SUCCESS)
        }
        Err(error) => {
            say(&error.to_string());
            ExitCode::from(SETTINGS_REFUSED)
        }
    }
}

fn warn_of(effective: &EffectiveSettings) {
    for warning in effective.warnings() {
        say(&format!("warning: {warning}"));
    }
}

fn usage_asked_for(usage: &str) -> ExitCode {
    ended_with_results(&format!("{usage}\n"), ExitCode::SUCCESS)
}

enum ScanRequest {
    Help,
    Scan {
        image: Option<PathBuf>,
        given: GivenSettings,
        what: WhatIsScanned<StandardInputAtStart>,
    },
}

enum WhatIsScanned<Input> {
    Paths(Vec<PathBuf>),
    StandardInput {
        announced_length: Option<u64>,
        input: Input,
    },
}

impl WhatIsScanned<StandardInputAtStart> {
    fn from_operands(paths: Vec<PathBuf>, announced_length: Option<u64>) -> Result<Self, String> {
        let standard_input_named = paths
            .iter()
            .any(|path| path.as_os_str() == STANDARD_INPUT_OPERAND);
        match (paths.as_slice(), announced_length) {
            ([], _) => Err("no path to scan is given".to_owned()),
            ([only], announced_length) if only.as_os_str() == STANDARD_INPUT_OPERAND => {
                Ok(Self::StandardInput {
                    announced_length,
                    input: standard_input_at_start(),
                })
            }
            (_, _) if standard_input_named => Err(format!(
                "{STANDARD_INPUT_OPERAND} scans standard input alone, and is given beside another path or more than once"
            )),
            (_, Some(_)) => Err(format!(
                "{STDIN_LENGTH_OPTION} is given without {STANDARD_INPUT_OPERAND}"
            )),
            (_, None) => Ok(Self::Paths(paths)),
        }
    }

    fn taken(self) -> WhatIsScanned<StandardInput> {
        match self {
            Self::Paths(paths) => WhatIsScanned::Paths(paths),
            Self::StandardInput {
                announced_length,
                input,
            } => WhatIsScanned::StandardInput {
                announced_length,
                input: input.taken(),
            },
        }
    }
}

impl<Input> WhatIsScanned<Input> {
    fn named_paths(&self) -> &[PathBuf] {
        match self {
            Self::Paths(paths) => paths,
            Self::StandardInput { .. } => &[],
        }
    }
}

const STANDARD_INPUT_OPERAND: &str = "-";
const STDIN_LENGTH_OPTION: &str = "--stdin-length";

fn scan_request_from(mut options: &[OsString]) -> Result<ScanRequest, String> {
    let mut image = None;
    let mut given = given_from_the_environment();
    let mut paths = Vec::new();
    let mut announced_length = None;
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
        } else if option == STDIN_LENGTH_OPTION {
            if announced_length.is_some() {
                return Err(format!("{STDIN_LENGTH_OPTION} is given more than once"));
            }
            let Some((length, rest)) = options.split_first() else {
                return Err(format!("{STDIN_LENGTH_OPTION} has no length after it"));
            };
            announced_length = Some(announced_length_from(length)?);
            options = rest;
        } else if !read_setting_option(option, &mut options, &mut given)? {
            return Err(format!("{option} is not an option of debar scan"));
        }
    }
    Ok(ScanRequest::Scan {
        image,
        given,
        what: WhatIsScanned::from_operands(paths, announced_length)?,
    })
}

fn announced_length_from(given: &OsString) -> Result<u64, String> {
    given
        .to_str()
        .filter(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|digits| digits.parse().ok())
        .ok_or_else(|| {
            format!(
                "{STDIN_LENGTH_OPTION} takes the stream's length in bytes, as decimal digits, not {}",
                given.to_string_lossy()
            )
        })
}

const IMAGE_OPTION: &str = "--image";

type ScanAsked = (
    Option<PathBuf>,
    GivenSettings,
    WhatIsScanned<StandardInput>,
    InheritedDescriptors,
);

fn scan_asked_with_only_the_standard_streams(options: &[OsString]) -> Result<ScanAsked, ExitCode> {
    let asked = match scan_request_from(options) {
        Ok(ScanRequest::Help) => {
            return Err(usage_asked_for(SCAN_USAGE));
        }
        Ok(ScanRequest::Scan { image, given, what }) => (image, given, what),
        Err(refusal) => {
            say(&refusal);
            write_message(SCAN_USAGE);
            return Err(ExitCode::from(SETTINGS_REFUSED));
        }
    };
    let (image, given, what) = asked;
    let kept: Vec<PathBuf> = what
        .named_paths()
        .iter()
        .chain(given.settings_file.as_ref())
        .chain(image.as_ref())
        .cloned()
        .collect();
    match close_the_inherited_descriptors(&kept) {
        Ok(inherited) => Ok((image, given, what.taken(), inherited)),
        Err(error) => {
            say(&error.to_string());
            Err(ExitCode::from(SETTINGS_REFUSED))
        }
    }
}

fn scan_command(options: &[OsString]) -> ExitCode {
    let (image_path, given, what, inherited) =
        match scan_asked_with_only_the_standard_streams(options) {
            Ok(asked) => asked,
            Err(ended) => return ended,
        };
    let effective = match EffectiveSettings::from_given(&given) {
        Ok(effective) => effective,
        Err(error) => {
            say(&error.to_string());
            return ExitCode::from(SETTINGS_REFUSED);
        }
    };
    warn_of(&effective);
    let output_format = effective.output_format();
    let named_by_the_option = image_path.is_some();
    let image_path = image_path.unwrap_or_else(|| effective.image_path());
    let image = match Image::open(&image_path, &effective) {
        Ok(image) => image,
        Err(error) if error.image_does_not_exist() => {
            let path = error.path().display().to_string();
            if named_by_the_option {
                say(&format!(
                    "the image {path} that {IMAGE_OPTION} names does not exist"
                ));
            } else {
                say(&format!(
                    "there is no image at {path} (image.path); publish one with debar update --from FOLDER"
                ));
            }
            return ExitCode::from(SETTINGS_REFUSED);
        }
        Err(error) => {
            say(&error.to_string());
            return ExitCode::from(SETTINGS_REFUSED);
        }
    };
    let scanner = match Scanner::new(&image, effective) {
        Ok(scanner) => scanner,
        Err(error) => {
            say(&error.to_string());
            return ExitCode::from(SETTINGS_REFUSED);
        }
    };
    let per_scan = match scanner.per_scan_settings(&[]) {
        Ok(per_scan) => per_scan,
        Err(error) => {
            say(&error.to_string());
            return ExitCode::from(SETTINGS_REFUSED);
        }
    };
    let mut output = StandardOutput::of_this_process();
    let as_text = match output_format {
        OutputFormat::Text => true,
        OutputFormat::JsonLines => false,
        OutputFormat::Auto => output.is_terminal(),
    };
    let worst = Cell::new(Outcome::Clean);
    let fold = |result: &FileResult| worst.set(worst.get().max(result.outcome()));
    let mut unwritable = None;
    let written = |result: &FileResult, provenance: &Provenance| {
        fold(result);
        let line = if as_text {
            text_line(result, provenance)
        } else {
            json_line(result, provenance)
        };
        match output.write(&format!("{line}\n")) {
            Ok(()) => Continue::Next,
            Err(error) => {
                unwritable = Some(error);
                Continue::Stop
            }
        }
    };
    if let Err(refused) = scanner.refuse_unless_this_machine_holds_one_scan() {
        say(&refused.to_string());
        return ExitCode::from(SETTINGS_REFUSED);
    }
    if let Err(refused) = confine_the_scan(&scanner, what.named_paths(), &inherited) {
        say(&refused);
        return ExitCode::from(SETTINGS_REFUSED);
    }
    let walk_ended = scanned(&per_scan, what, written, |result| fold(result));
    let end = said_how_the_scan_ended(walk_ended, unwritable.as_ref());
    ExitCode::from(scan_exit_code(worst.get(), end))
}

fn said_how_the_scan_ended(
    walk_ended: Result<PathsScanned, PathsScanError>,
    unwritable: Option<&std::io::Error>,
) -> ScanEnd {
    if let Some(error) = unwritable {
        say_the_results_are_unwritable(error);
        return ScanEnd::ResultsUnwritable;
    }
    match walk_ended {
        Ok(what_was_scanned) => {
            for path in &what_was_scanned.walk_exclude_left_no_file_under {
                say(&format!(
                    "no file under {} was scanned: walk.exclude left entries out there and the walk reached no file; the exit code is that of the other paths",
                    path.display()
                ));
            }
            ScanEnd::Finished
        }
        Err(error) => {
            say(&error.to_string());
            match error {
                PathsScanError::WalkExcludeLeftNoFile => ScanEnd::NoFileLeftToScan,
                _ => ScanEnd::ScanFailed,
            }
        }
    }
}

fn scanned(
    per_scan: &PerScanSettings<'_>,
    what: WhatIsScanned<StandardInput>,
    mut written: impl FnMut(&FileResult, &Provenance) -> Continue,
    fold: impl Fn(&FileResult),
) -> Result<PathsScanned, PathsScanError> {
    match what {
        WhatIsScanned::Paths(paths) => {
            per_scan.scan_paths(paths, written, |result, _| fold(result))
        }
        WhatIsScanned::StandardInput {
            announced_length,
            input,
        } => {
            let (result, provenance) = per_scan.scan_standard_input(input, announced_length);
            let _: Continue = written(&result, &provenance);
            Ok(PathsScanned::default())
        }
    }
}

fn confine_the_scan(
    scanner: &Scanner,
    paths: &[PathBuf],
    inherited: &InheritedDescriptors,
) -> Result<(), String> {
    let confinement_required = scanner.settings().confinement_required();
    let private_spill_directory = match scanner.make_the_private_spill_directory() {
        Ok(private) => Some(private),
        Err(error) => {
            say(&format!(
                "{error}; a file whose scan needs the spill is not scanned whole"
            ));
            None
        }
    };
    let reach = ScannerReach {
        image: scanner.image(),
        private_spill_directory: private_spill_directory.as_ref(),
        named: paths,
        inherited,
        confinement_required,
    };
    if let Some(reason) = inherited.left_open_because() {
        say(reason);
    }
    match confine_this_scanner(&reach) {
        Ok(Confinement::Whole { .. }) => Ok(()),
        Ok(Confinement::Unconfined { missing }) if confinement_required => Err(format!(
            "refusing to scan unconfined: its confinement lacks {}; set confinement.required to false to scan unconfined",
            missing_filters(&missing)
        )),
        Ok(Confinement::Unconfined { missing }) => {
            say(&format!(
                "scanning unconfined, as confinement.required is off: its confinement lacks {}",
                missing_filters(&missing)
            ));
            Ok(())
        }
        Err(error) if confinement_required => Err(format!(
            "refusing to scan unconfined: {error}; set confinement.required to false to scan unconfined"
        )),
        Err(error) => {
            say(&format!(
                "scanning unconfined, as confinement.required is off: {error}"
            ));
            Ok(())
        }
    }
}

fn say(message: &str) {
    write_message(&format!("debar: {}", terminal_safe(message)));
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
        })
        .collect();
    names.join(" and ")
}

enum UpdateRequest {
    Help,
    Update {
        from: Option<PathBuf>,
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
    Ok(UpdateRequest::Update {
        from,
        unaccounted,
        given,
    })
}

fn update_command(options: &[OsString]) -> ExitCode {
    let (from, unaccounted, given) = match update_request_from(options) {
        Ok(UpdateRequest::Help) => {
            return usage_asked_for(UPDATE_USAGE);
        }
        Ok(UpdateRequest::Update {
            from,
            unaccounted,
            given,
        }) => (from, unaccounted, given),
        Err(refusal) => {
            say(&refusal);
            write_message(UPDATE_USAGE);
            return ExitCode::from(SETTINGS_REFUSED);
        }
    };
    let effective = match EffectiveSettings::from_given(&given) {
        Ok(effective) => effective,
        Err(error) => {
            say(&error.to_string());
            return ExitCode::from(SETTINGS_REFUSED);
        }
    };
    let warn = |warning: &str| say(&format!("warning: {warning}"));
    let updated = match &from {
        Some(from) => update_from_folder(&effective, from, unaccounted, &warn),
        None => update_from_mirrors(&effective, unaccounted, &warn),
    };
    match updated {
        Ok(outcome) => {
            let mut report = vec![update_outcome_line(&outcome)];
            report.extend(own_files_not_read_line(&outcome));
            if let UpdateOutcome::Published(publication)
            | UpdateOutcome::PublishedWithWarnings { publication, .. } = &outcome
            {
                report.extend(
                    publication
                        .switched_off
                        .iter()
                        .map(|switched| format!("debar: {switched}")),
                );
            }
            report.extend(
                databases_allowed_out_of_date(&outcome)
                    .iter()
                    .map(|allowed| format!("debar: {allowed}")),
            );
            let warnings = match &outcome {
                UpdateOutcome::PublishedWithWarnings { warnings, .. }
                | UpdateOutcome::NothingNew { warnings, .. } => warnings.as_slice(),
                UpdateOutcome::Published(_) | UpdateOutcome::Waiting { .. } => &[],
            };
            for warning in warnings {
                warn(&warning.to_string());
            }
            let code = match &outcome {
                UpdateOutcome::Waiting { .. } => ExitCode::from(UPDATE_WAITING_FOR_MIRRORS),
                _ if !warnings.is_empty() => ExitCode::from(UPDATE_FINISHED_WITH_WARNINGS),
                UpdateOutcome::PublishedWithWarnings { .. }
                | UpdateOutcome::Published(_)
                | UpdateOutcome::NothingNew { .. } => ExitCode::SUCCESS,
            };
            let report: Vec<String> = report.iter().map(|line| terminal_safe(line)).collect();
            ended_with_results(&format!("{}\n", report.join("\n")), code)
        }
        Err(error) if error.names_no_mirror_to_update_from() => {
            say(&error.to_string());
            write_message(UPDATE_USAGE);
            ExitCode::from(SETTINGS_REFUSED)
        }
        Err(error) => {
            say(&format!(
                "the update is refused, and {} is unchanged: {error}",
                effective.image_path().display()
            ));
            ExitCode::from(UPDATE_REFUSED)
        }
    }
}

fn own_files_not_read_line(outcome: &UpdateOutcome) -> Option<String> {
    let (UpdateOutcome::Published(publication)
    | UpdateOutcome::PublishedWithWarnings { publication, .. }) = outcome
    else {
        return None;
    };
    let names = &publication.own_files_not_read;
    (!names.is_empty()).then(|| {
        format!(
            "debar: not read from update.own-databases, since their names are no database's: {}",
            names.join(", ")
        )
    })
}

fn databases_allowed_out_of_date(outcome: &UpdateOutcome) -> &[String] {
    match outcome {
        UpdateOutcome::Published(publication)
        | UpdateOutcome::PublishedWithWarnings { publication, .. } => {
            &publication.allowed_out_of_date
        }
        UpdateOutcome::NothingNew {
            allowed_out_of_date,
            ..
        } => allowed_out_of_date,
        UpdateOutcome::Waiting { .. } => &[],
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
            replaced_unreadable_image,
            ..
        })
        | UpdateOutcome::PublishedWithWarnings {
            publication:
                Publication {
                    generation,
                    databases,
                    confinement,
                    replaced_unreadable_image,
                    ..
                },
            ..
        } => {
            let confinement = match confinement {
                CompileConfinement::Confined => "compiled confined".to_owned(),
                CompileConfinement::Unconfined { reported } => format!("compiled {reported}"),
            };
            let replaced = match replaced_unreadable_image {
                Some(reason) => {
                    format!(", replacing an image this scanner cannot read ({reason})")
                }
                None => String::new(),
            };
            format!(
                "debar: published generation {generation}, {confinement}{replaced}: {}",
                versions(databases)
            )
        }
        UpdateOutcome::NothingNew { databases, .. } => {
            format!("debar: nothing new: {}", versions(databases))
        }
        UpdateOutcome::Waiting {
            waits,
            databases,
            newest_signature_age,
        } => {
            let waits: Vec<String> = waits
                .iter()
                .map(
                    |MirrorWait {
                         mirror,
                         until_seconds_since_the_epoch,
                     }| {
                        format!("{mirror} until {until_seconds_since_the_epoch}")
                    },
                )
                .collect();
            let age = match newest_signature_age {
                Some(age) => format!("signed {} s ago", age.as_secs()),
                None => "of unknown age".to_owned(),
            };
            format!(
                "debar: nothing taken, and image.path is unchanged: every mirror asked to be retried later (seconds since 1970): {}; the current signatures are {age}: {}",
                waits.join(", "),
                versions(databases)
            )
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

fn the_value_is_not_joined(option: &str, next: Option<&str>) -> String {
    let example = next
        .filter(|next| !next.starts_with("--"))
        .unwrap_or("VALUE");
    format!("{option} has no value; join the value to it with =, as in {option}={example}")
}
