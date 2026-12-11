#![forbid(unsafe_code)]

mod scan_exit_codes;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;
#[cfg(feature = "rlsf")]
#[global_allocator]
static GLOBAL: rlsf::GlobalTlsf = rlsf::GlobalTlsf::new();

use std::cell::Cell;
use std::ffi::OsString;
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use debar::command_line::{arguments, environment_variables};
use debar::confinement::{
    Confinement, InheritedDescriptors, MissingFilter, ScannerReach,
    close_the_inherited_descriptors, confine_this_scanner,
};
use debar::update::{
    CompileConfinement, DatabaseRecord, Publication, SignedTime, UnaccountedImage, UpdateOutcome,
    update_from_folder,
};
use debar::{
    Continue, EffectiveSettings, FileResult, GivenSettings, Image, Listing, Outcome, OutputFormat,
    Provenance, Scanner, json_line, run_measuring_tool, settings_listing, terminal_safe, text_line,
};
use scan_exit_codes::{ScanEnd, scan_exit_code};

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
    run_measuring_tool(&arguments)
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
    let confinement_required = scanner.settings().confinement_required();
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
        private_spill_directory: private_spill_directory.as_ref(),
        named: paths,
        inherited,
        confinement_required,
    };
    if let InheritedDescriptors::LeftOpen { reason } = inherited {
        eprintln!("debar: {}", terminal_safe(reason));
    }
    match confine_this_scanner(&reach) {
        Ok(Confinement::Whole { .. }) => Ok(()),
        Ok(Confinement::Unconfined { missing }) if confinement_required => Err(format!(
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
        Err(error) if confinement_required => Err(format!(
            "refusing to scan unconfined: {error}; set confinement.required to false to scan unconfined"
        )),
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
    match update_from_folder(&effective, &from, unaccounted) {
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
                    effective.image_path().display()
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
            replaced_unreadable_image,
        })
        | UpdateOutcome::PublishedWithWarnings {
            publication:
                Publication {
                    generation,
                    databases,
                    confinement,
                    replaced_unreadable_image,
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

fn the_value_is_not_joined(option: &str, next: Option<&str>) -> String {
    let example = next
        .filter(|next| !next.starts_with("--"))
        .unwrap_or("VALUE");
    format!("{option} has no value; join the value to it with =, as in {option}={example}")
}
