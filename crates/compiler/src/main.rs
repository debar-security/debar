#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use debar_clamav_signatures::LineOutcome;
use debar_compiler::{
    CATALOGUES_LINE_PREFIX, CONFINEMENT_LINE_PREFIX, CertificateDatesRule, CompileBounds,
    CompileError, CompileRules, DatabaseValidityMoment, ExpiredCertificates,
    INDICATORS_LINE_PREFIX, MOST_FILES_NAMED, OUTPUTS_LEFT, Outputs, UnsupportedSignatures,
    WhenUnfinished, compile_to_files, files_not_read, unfinished_list,
};
use debar_image::{
    DEFAULT_PROGRAM_PROOF_DATABASE_STEPS, DEFAULT_SECURITY_CATALOGUE_STEPS, ProgramProofBounds,
    first_and_how_many_more,
};
use debar_platform::clock::seconds_since_the_epoch_now;
use debar_platform::command_line::arguments;
use debar_platform::process::{
    Confinement, FileSizeLimit, MemoryLimit, MissingFilter, confine_this_process,
    limit_each_file_this_process_writes, limit_this_process_memory,
};
use debar_platform::standard_streams::say_if_anyone_listens;
use debar_platform::terminal::terminal_safe;

const USAGE: &str = "usage: debar-compiler --databases DIRECTORY [--databases DIRECTORY]... --image FILE --account FILE\n\
                     [--most-memory BYTES] [--most-file-bytes BYTES] [--confine [--confinement-required]]\n\
                     [--program-proof-database-steps COUNT] [--security-catalogue-steps COUNT]\n\
                     [--skip-unsupported-signatures] [--allow-expired-database-certificates]\n\
  Compiles every database in each DIRECTORY into the image FILE, and writes an account of every\n\
  database line (compiled, left out, or not yet compiled) to the account FILE as JSON.\n\
  Where no database lists a file magic, files are typed by the signature format's default types, and\n\
  it says so; a file-type database none of whose entries loads is refused.\n\
  A set of databases that holds no signature is refused, and so are signatures of the operator's own\n\
  that Debar does not support, a signature program it cannot run yet among them;\n\
  --skip-unsupported-signatures compiles without them, and every scan\n\
  result names the files they were in.\n\
  A database signed with a certificate that has expired, or is not valid yet, by this machine's clock\n\
  is refused; --allow-expired-database-certificates compiles it all the same, and says so.\n\
  --most-memory limits this process's memory to BYTES before it reads a byte. --most-file-bytes\n\
  refuses an image or account larger than BYTES, and limits each file this process writes to it.\n\
  --confine makes the image and account files first, then limits it, before it reads a byte, to\n\
  reading the DIRECTORYs and writing the files it made, creating none, with no socket and no\n\
  program started; where the system cannot, it compiles unconfined and says so,\n\
  unless --confinement-required, when it ends without compiling.\n\
  --program-proof-database-steps bounds the proofs that signature programs are inert, as\n\
  update.program-proof-database-steps does; a program whose proof would pass its share is not proven inert.\n\
  --security-catalogue-steps bounds the work that verifies and reads one security catalogue, as\n\
  update.security-catalogue-steps does; a catalogue that would take more trusts nothing.";

const USAGE_REFUSED: u8 = 2;
const CURRENT_FOLDER: &str = ".";
const CONFINEMENT_REFUSED: u8 = 3;
const LARGER_THAN_ALLOWED: u8 = 4;

struct Request {
    databases: Vec<PathBuf>,
    image: PathBuf,
    account: PathBuf,
    most_memory: Option<u64>,
    most_file_bytes: Option<u64>,
    rules: CompileRules,
    confinement: ConfinementAsked,
}

impl Request {
    fn reading(&self) -> Vec<&Path> {
        self.databases.iter().map(PathBuf::as_path).collect()
    }

    fn writing(&self) -> Vec<&Path> {
        [&self.image, &self.account]
            .into_iter()
            .filter_map(|file| file.parent())
            .map(|folder| {
                if folder.as_os_str().is_empty() {
                    Path::new(CURRENT_FOLDER)
                } else {
                    folder
                }
            })
            .collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConfinementAsked {
    None,
    WhereAvailable,
    Required,
}

fn main() -> ExitCode {
    let Some(request) = request_from(arguments()) else {
        say_if_anyone_listens(USAGE);
        return ExitCode::from(USAGE_REFUSED);
    };
    if let Err(code) = limit_this_process(&request) {
        return code;
    }
    let outputs = match Outputs::prepare(&request.image, &request.account) {
        Ok(outputs) => outputs,
        Err(error) => {
            say(&error);
            return ExitCode::FAILURE;
        }
    };
    match confine_unless_asked_not_to(&request) {
        Ok(when_unfinished) => compile(&request, outputs, when_unfinished),
        Err(Refused {
            code,
            when_unfinished,
        }) => {
            end_without_compiling(outputs, when_unfinished);
            code
        }
    }
}

struct Refused {
    code: ExitCode,
    when_unfinished: WhenUnfinished,
}

fn end_without_compiling(outputs: Outputs, when_unfinished: WhenUnfinished) {
    match when_unfinished {
        WhenUnfinished::RemoveThem => {
            if let Err(removal) = outputs.abandon() {
                say(&format!(
                    "its unfinished outputs could not be removed: {removal}"
                ));
            }
        }
        WhenUnfinished::LeaveThem => say(&format!("{OUTPUTS_LEFT}{}", outputs.unfinished_files())),
    }
}

fn compile(request: &Request, outputs: Outputs, when_unfinished: WhenUnfinished) -> ExitCode {
    let (image, account) = (&request.image, &request.account);
    match compile_to_files(
        &request.reading(),
        request.rules,
        outputs,
        request.most_file_bytes,
        when_unfinished,
    ) {
        Ok(compilation) => {
            let compiled: usize = compilation
                .account
                .files
                .iter()
                .map(|file| file.count(LineOutcome::Compiled))
                .sum();
            say(&format!(
                "{compiled} signatures compiled into {} ({} bytes); account in {}",
                image.display(),
                compilation.image.len(),
                account.display()
            ));
            let not_read = files_not_read(&compilation.account);
            if !not_read.is_empty() {
                say(&format!(
                    "not read, since their names are no database's: {}",
                    first_and_how_many_more(&not_read, MOST_FILES_NAMED)
                ));
            }
            for allowed in &compilation.account.allowed_out_of_date {
                say(allowed);
            }
            for switched in &compilation.account.switched_off {
                say(switched);
            }
            for damaged in &compilation.account.damaged {
                say(&format!("{INDICATORS_LINE_PREFIX}{damaged}"));
            }
            let without_a_hash = &compilation.account.without_a_hash;
            if !without_a_hash.is_empty() {
                say(&format!(
                    "{INDICATORS_LINE_PREFIX}no hash of a file is read from {}, so nothing there detects",
                    first_and_how_many_more(without_a_hash, MOST_FILES_NAMED)
                ));
            }
            for catalogue in &compilation.account.catalogues_not_trusted {
                say(&format!("{CATALOGUES_LINE_PREFIX}{catalogue}"));
            }
            let left_out = compilation.account.signatures_left_out();
            if !left_out.is_empty() {
                say(&format!(
                    "the image is compiled without the signatures of {}; every scan result says so, and the account lists each",
                    first_and_how_many_more(&left_out, MOST_FILES_NAMED)
                ));
            }
            let needed = &compilation.settings_every_signature_needs;
            if !needed.is_empty() {
                say(&format!(
                    "nothing here detects under the default settings: every signature needs {} turned on",
                    needed.join(" or ")
                ));
            }
            if compilation.account.uses_the_default_file_types() {
                say(
                    &"no database lists a file magic, so the signature format's default types are used",
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            let code = if error.is_larger_than_allowed() {
                ExitCode::from(LARGER_THAN_ALLOWED)
            } else {
                ExitCode::FAILURE
            };
            say_why_it_failed(&error);
            code
        }
    }
}

fn say_why_it_failed(error: &CompileError) {
    match error {
        CompileError::OutputsLeft { error, left } => {
            say(error);
            say(&format!("{OUTPUTS_LEFT}{}", unfinished_list(left)));
        }
        error => say(error),
    }
}

fn limit_this_process(request: &Request) -> Result<(), ExitCode> {
    if let Some(most_memory) = request.most_memory {
        match limit_this_process_memory(most_memory) {
            Ok(MemoryLimit::Set) => {}
            Ok(MemoryLimit::NotEnforcedHere) => {
                say(&"this system does not enforce a memory limit");
            }
            Err(error) => {
                say(&error);
                return Err(ExitCode::FAILURE);
            }
        }
    }
    if let Some(most_bytes) = request.most_file_bytes {
        match limit_each_file_this_process_writes(most_bytes) {
            Ok(FileSizeLimit::Set) => {}
            Ok(FileSizeLimit::NotEnforcedHere) => {
                say(&"this system does not enforce a file-size limit");
            }
            Err(error) => {
                say(&error);
                return Err(ExitCode::FAILURE);
            }
        }
    }
    Ok(())
}

fn confine_unless_asked_not_to(request: &Request) -> Result<WhenUnfinished, Refused> {
    if request.confinement == ConfinementAsked::None {
        return Ok(WhenUnfinished::RemoveThem);
    }
    let reading = request.reading();
    let writing = request.writing();
    match confine_this_process(&reading, &writing) {
        Ok(Confinement::Whole { .. }) => {
            say_if_anyone_listens(&format!("{CONFINEMENT_LINE_PREFIX}confined"));
            Ok(WhenUnfinished::LeaveThem)
        }
        Ok(Confinement::Unconfined { missing }) => {
            let when_unfinished = if missing.contains(&MissingFilter::SystemCallFilter) {
                WhenUnfinished::RemoveThem
            } else {
                WhenUnfinished::LeaveThem
            };
            let missing: Vec<&str> = missing.iter().map(|filter| missing_name(*filter)).collect();
            say_if_anyone_listens(&format!(
                "{CONFINEMENT_LINE_PREFIX}unconfined, missing {}",
                missing.join(" and ")
            ));
            refuse_unless_optional(request.confinement, when_unfinished)
        }
        Err(error) => {
            say(&error);
            Err(Refused {
                code: ExitCode::FAILURE,
                when_unfinished: WhenUnfinished::RemoveThem,
            })
        }
    }
}

fn refuse_unless_optional(
    asked: ConfinementAsked,
    when_unfinished: WhenUnfinished,
) -> Result<WhenUnfinished, Refused> {
    if asked == ConfinementAsked::Required {
        Err(Refused {
            code: ExitCode::from(CONFINEMENT_REFUSED),
            when_unfinished,
        })
    } else {
        Ok(when_unfinished)
    }
}

fn missing_name(filter: MissingFilter) -> &'static str {
    match filter {
        MissingFilter::FilesystemRules => "filesystem rules",
        MissingFilter::InheritedDescriptorClosing => "the closing of inherited descriptors",
        MissingFilter::SystemCallFilter => "a system call filter",
    }
}

fn request_from(arguments: Vec<OsString>) -> Option<Request> {
    let mut databases = Vec::new();
    let mut image = None;
    let mut account = None;
    let mut most_memory = None;
    let mut most_file_bytes = None;
    let mut proof_database_steps = None;
    let mut catalogue_steps = None;
    let mut confinement = ConfinementAsked::None;
    let mut unsupported = UnsupportedSignatures::Refuse;
    let mut expired = ExpiredCertificates::Refuse;
    let mut arguments = arguments.into_iter();
    while let Some(flag) = arguments.next() {
        match flag.to_str()? {
            "--confine" if confinement == ConfinementAsked::None => {
                confinement = ConfinementAsked::WhereAvailable;
                continue;
            }
            "--confinement-required" if confinement == ConfinementAsked::WhereAvailable => {
                confinement = ConfinementAsked::Required;
                continue;
            }
            "--skip-unsupported-signatures" if unsupported == UnsupportedSignatures::Refuse => {
                unsupported = UnsupportedSignatures::Skip;
                continue;
            }
            "--allow-expired-database-certificates" if expired == ExpiredCertificates::Refuse => {
                expired = ExpiredCertificates::Allow;
                continue;
            }
            _ => {}
        }
        let value = arguments.next()?;
        match flag.to_str()? {
            "--databases" => databases.push(PathBuf::from(value)),
            "--image" if image.is_none() => image = Some(PathBuf::from(value)),
            "--account" if account.is_none() => account = Some(PathBuf::from(value)),
            "--most-memory" if most_memory.is_none() => {
                most_memory = Some(value.to_str()?.parse().ok()?);
            }
            "--most-file-bytes" if most_file_bytes.is_none() => {
                most_file_bytes = Some(value.to_str()?.parse().ok()?);
            }
            "--program-proof-database-steps" if proof_database_steps.is_none() => {
                proof_database_steps = Some(value.to_str()?.parse().ok()?);
            }
            "--security-catalogue-steps" if catalogue_steps.is_none() => {
                catalogue_steps = Some(value.to_str()?.parse().ok()?);
            }
            _ => return None,
        }
    }
    if databases.is_empty() {
        return None;
    }
    Some(Request {
        databases,
        image: image?,
        account: account?,
        most_memory,
        most_file_bytes,
        rules: CompileRules {
            bounds: CompileBounds {
                program_proofs: ProgramProofBounds {
                    steps_per_database: proof_database_steps
                        .unwrap_or(DEFAULT_PROGRAM_PROOF_DATABASE_STEPS),
                },
                steps_per_catalogue: catalogue_steps.unwrap_or(DEFAULT_SECURITY_CATALOGUE_STEPS),
            },
            unsupported,
            dates: CertificateDatesRule {
                moment: DatabaseValidityMoment {
                    seconds_since_the_epoch: seconds_since_the_epoch_now(),
                },
                expired,
            },
        },
        confinement,
    })
}

fn say(message: &impl fmt::Display) {
    say_if_anyone_listens(&format!(
        "debar-compiler: {}",
        terminal_safe(&message.to_string())
    ));
}
