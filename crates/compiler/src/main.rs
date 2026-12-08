#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use debar_clamav_signatures::LineOutcome;
use debar_compiler::{CONFINEMENT_LINE_PREFIX, compile_to_files};
use debar_platform::command_line::arguments;
use debar_platform::process::{
    Confinement, MemoryLimit, MissingFilter, NotEnforced, confine_this_process,
    limit_this_process_memory,
};

const USAGE: &str = "usage: debar-compiler --databases DIRECTORY [--databases DIRECTORY]... --image FILE --account FILE\n\
                     [--most-memory BYTES] [--confine [--confinement-required]]\n\
  Compiles every database in each DIRECTORY into the image FILE, and writes an account of every\n\
  database line (compiled, left out, or not yet compiled) to the account FILE as JSON.\n\
  --most-memory limits this process's memory to BYTES before it reads a byte. --confine limits\n\
  it, before it reads a byte, to reading the DIRECTORYs and writing the folders of FILE, with no\n\
  socket and no program started; where the system cannot, it compiles unconfined and says so,\n\
  unless --confinement-required, when it ends without compiling.";

const USAGE_REFUSED: u8 = 2;
const CURRENT_FOLDER: &str = ".";
const CONFINEMENT_REFUSED: u8 = 3;

struct Request {
    databases: Vec<PathBuf>,
    image: PathBuf,
    account: PathBuf,
    most_memory: Option<u64>,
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
        eprintln!("{USAGE}");
        return ExitCode::from(USAGE_REFUSED);
    };
    if let Err(code) = bound_this_process(&request) {
        return code;
    }
    compile(&request.databases, &request.image, &request.account)
}

fn compile(databases: &[PathBuf], image: &Path, account: &Path) -> ExitCode {
    let databases: Vec<&Path> = databases.iter().map(PathBuf::as_path).collect();
    match compile_to_files(&databases, image, account) {
        Ok(compilation) => {
            let compiled: usize = compilation
                .account
                .files
                .iter()
                .map(|file| file.count(LineOutcome::Compiled))
                .sum();
            eprintln!(
                "debar-compiler: {compiled} signatures compiled into {} ({} bytes); account in {}",
                image.display(),
                compilation.image.len(),
                account.display()
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("debar-compiler: {error}");
            ExitCode::FAILURE
        }
    }
}

fn bound_this_process(request: &Request) -> Result<(), ExitCode> {
    if let Some(most_memory) = request.most_memory {
        match limit_this_process_memory(most_memory) {
            Ok(MemoryLimit::Set) => {}
            Ok(MemoryLimit::NotEnforcedHere) => {
                eprintln!("debar-compiler: this system does not enforce a memory limit");
            }
            Err(error) => {
                eprintln!("debar-compiler: {error}");
                return Err(ExitCode::FAILURE);
            }
        }
    }
    if request.confinement == ConfinementAsked::None {
        return Ok(());
    }
    let reading = request.reading();
    let writing = request.writing();
    match confine_this_process(&reading, &writing) {
        Ok(Confinement::Whole { .. }) => {
            eprintln!("{CONFINEMENT_LINE_PREFIX}confined");
            Ok(())
        }
        Ok(Confinement::Partial { not_enforced, .. }) => {
            let not_enforced: Vec<&str> = not_enforced
                .iter()
                .map(|right| not_enforced_name(*right))
                .collect();
            eprintln!(
                "{CONFINEMENT_LINE_PREFIX}partly confined, not enforcing {}",
                not_enforced.join(" and ")
            );
            refuse_unless_optional(request.confinement)
        }
        Ok(Confinement::Unconfined { missing }) => {
            let missing: Vec<&str> = missing.iter().map(|filter| missing_name(*filter)).collect();
            eprintln!(
                "{CONFINEMENT_LINE_PREFIX}unconfined, missing {}",
                missing.join(" and ")
            );
            refuse_unless_optional(request.confinement)
        }
        Err(error) => {
            eprintln!("debar-compiler: {error}");
            Err(ExitCode::FAILURE)
        }
    }
}

fn refuse_unless_optional(asked: ConfinementAsked) -> Result<(), ExitCode> {
    if asked == ConfinementAsked::Required {
        Err(ExitCode::from(CONFINEMENT_REFUSED))
    } else {
        Ok(())
    }
}

fn not_enforced_name(right: NotEnforced) -> &'static str {
    match right {
        NotEnforced::TruncatingFilesOutsideTheFolders => "truncating files outside its folders",
        NotEnforced::SignalsToOtherProcesses => "signals to other processes",
    }
}

fn missing_name(filter: MissingFilter) -> &'static str {
    match filter {
        MissingFilter::FilesystemRules => "filesystem rules",
        MissingFilter::SystemCallFilter => "a system call filter",
    }
}

fn request_from(arguments: Vec<OsString>) -> Option<Request> {
    let mut databases = Vec::new();
    let mut image = None;
    let mut account = None;
    let mut most_memory = None;
    let mut confinement = ConfinementAsked::None;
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
        confinement,
    })
}
