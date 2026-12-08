#![forbid(unsafe_code)]

use std::io::Write as _;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::Duration;

use debar_platform::process::{
    confine_this_process, limit_each_file_this_process_writes, limit_this_process_memory,
};

const NOT_UNDERSTOOD: u8 = 2;
const SETUP_FAILED: u8 = 1;

enum ProbeError {
    NotUnderstood,
    Setup { step: &'static str, cause: String },
}

fn setup<E: std::fmt::Display>(step: &'static str) -> impl FnOnce(E) -> ProbeError {
    move |cause| ProbeError::Setup {
        step,
        cause: cause.to_string(),
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match probe(&words) {
        Ok(code) => code,
        Err(ProbeError::NotUnderstood) => ExitCode::from(NOT_UNDERSTOOD),
        Err(ProbeError::Setup { step, cause }) => {
            report(&format!("cannot {step}: {cause}"));
            ExitCode::from(SETUP_FAILED)
        }
    }
}

fn number<T: std::str::FromStr>(word: &str) -> Result<T, ProbeError> {
    word.parse().map_err(|_| ProbeError::NotUnderstood)
}

fn probe(words: &[&str]) -> Result<ExitCode, ProbeError> {
    match words {
        ["exit", code] => Ok(ExitCode::from(number::<u8>(code)?)),
        ["abort"] => std::process::abort(),
        ["leave-a-writer"] => {
            let descendant = sleeper().spawn().map_err(setup("start a descendant"))?;
            report(&format!("descendant {}", descendant.id()));
            Ok(ExitCode::SUCCESS)
        }
        ["leave-a-writer-and-wait"] => {
            let descendant = sleeper().spawn().map_err(setup("start a descendant"))?;
            report(&format!("descendant {}", descendant.id()));
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
        ["start-a-session"] => {
            let started = Command::new("/usr/bin/setsid")
                .arg("/bin/true")
                .stderr(std::process::Stdio::null())
                .status()
                .map_err(setup("start setsid"))?;
            attempt("start a session", started.success());
            Ok(ExitCode::SUCCESS)
        }
        ["leave-the-group"] => {
            match sleeper().process_group(0).spawn() {
                Ok(descendant) => report(&format!("leave the group: done {}", descendant.id())),
                Err(_) => report("leave the group: refused"),
            }
            Ok(ExitCode::SUCCESS)
        }
        ["wait-forever"] => loop {
            std::thread::sleep(Duration::from_secs(60));
        },
        ["write-forever"] => loop {
            let _ = std::io::stderr().write_all(&[b'x'; 4096]);
        },
        ["write-error-output", bytes] => {
            let line = vec![b'x'; number(bytes)?];
            let _ = std::io::stderr().write_all(&line);
            Ok(ExitCode::SUCCESS)
        }
        ["report-inheritance"] => {
            report(&format!("environment {}", std::env::vars_os().count()));
            report(&format!("descriptors {}", open_descriptors()?.join(",")));
            Ok(ExitCode::SUCCESS)
        }
        ["allocate", limit, bytes] => {
            let limit = limit_this_process_memory(number(limit)?)
                .map_err(setup("limit this process's memory"))?;
            report(&format!("limit {limit:?}"));
            let mut held: Vec<u8> = Vec::new();
            let outcome = match held.try_reserve_exact(number(bytes)?) {
                Ok(()) => "allocated",
                Err(_) => "refused",
            };
            report(outcome);
            Ok(ExitCode::SUCCESS)
        }
        ["write-a-file", limit, bytes, path] => {
            let limit = limit_each_file_this_process_writes(number(limit)?)
                .map_err(setup("limit the files this process writes"))?;
            report(&format!("limit {limit:?}"));
            let content = vec![b'x'; number(bytes)?];
            let written =
                std::fs::File::create_new(path).and_then(|mut file| file.write_all(&content));
            report(match written {
                Ok(()) => "written",
                Err(error) if error.kind() == std::io::ErrorKind::FileTooLarge => "too large",
                Err(_) => "failed",
            });
            Ok(ExitCode::SUCCESS)
        }
        ["confined", reading, writing, outside] => {
            confined(Path::new(reading), Path::new(writing), Path::new(outside))
        }
        _ => Err(ProbeError::NotUnderstood),
    }
}

fn sleeper() -> Command {
    let mut command = Command::new("/bin/sleep");
    command.arg("600");
    command
}

fn confined(reading: &Path, writing: &Path, outside: &Path) -> Result<ExitCode, ProbeError> {
    let confinement =
        confine_this_process(&[reading], &[writing]).map_err(setup("confine this process"))?;
    report(&format!("confinement {confinement:?}"));
    attempt("read inside", std::fs::read(reading.join("given")).is_ok());
    attempt("write inside", made(&writing.join("made")).is_ok());
    attempt("read outside", std::fs::read(outside).is_ok());
    attempt(
        "write where only reading is allowed",
        made(&reading.join("made")).is_ok(),
    );
    attempt(
        "change a file's permissions",
        std::fs::set_permissions(
            writing.join("made"),
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .is_ok(),
    );
    attempt(
        "truncate a file",
        std::fs::write(writing.join("made"), b"").is_ok(),
    );
    attempt(
        "open a socket",
        std::net::TcpListener::bind("127.0.0.1:0").is_ok(),
    );
    attempt(
        "start a program",
        Command::new("/bin/sh")
            .arg("-c")
            .arg("true")
            .status()
            .is_ok(),
    );
    Ok(ExitCode::SUCCESS)
}

fn made(path: &Path) -> std::io::Result<()> {
    std::fs::File::create_new(path)?.write_all(b"made")
}

fn attempt(what: &str, succeeded: bool) {
    report(&format!(
        "{what}: {}",
        if succeeded { "done" } else { "refused" }
    ));
}

fn report(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

fn open_descriptors() -> Result<Vec<String>, ProbeError> {
    let listing = if Path::new("/proc/self/fd").is_dir() {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    let mut descriptors = Vec::new();
    for entry in std::fs::read_dir(listing).map_err(setup("list this process's descriptors"))? {
        let name = entry
            .map_err(setup("read an entry of this process's descriptors"))?
            .file_name();
        let descriptor: u32 = name
            .to_str()
            .and_then(|name| name.parse().ok())
            .ok_or_else(|| ProbeError::Setup {
                step: "read a descriptor's number",
                cause: format!("{} is not a number", name.display()),
            })?;
        descriptors.push(descriptor);
    }
    descriptors.sort_unstable();
    Ok(descriptors.iter().map(ToString::to_string).collect())
}
