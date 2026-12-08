#![forbid(unsafe_code)]

use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use debar_platform::process::{confine_this_process, limit_this_process_memory};

const NOT_UNDERSTOOD: u8 = 2;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    probe(&words).unwrap_or(ExitCode::from(NOT_UNDERSTOOD))
}

fn probe(words: &[&str]) -> Option<ExitCode> {
    match words {
        ["exit", code] => Some(ExitCode::from(code.parse::<u8>().ok()?)),
        ["abort"] => std::process::abort(),
        ["leave-a-writer"] => {
            std::process::Command::new("/bin/sleep")
                .arg("600")
                .spawn()
                .ok()?;
            Some(ExitCode::SUCCESS)
        }
        ["wait-forever"] => loop {
            std::thread::sleep(Duration::from_secs(60));
        },
        ["write-error-output", bytes] => {
            let line = vec![b'x'; bytes.parse().ok()?];
            let _ = std::io::stderr().write_all(&line);
            Some(ExitCode::SUCCESS)
        }
        ["report-inheritance"] => {
            report(&format!("environment {}", std::env::vars_os().count()));
            report(&format!("descriptors {}", open_descriptors()?.join(",")));
            Some(ExitCode::SUCCESS)
        }
        ["allocate", limit, bytes] => {
            let limit = limit_this_process_memory(limit.parse().ok()?).ok()?;
            report(&format!("limit {limit:?}"));
            let mut held: Vec<u8> = Vec::new();
            let outcome = match held.try_reserve_exact(bytes.parse().ok()?) {
                Ok(()) => "allocated",
                Err(_) => "refused",
            };
            report(outcome);
            Some(ExitCode::SUCCESS)
        }
        ["confined", reading, writing, outside] => {
            confined(Path::new(reading), Path::new(writing), Path::new(outside))
        }
        _ => None,
    }
}

fn confined(reading: &Path, writing: &Path, outside: &Path) -> Option<ExitCode> {
    let confinement = confine_this_process(&[reading], &[writing]).ok()?;
    report(&format!("confinement {confinement:?}"));
    attempt("read inside", std::fs::read(reading.join("given")).is_ok());
    attempt(
        "write inside",
        std::fs::write(writing.join("made"), b"made").is_ok(),
    );
    attempt("read outside", std::fs::read(outside).is_ok());
    attempt(
        "write where only reading is allowed",
        std::fs::write(reading.join("made"), b"made").is_ok(),
    );
    attempt(
        "open a socket",
        std::net::TcpListener::bind("127.0.0.1:0").is_ok(),
    );
    attempt(
        "start a program",
        std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("true")
            .status()
            .is_ok(),
    );
    Some(ExitCode::SUCCESS)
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

fn open_descriptors() -> Option<Vec<String>> {
    let listing = if Path::new("/proc/self/fd").is_dir() {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    let mut descriptors: Vec<u32> = std::fs::read_dir(listing)
        .ok()?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    descriptors.sort_unstable();
    Some(descriptors.iter().map(ToString::to_string).collect())
}
