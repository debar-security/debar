#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use debar_platform::process::{confine_this_process, limit_this_process_memory};

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["exit", code] => ExitCode::from(code.parse::<u8>().unwrap()),
        ["abort"] => std::process::abort(),
        ["wait-forever"] => loop {
            std::thread::sleep(Duration::from_secs(60));
        },
        ["write-error-output", bytes] => {
            let line = vec![b'x'; bytes.parse().unwrap()];
            let _ = std::io::stderr().write_all(&line);
            ExitCode::SUCCESS
        }
        ["report-inheritance"] => {
            report(&format!("environment {}", std::env::vars_os().count()));
            report(&format!("descriptors {}", open_descriptors().join(",")));
            ExitCode::SUCCESS
        }
        ["allocate", limit, bytes] => {
            let limit = limit_this_process_memory(limit.parse().unwrap()).unwrap();
            report(&format!("limit {limit:?}"));
            let mut held: Vec<u8> = Vec::new();
            let outcome = match held.try_reserve_exact(bytes.parse().unwrap()) {
                Ok(()) => "allocated",
                Err(_) => "refused",
            };
            report(outcome);
            ExitCode::SUCCESS
        }
        ["confined", reading, writing, outside] => {
            let confinement =
                confine_this_process(&[Path::new(reading)], &[Path::new(writing)]).unwrap();
            report(&format!("confinement {confinement:?}"));
            let reading = Path::new(reading);
            let writing = Path::new(writing);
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
            ExitCode::SUCCESS
        }
        _ => ExitCode::from(2),
    }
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

fn open_descriptors() -> Vec<String> {
    let listing = if Path::new("/proc/self/fd").is_dir() {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    let mut descriptors: Vec<u32> = std::fs::read_dir(listing)
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    descriptors.sort_unstable();
    descriptors.iter().map(ToString::to_string).collect()
}
