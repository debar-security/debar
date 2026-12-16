#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SCRIPT: &str = "crates/clamav-signatures/fetch-pinned-databases";
const GOOD: &str = "the database as published\n";
const OLD: &str = "a database from before the pin moved\n";

const FAKE_CURL: &str = r#"#!/bin/sh
output=
while [ "$#" -gt 0 ]; do
    case "$1" in --output) output="$2"; shift ;; esac
    shift
done
cat "$FAKE_DOWNLOAD" > "$output"
"#;

struct Fetch {
    root: PathBuf,
    destination: PathBuf,
}

impl Fetch {
    fn new(name: &str) -> Self {
        let root = new_directory(name);
        let part = root.join("part");
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
            .join(SCRIPT);
        write(
            &part.join("fetch-pinned-databases"),
            &fs::read_to_string(script).unwrap_or_else(|error| panic!("{error}")),
        );
        write(
            &part.join("pinned-databases-release"),
            "https://example.org/release\n",
        );
        write(&root.join("good"), GOOD);
        let sum = sha256(&root.join("good"));
        write(
            &part.join("pinned-databases.sha256"),
            &format!("{sum}  main.cvd\n"),
        );
        write(&root.join("bin/curl"), FAKE_CURL);
        make_executable(&root.join("bin/curl"));
        let destination = root.join("databases");
        write(&destination.join("main.cvd"), OLD);
        Self { root, destination }
    }

    fn run(&self, download: &str) -> Output {
        write(&self.root.join("download"), download);
        let path = format!(
            "{}:{}",
            self.root.join("bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        Command::new("sh")
            .arg(self.root.join("part/fetch-pinned-databases"))
            .arg(&self.destination)
            .env("PATH", path)
            .env("FAKE_DOWNLOAD", self.root.join("download"))
            .output()
            .unwrap_or_else(|error| panic!("cannot run the fetch script: {error}"))
    }

    fn database(&self) -> String {
        fs::read_to_string(self.destination.join("main.cvd"))
            .unwrap_or_else(|error| panic!("{error}"))
    }

    fn leftovers_beside_the_destination(&self) -> Vec<String> {
        fs::read_dir(&self.root)
            .unwrap_or_else(|error| panic!("{error}"))
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("databases."))
            .collect()
    }
}

#[test]
fn a_download_that_fails_its_checksum_leaves_the_databases_in_place() {
    let fetch = Fetch::new("corrupt");

    let output = fetch.run("cut short");

    assert!(!output.status.success(), "{output:?}");
    assert_eq!(fetch.database(), OLD);
    assert_eq!(
        fetch.leftovers_beside_the_destination(),
        Vec::<String>::new()
    );
}

#[test]
fn a_download_that_passes_its_checksum_replaces_the_databases() {
    let fetch = Fetch::new("whole");

    let output = fetch.run(GOOD);

    assert!(output.status.success(), "{output:?}");
    assert_eq!(fetch.database(), GOOD);
    assert_eq!(
        fetch.leftovers_beside_the_destination(),
        Vec::<String>::new()
    );
}

fn sha256(path: &Path) -> String {
    let output = Command::new("sh")
        .arg("-c")
        .arg("if command -v sha256sum >/dev/null; then sha256sum \"$1\"; else shasum -a 256 \"$1\"; fi")
        .arg("sh")
        .arg(path)
        .output()
        .unwrap_or_else(|error| panic!("{error}"));
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned()
}

fn write(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap_or_else(|error| panic!("{error}"));
    }
    fs::write(path, contents).unwrap_or_else(|error| panic!("{error}"));
}

fn new_directory(name: &str) -> PathBuf {
    for attempt in 0..1000_u32 {
        let directory = std::env::temp_dir().join(format!(
            "debar-fetch-{}-{attempt}-{name}",
            std::process::id()
        ));
        match fs::create_dir(&directory) {
            Ok(()) => return directory,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("cannot create {}: {error}", directory.display()),
        }
    }
    panic!("no unused directory name for {name}");
}

#[cfg(unix)]
fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    assert!(fs::set_permissions(path, fs::Permissions::from_mode(0o755)).is_ok());
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) {}
