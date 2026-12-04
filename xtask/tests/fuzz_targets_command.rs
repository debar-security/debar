#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const REGISTERED_TARGET: &str = "fuzz/fuzz_targets/registered.rs";
const UNREGISTERED_TARGET: &str = "fuzz/fuzz_targets/unregistered.rs";
const A_TARGET: &str = "#![forbid(unsafe_code)]
#![no_main]

fn fuzzed(data: &[u8]) {
    assert!(data.len() < usize::MAX);
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
";
const FAKE_CARGO: &str = "#!/bin/sh
echo \"$@\" >> \"$CARGO_LOG\"
if [ \"$1\" = metadata ]; then exec \"$REAL_CARGO\" \"$@\"; fi
";

struct Repository {
    root: PathBuf,
    cargo_log: PathBuf,
}

impl Repository {
    fn with_targets(name: &str, targets: &[&str]) -> Self {
        Self::with_fuzz_manifest(name, targets, &fuzz_manifest())
    }

    fn with_fuzz_manifest(name: &str, targets: &[&str], fuzz_manifest: &str) -> Self {
        let root = new_directory(name);
        let repository = Self {
            cargo_log: root.join("cargo.log"),
            root,
        };
        repository.write("Cargo.toml", &workspace_manifest());
        repository.write("rust-toolchain.toml", "[toolchain]\nchannel = \"1.90.0\"\n");
        repository.write("fuzz/Cargo.toml", fuzz_manifest);
        repository.write("fuzz/src/lib.rs", "#![forbid(unsafe_code)]\n");
        repository.write("xtask/Cargo.toml", "");
        for target in targets {
            repository.write(target, A_TARGET);
        }
        repository.write("bin/cargo", FAKE_CARGO);
        let git = |arguments: &[&str]| {
            let status = hermetic(Command::new("git").args(arguments))
                .current_dir(&repository.root)
                .status()
                .is_ok_and(|status| status.success());
            assert!(status, "git {arguments:?}");
        };
        git(&["init", "-q"]);
        git(&["add", "-A", "--", ".", ":!bin", ":!cargo.log"]);
        repository
    }

    fn write(&self, relative: &str, text: &str) {
        let path = self.root.join(relative);
        let parent = path.parent().map(Path::to_path_buf);
        assert!(
            parent.is_some_and(|parent| std::fs::create_dir_all(parent).is_ok())
                && std::fs::write(&path, text).is_ok(),
            "writing {relative}"
        );
        if relative.starts_with("bin/") {
            make_executable(&path);
        }
    }

    fn run_fuzz_targets(&self) -> Output {
        self.run_fuzz_targets_in(&self.root)
    }

    fn run_fuzz_targets_in(&self, directory: &Path) -> Output {
        let path = std::env::var("PATH").unwrap_or_default();
        hermetic(Command::new(env!("CARGO_BIN_EXE_xtask")).arg("fuzz-targets"))
            .current_dir(directory)
            .env(
                "PATH",
                format!("{}:{path}", self.root.join("bin").display()),
            )
            .env("REAL_CARGO", std::env::var("CARGO").unwrap_or_default())
            .env("CARGO_LOG", &self.cargo_log)
            .output()
            .unwrap_or_else(|error| panic!("cannot run xtask: {error}"))
    }

    fn cargo_invocations(&self) -> String {
        std::fs::read_to_string(&self.cargo_log).unwrap_or_default()
    }

    fn toolchain_invocations(&self) -> String {
        let mut calls = String::new();
        for line in self.cargo_invocations().lines() {
            if line.starts_with('+') {
                calls.push_str(line);
                calls.push('\n');
            }
        }
        calls
    }
}

impl Drop for Repository {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn new_directory(name: &str) -> PathBuf {
    for attempt in 0..1000_u32 {
        let directory = std::env::temp_dir().join(format!(
            "debar-xtask-{}-{attempt}-{name}",
            std::process::id()
        ));
        match std::fs::create_dir(&directory) {
            Ok(()) => return directory,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("cannot create {}: {error}", directory.display()),
        }
    }
    panic!("no unused directory name for {name}");
}

fn hermetic(command: &mut Command) -> &mut Command {
    for (name, _) in std::env::vars() {
        if name.starts_with("GIT_") {
            command.env_remove(name);
        }
    }
    command.env("GIT_CONFIG_GLOBAL", "/dev/null")
}

#[cfg(unix)]
fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    assert!(std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).is_ok());
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) {}

fn between<'a>(text: &'a str, from: &str, to: &str) -> &'a str {
    let start = text
        .find(from)
        .unwrap_or_else(|| panic!("the repository's manifest holds {from}"));
    let rest = text.get(start..).unwrap_or_default();
    let end = rest.find(to).unwrap_or(rest.len());
    rest.get(..end).unwrap_or_default()
}

fn workspace_manifest() -> String {
    let real = include_str!("../../Cargo.toml");
    let without_members = real.replace(between(real, "members = [", "]\n"), "members = [");
    let dependencies = between(&without_members, "[workspace.dependencies]", "\n[");
    without_members.replace(dependencies, "")
}

fn fuzz_manifest() -> String {
    let real = include_str!("../../fuzz/Cargo.toml");
    let header = between(real, "[package]", "[dependencies]");
    let lints = between(real, "[lints.rust]", "[[bin]]");
    format!(
        "{header}[dependencies]\n\n[workspace]\nmembers = [\".\"]\n\n{lints}[[bin]]\nname = \"registered\"\npath = \"fuzz_targets/registered.rs\"\ntest = false\ndoc = false\nbench = false\n"
    )
}

#[test]
fn a_fuzz_target_the_manifest_does_not_register_is_refused_before_cargo_runs() {
    let repository =
        Repository::with_targets("unregistered", &[REGISTERED_TARGET, UNREGISTERED_TARGET]);

    let outcome = repository.run_fuzz_targets();

    assert!(!outcome.status.success());
    let reason = String::from_utf8_lossy(&outcome.stderr);
    assert!(
        reason.contains(UNREGISTERED_TARGET) && reason.contains("does not declare"),
        "{reason}"
    );
    assert_eq!(repository.toolchain_invocations(), "");
}

#[test]
fn a_fuzz_workspace_whose_targets_are_all_registered_goes_on_to_run_cargo() {
    let repository = Repository::with_targets("registered", &[REGISTERED_TARGET]);

    let outcome = repository.run_fuzz_targets();

    let reason = String::from_utf8_lossy(&outcome.stderr);
    assert!(outcome.status.success(), "{reason}");
    assert_eq!(
        repository.toolchain_invocations(),
        "+1.90.0 fmt --check\n\
         +1.90.0 clippy --all-targets --locked -- -D warnings\n\
         +1.90.0 test --lib --locked\n"
    );
}

#[test]
fn a_fuzz_manifest_whose_lints_leave_the_workspace_copy_is_refused_before_cargo_runs() {
    let relaxed = fuzz_manifest().replace("unwrap_used = \"deny\"", "unwrap_used = \"allow\"");
    let repository =
        Repository::with_fuzz_manifest("relaxed-lints", &[REGISTERED_TARGET], &relaxed);

    let outcome = repository.run_fuzz_targets();

    assert!(!outcome.status.success());
    let reason = String::from_utf8_lossy(&outcome.stderr);
    assert!(reason.contains("debar-fuzz"), "{reason}");
    assert_eq!(repository.toolchain_invocations(), "");
}

#[test]
fn a_nested_repository_is_no_root_and_is_refused_by_name_before_cargo_runs() {
    let repository = Repository::with_targets("nested", &[REGISTERED_TARGET]);
    let nested = repository.root.join("study");
    assert!(std::fs::create_dir_all(&nested).is_ok());
    let initialised = hermetic(Command::new("git").args(["init", "-q"]))
        .current_dir(&nested)
        .status()
        .is_ok_and(|status| status.success());
    assert!(initialised);

    let outcome = repository.run_fuzz_targets_in(&nested);

    assert!(!outcome.status.success());
    let reason = String::from_utf8_lossy(&outcome.stderr);
    assert!(
        reason.contains("xtask/Cargo.toml") && reason.contains("study"),
        "{reason}"
    );
    assert_eq!(repository.cargo_invocations(), "");
}

#[test]
fn a_checkout_whose_directory_name_ends_in_a_space_is_checked_as_itself() {
    let _sibling = Repository::with_targets("spaced", &[REGISTERED_TARGET, UNREGISTERED_TARGET]);
    let repository = Repository::with_targets("spaced ", &[REGISTERED_TARGET]);

    let outcome = repository.run_fuzz_targets();

    let reason = String::from_utf8_lossy(&outcome.stderr);
    assert!(outcome.status.success(), "{reason}");
}

#[cfg(unix)]
#[test]
fn a_checkout_whose_directory_name_ends_in_a_carriage_return_is_checked_as_itself() {
    let _sibling = Repository::with_targets("returned", &[REGISTERED_TARGET, UNREGISTERED_TARGET]);
    let repository = Repository::with_targets("returned\r", &[REGISTERED_TARGET]);

    let outcome = repository.run_fuzz_targets();

    let reason = String::from_utf8_lossy(&outcome.stderr);
    assert!(outcome.status.success(), "{reason}");
}
