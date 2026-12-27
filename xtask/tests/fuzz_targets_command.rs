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
case \"$PWD\" in */fuzz) echo \"$@\" >> \"$CARGO_FUZZ_LOG\";; esac
case \" $* \" in *\" fuzz/Cargo.toml \"*) echo \"$@\" >> \"$CARGO_FUZZ_LOG\";; esac
if [ \"$1\" = metadata ]; then exec \"$REAL_CARGO\" \"$@\"; fi
if [ \"$2 $3\" = \"fuzz list\" ]; then echo \"$FUZZ_LISTING\"; fi
if [ \"$2 $3\" = \"fuzz run\" ]; then echo \"$4 began\"; echo \"$4 went on\" >&2; echo \"$4 ended\"; fi
case \"$2 $3 $4\" in \"fuzz run meets_\"*)
    : > \"$CARGO_LOG.$4\"
    waited=0
    until [ -e \"$CARGO_LOG.meets_one\" ] && [ -e \"$CARGO_LOG.meets_other\" ]; do
        waited=$((waited + 1))
        [ \"$waited\" -le 600 ] || exit 1
        sleep 0.1
    done;;
esac
case \"$2 $3 $4\" in \"fuzz build broken_\"*) echo \"$4 does not compile\" >&2; exit 101;; esac
case \"$2 $3 $4\" in \"fuzz run fails_\"*) echo \"Failing input: artifacts/$4/crash-1\"; exit 77;; esac
if [ -n \"$CARGO_TAMPER\" ]; then echo '// changed after the check' >> \"$CARGO_TAMPER\"; fi
";

struct Repository {
    root: PathBuf,
    cargo_log: PathBuf,
    fuzz_log: PathBuf,
}

impl Repository {
    fn with_targets(name: &str, targets: &[&str]) -> Self {
        Self::with_fuzz_manifest(name, targets, &fuzz_manifest())
    }

    fn with_fuzz_manifest(name: &str, targets: &[&str], fuzz_manifest: &str) -> Self {
        let root = new_directory(name);
        let repository = Self {
            cargo_log: root.join("cargo.log"),
            fuzz_log: root.join("cargo-fuzz.log"),
            root,
        };
        repository.write("Cargo.toml", &workspace_manifest());
        repository.write("rust-toolchain.toml", "[toolchain]\nchannel = \"1.90.0\"\n");
        repository.write("fuzz/Cargo.toml", fuzz_manifest);
        repository.write("fuzz/src/lib.rs", "#![forbid(unsafe_code)]\n");
        repository.write("xtask/Cargo.toml", "");
        repository.write("rust-toolchain-nightly", "nightly-2026-01-01\n");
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
        git(&[
            "add",
            "-A",
            "--",
            ".",
            ":!bin",
            ":!cargo.log",
            ":!cargo-fuzz.log",
        ]);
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
        self.run_in("fuzz-targets", &self.root)
    }

    fn run_fuzz_targets_in(&self, directory: &Path) -> Output {
        self.run_in("fuzz-targets", directory)
    }

    fn track_everything(&self) {
        let tracked = hermetic(Command::new("git").args([
            "add",
            "-A",
            "--",
            ".",
            ":!bin",
            ":!cargo.log",
            ":!cargo-fuzz.log",
        ]))
        .current_dir(&self.root)
        .status()
        .is_ok_and(|status| status.success());
        assert!(tracked);
    }

    fn link_the_fuzz_manifest(&self) {
        let elsewhere = self.root.join("elsewhere.toml");
        let manifest = self.root.join("fuzz/Cargo.toml");
        let text = std::fs::read_to_string(&manifest).unwrap_or_default();
        assert!(std::fs::write(&elsewhere, text).is_ok());
        assert!(std::fs::remove_file(&manifest).is_ok());
        link(&elsewhere, &manifest);
        let tracked = hermetic(Command::new("git").args([
            "add",
            "-A",
            "--",
            ".",
            ":!bin",
            ":!cargo.log",
            ":!cargo-fuzz.log",
        ]))
        .current_dir(&self.root)
        .status()
        .is_ok_and(|status| status.success());
        assert!(tracked);
    }

    fn run_in(&self, task: &str, directory: &Path) -> Output {
        self.run_in_tampering(&[task], directory, "")
    }

    fn run_in_tampering(&self, task: &[&str], directory: &Path, tampered: &str) -> Output {
        let path = std::env::var("PATH").unwrap_or_default();
        hermetic(Command::new(env!("CARGO_BIN_EXE_xtask")).args(task))
            .current_dir(directory)
            .env(
                "PATH",
                format!("{}:{path}", self.root.join("bin").display()),
            )
            .env("REAL_CARGO", std::env::var("CARGO").unwrap_or_default())
            .env("CARGO_LOG", &self.cargo_log)
            .env("CARGO_FUZZ_LOG", &self.fuzz_log)
            .env("CARGO_TAMPER", tampered)
            .env("FUZZ_LISTING", "registered")
            .output()
            .unwrap_or_else(|error| panic!("cannot run xtask: {error}"))
    }

    fn cargo_invocations(&self) -> String {
        std::fs::read_to_string(&self.cargo_log).unwrap_or_default()
    }

    fn fuzz_workspace_invocations(&self) -> String {
        std::fs::read_to_string(&self.fuzz_log).unwrap_or_default()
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
fn link(target: &Path, at: &Path) {
    assert!(std::os::unix::fs::symlink(target, at).is_ok());
}

#[cfg(not(unix))]
fn link(_target: &Path, _at: &Path) {}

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

#[cfg(unix)]
#[test]
fn a_linked_fuzz_manifest_is_refused_by_name_before_any_check_reads_the_fuzz_tree() {
    for task in [
        "check",
        "layers",
        "dependencies",
        "lint-tables",
        "unsafe-code",
        "reference-mentions",
        "fuzz-targets",
    ] {
        let repository = Repository::with_targets(&format!("linked-{task}"), &[REGISTERED_TARGET]);
        repository.link_the_fuzz_manifest();

        let outcome = repository.run_in(task, &repository.root);

        assert!(!outcome.status.success(), "{task}");
        let reason = String::from_utf8_lossy(&outcome.stderr);
        assert!(
            reason.contains("fuzz/Cargo.toml is, or lies under, a symlink in the fuzz tree"),
            "{task}: {reason}"
        );
        assert!(
            !reason.contains("==> "),
            "{task} went on to a check: {reason}"
        );
        assert_eq!(repository.cargo_invocations(), "", "{task}");
    }
}

const A_FUZZ_LOCKFILE: &str = "# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = \"cap\"
version = \"0.1.2\"
source = \"registry+https://github.com/rust-lang/crates.io-index\"
checksum = \"0000000000000000000000000000000000000000000000000000000000000000\"

[[package]]
name = \"debar-fuzz\"
version = \"0.0.0\"
dependencies = [
 \"cap\",
]
";

#[test]
fn a_loose_requirement_in_the_fuzz_workspace_fails_the_standalone_dependencies_check() {
    for lockfile in [None, Some(A_FUZZ_LOCKFILE)] {
        let loose =
            fuzz_manifest().replace("[dependencies]\n\n", "[dependencies]\ncap = \"0.1\"\n\n");
        let repository = Repository::with_fuzz_manifest("loose", &[REGISTERED_TARGET], &loose);
        if let Some(lockfile) = lockfile {
            repository.write("fuzz/Cargo.lock", lockfile);
        }

        let outcome = repository.run_in("dependencies", &repository.root);

        assert!(!outcome.status.success());
        let reason = String::from_utf8_lossy(&outcome.stderr);
        assert!(
            reason.contains("declares the dependency cap"),
            "{lockfile:?}: {reason}"
        );
        let after = std::fs::read(repository.root.join("fuzz/Cargo.lock")).ok();
        assert_eq!(
            after.as_deref(),
            lockfile.map(str::as_bytes),
            "the fuzz lockfile changed ({lockfile:?})"
        );
    }
}

#[cfg(unix)]
#[test]
fn xtask_fuzz_refuses_an_include_that_crosses_a_symlink_before_any_build_and_goes_on_without_one() {
    let including =
        format!("{A_TARGET}\n#[path = \"../../crates/shared/helper.rs\"]\nmod helper;\n");
    for linked in [true, false] {
        let repository = Repository::with_targets(&format!("include-{linked}"), &[]);
        repository.write(REGISTERED_TARGET, &including);
        if linked {
            repository.write("elsewhere.rs", "pub fn helper() {}\n");
            let at = repository.root.join("crates/shared/helper.rs");
            assert!(std::fs::create_dir_all(at.parent().unwrap_or(&repository.root)).is_ok());
            link(&repository.root.join("elsewhere.rs"), &at);
        } else {
            repository.write("crates/shared/helper.rs", "pub fn helper() {}\n");
        }
        repository.track_everything();

        let outcome = repository.run_in("fuzz", &repository.root);

        let reason = String::from_utf8_lossy(&outcome.stderr);
        if linked {
            assert!(!outcome.status.success(), "{reason}");
            assert!(
                reason.contains(
                    "includes crates/shared/helper.rs, which is, or lies under, a symlink"
                ),
                "{reason}"
            );
            assert!(
                repository
                    .cargo_invocations()
                    .lines()
                    .all(|call| call.starts_with("metadata ")),
                "{}",
                repository.cargo_invocations()
            );
        } else {
            assert!(outcome.status.success(), "{reason}");
            assert!(
                repository.toolchain_invocations().contains("fuzz build"),
                "{}",
                repository.toolchain_invocations()
            );
        }
    }
}

#[test]
fn a_fuzz_manifest_with_a_git_source_is_refused_by_name_before_cargo_reads_it() {
    let sourced = fuzz_manifest().replace(
        "[dependencies]\n\n",
        "[dependencies]\ncap = { git = \"https://example.invalid/x\" }\n\n",
    );
    for task in ["dependencies", "check"] {
        let repository = Repository::with_fuzz_manifest(
            &format!("sourced-{task}"),
            &[REGISTERED_TARGET],
            &sourced,
        );

        let outcome = repository.run_in(task, &repository.root);

        assert!(!outcome.status.success(), "{task}");
        let reason = String::from_utf8_lossy(&outcome.stderr);
        assert!(
            reason.contains("declares the dependency cap, with `git`"),
            "{task}: {reason}"
        );
        assert_eq!(repository.fuzz_workspace_invocations(), "", "{task}");
    }
    let control = Repository::with_targets("unsourced", &[REGISTERED_TARGET]);

    control.run_in("dependencies", &control.root);

    assert!(
        control
            .fuzz_workspace_invocations()
            .contains("fuzz/Cargo.toml"),
        "{}",
        control.fuzz_workspace_invocations()
    );
}

#[test]
fn a_fuzz_source_changed_after_it_was_checked_fails_the_compile_by_name() {
    for task in [
        &["fuzz-targets"][..],
        &["fuzz"],
        &["fuzz", "1", "--shard", "1/1"],
    ] {
        let repository = Repository::with_targets("changed-source", &[REGISTERED_TARGET]);
        let tampered = repository.root.join(REGISTERED_TARGET);

        let outcome =
            repository.run_in_tampering(task, &repository.root, &tampered.display().to_string());

        let task = task.join(" ");
        assert!(!outcome.status.success(), "{task}");
        assert!(
            !repository.cargo_invocations().contains(" fuzz run "),
            "{task}"
        );
        let reason = String::from_utf8_lossy(&outcome.stderr);
        assert!(
            reason.contains(&format!(
                "{REGISTERED_TARGET} changed after it was checked and before it was compiled"
            )),
            "{task}: {reason}"
        );
    }
}

impl Repository {
    fn run_fuzz_for_a_second(&self, own_corpus: Option<&str>) -> Output {
        self.run_listed_for_a_second("registered", own_corpus)
    }

    fn run_listed_for_a_second(&self, listing: &str, own_corpus: Option<&str>) -> Output {
        self.run_share_of_the_listed(&[], listing, own_corpus)
    }

    fn run_share_of_the_listed(
        &self,
        share: &[&str],
        listing: &str,
        own_corpus: Option<&str>,
    ) -> Output {
        let path = std::env::var("PATH").unwrap_or_default();
        let mut xtask = Command::new(env!("CARGO_BIN_EXE_xtask"));
        let mut command = hermetic(xtask.args(["fuzz", "1"]).args(share))
            .current_dir(&self.root)
            .env(
                "PATH",
                format!("{}:{path}", self.root.join("bin").display()),
            )
            .env("REAL_CARGO", std::env::var("CARGO").unwrap_or_default())
            .env("CARGO_LOG", &self.cargo_log)
            .env("CARGO_FUZZ_LOG", &self.fuzz_log)
            .env("CARGO_TAMPER", "")
            .env("FUZZ_LISTING", listing)
            .env_remove("DEBAR_FUZZ_CORPUS");
        if let Some(own_corpus) = own_corpus {
            command = command.env("DEBAR_FUZZ_CORPUS", own_corpus);
        }
        command
            .output()
            .unwrap_or_else(|error| panic!("cannot run xtask: {error}"))
    }
}

#[test]
fn fuzzing_grows_the_machines_shared_corpus_in_the_git_directory() {
    let repository = Repository::with_targets("shared-corpus", &[REGISTERED_TARGET]);

    let outcome = repository.run_fuzz_for_a_second(None);

    let reason = String::from_utf8_lossy(&outcome.stderr);
    assert!(outcome.status.success(), "{reason}");
    let shared = repository.root.join(".git/fuzz-corpus/registered");
    assert!(shared.is_dir(), "{reason}");
    let invocations = repository.fuzz_workspace_invocations();
    assert!(
        invocations.contains("fuzz run registered ")
            && invocations.contains("/.git/fuzz-corpus/registered -- -max_total_time=1"),
        "{invocations}"
    );
    assert!(!repository.root.join("fuzz/corpus").exists());
}

#[test]
fn a_target_that_cannot_be_run_is_a_failure_that_names_it() {
    let repository = Repository::with_targets("target-not-run", &[REGISTERED_TARGET]);
    repository.write(".git/fuzz-corpus/registered", "a file, not a folder");

    let outcome = repository.run_fuzz_for_a_second(None);

    let reason = String::from_utf8_lossy(&outcome.stderr);
    assert!(!outcome.status.success(), "{reason}");
    assert!(
        reason.contains("==> fuzz registered: cannot make the shared fuzz corpus "),
        "{reason}"
    );
    assert!(
        reason.ends_with("fuzz targets failed: registered\n"),
        "{reason}"
    );
}

#[test]
fn a_target_is_given_its_seeds() {
    let repository = Repository::with_targets("seeds", &[REGISTERED_TARGET]);
    repository.write("fuzz/seeds/registered/one", "a seed");

    let outcome = repository.run_fuzz_for_a_second(None);

    assert!(outcome.status.success(), "{outcome:?}");
    let invocations = repository.fuzz_workspace_invocations();
    assert!(
        invocations.contains("/.git/fuzz-corpus/registered seeds/registered -- -max_total_time=1"),
        "{invocations}"
    );
}

#[test]
fn fuzzing_grows_the_corpus_the_setting_names() {
    let repository = Repository::with_targets("own-corpus", &[REGISTERED_TARGET]);
    let own = repository.root.join("own-corpus");

    let outcome = repository.run_fuzz_for_a_second(Some(&own.display().to_string()));

    let reason = String::from_utf8_lossy(&outcome.stderr);
    assert!(outcome.status.success(), "{reason}");
    assert!(own.join("registered").is_dir(), "{reason}");
    assert!(!repository.root.join(".git/fuzz-corpus").exists());
}

#[test]
fn a_relative_corpus_setting_is_refused_by_name_before_cargo_runs() {
    let repository = Repository::with_targets("relative-corpus", &[REGISTERED_TARGET]);

    let outcome = repository.run_fuzz_for_a_second(Some("corpus"));

    assert!(!outcome.status.success());
    let reason = String::from_utf8_lossy(&outcome.stderr);
    assert!(
        reason.contains("DEBAR_FUZZ_CORPUS must be an absolute path"),
        "{reason}"
    );
    assert_eq!(repository.toolchain_invocations(), "");
}

#[test]
fn targets_run_beside_each_other_on_a_machine_with_processors_for_it() {
    let processors = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let targets = if processors == 1 {
        "registered"
    } else {
        "meets_one\nmeets_other"
    };
    let repository = Repository::with_targets("side-by-side", &[REGISTERED_TARGET]);

    let outcome = repository.run_listed_for_a_second(targets, None);

    let reason = String::from_utf8_lossy(&outcome.stderr);
    assert!(outcome.status.success(), "{reason}");
}

#[test]
fn a_target_the_others_slow_most_is_given_twice_the_time() {
    let manifest =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuzz/Cargo.toml"))
            .unwrap_or_default();
    let repository = Repository::with_targets("twice-the-time", &[REGISTERED_TARGET]);
    let slowed = xtask::fuzz_run::SLOWED_MOST_BESIDE_OTHERS;

    let outcome =
        repository.run_listed_for_a_second(&format!("registered\n{}", slowed.join("\n")), None);

    assert!(outcome.status.success(), "{outcome:?}");
    let invocations = repository.cargo_invocations();
    let given = |target: &str, seconds: u32| {
        invocations.lines().any(|line| {
            line.contains(&format!("fuzz run {target} "))
                && line.ends_with(&format!(" -max_total_time={seconds}"))
        })
    };
    assert!(given("registered", 1), "{invocations}");
    for target in slowed {
        assert!(given(target, 2), "{invocations}");
        assert!(
            manifest.contains(&format!("name = \"{target}\"")),
            "{target} is no fuzz target"
        );
    }
}

#[test]
fn the_shares_together_run_every_target_once() {
    let repository = Repository::with_targets("shares", &[REGISTERED_TARGET]);
    let targets = [
        &["one", "two", "three", "four", "five"][..],
        &xtask::fuzz_run::SLOWED_MOST_BESIDE_OTHERS,
    ]
    .concat();

    for share in ["1/3", "2/3", "3/3"] {
        let outcome =
            repository.run_share_of_the_listed(&["--shard", share], &targets.join("\n"), None);
        assert!(outcome.status.success(), "{outcome:?}");
    }

    let invocations = repository.cargo_invocations();
    let mut ran: Vec<&str> = invocations
        .lines()
        .filter_map(|line| line.split_once(" fuzz run ")?.1.split(' ').next())
        .collect();
    ran.sort_unstable();
    let mut every = targets;
    every.sort_unstable();
    assert_eq!(ran, every);
}

#[test]
fn a_share_builds_its_own_targets_and_no_others_before_it_runs_any() {
    let repository = Repository::with_targets("own-builds", &[REGISTERED_TARGET]);
    let targets = "one\ntwo\nthree\nfour\nfive\nsix";

    for share in ["1/2", "2/2"] {
        let outcome = repository.run_share_of_the_listed(&["--shard", share], targets, None);
        assert!(outcome.status.success(), "{outcome:?}");
    }

    let invocations = repository.cargo_invocations();
    let shares: Vec<&str> = invocations.split(" fuzz list").skip(1).collect();
    assert_eq!(shares.len(), 2, "{invocations}");
    for share in shares {
        let steps: Vec<(&str, &str)> = share
            .lines()
            .filter_map(|line| line.split_once(" fuzz ")?.1.split_once(' '))
            .collect();
        let (built, ran): (Vec<_>, Vec<_>) = steps.iter().partition(|(step, _)| *step == "build");
        assert!(steps.starts_with(&built), "{invocations}");
        let mut built: Vec<&str> = built.into_iter().map(|(_, target)| target).collect();
        let mut ran: Vec<&str> = ran
            .into_iter()
            .filter_map(|(_, run)| run.split(' ').next())
            .collect();
        built.sort_unstable();
        ran.sort_unstable();
        assert_eq!(built.len(), 3, "{invocations}");
        assert_eq!(built, ran, "{invocations}");
    }
}

#[test]
fn a_share_names_every_target_that_does_not_compile_and_runs_none() {
    let repository = Repository::with_targets("broken-build", &[REGISTERED_TARGET]);

    let outcome = repository.run_share_of_the_listed(
        &["--shard", "1/1"],
        "broken_first\ntwo\nbroken_third",
        None,
    );

    let reason = String::from_utf8_lossy(&outcome.stderr);
    assert!(!outcome.status.success(), "{reason}");
    for broken in ["broken_first", "broken_third"] {
        assert!(
            reason.contains(&format!("{broken} does not compile\n")),
            "{reason}"
        );
    }
    assert!(
        reason.ends_with("fuzz targets that do not compile: broken_first, broken_third\n"),
        "{reason}"
    );
    assert!(
        !repository.cargo_invocations().contains(" fuzz run "),
        "{reason}"
    );
}

#[test]
fn a_list_of_no_targets_is_no_run_of_every_target() {
    let repository = Repository::with_targets("no-target", &[REGISTERED_TARGET]);

    let outcome = repository.run_listed_for_a_second("", None);

    let reason = String::from_utf8_lossy(&outcome.stderr);
    assert!(!outcome.status.success(), "{reason}");
    assert!(reason.contains("lists no target to run"), "{reason}");
}

#[test]
fn a_target_that_fails_is_named_with_its_input_and_the_others_still_run() {
    let repository = Repository::with_targets("failing-targets", &[REGISTERED_TARGET]);
    let targets = ["one", "fails_two", "three", "fails_four", "five"];

    let outcome = repository.run_listed_for_a_second(&targets.join("\n"), None);

    let reason = String::from_utf8_lossy(&outcome.stderr);
    assert!(!outcome.status.success(), "{reason}");
    assert!(
        reason.ends_with("fuzz targets failed: fails_two, fails_four\n"),
        "{reason}"
    );
    for target in targets {
        let printed = format!(
            "==> what fuzz {target} printed\n{target} began\n{target} went on\n{target} ended\n"
        );
        let ending = if target.starts_with("fails_") {
            format!(
                "Failing input: artifacts/{target}/crash-1\n==> fuzz {target}: exit status: 77\n"
            )
        } else {
            format!("==> fuzz {target}: exit status: 0\n")
        };
        assert!(reason.contains(&(printed + &ending)), "{reason}");
    }
}
