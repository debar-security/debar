#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FAKE_CARGO: &str = "#!/bin/sh
began() {
    : > \"$RUNS/$1\"
    waited=0
    until [ -e \"$RUNS/$2\" ]; do
        waited=$((waited + 1))
        [ \"$waited\" -le 600 ] || { echo \"$1 never saw $2 begin\" >&2; exit 1; }
        sleep 0.1
    done
}
case \"$*\" in
    *--no-run*) began the-tests-build the-release-build;;
    release-binaries) began the-release-build the-tests-build;;
esac
echo \"$*\" >> \"$RUNS/log\"
env | grep -E '^CARGO_(PKG|MANIFEST)_' >> \"$RUNS/told-the-package\"
! echo \"$FAILS\" | grep -qxF -- \"$*\"
";

struct Workspace {
    root: PathBuf,
}

impl Workspace {
    fn new(name: &str) -> Self {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("tests-command")
            .join(name);
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("runs")).unwrap();
        let cargo = root.join("bin/cargo");
        std::fs::write(&cargo, FAKE_CARGO).unwrap();
        make_executable(&cargo);
        Self { root }
    }

    fn run_tests(&self, arguments: &[&str], fails: &str) -> Output {
        let search_path = std::env::join_paths(std::iter::once(self.root.join("bin")).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ))
        .unwrap();
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg("tests")
            .args(arguments)
            .env("PATH", search_path)
            .env("RUNS", self.root.join("runs"))
            .env("FAILS", fails)
            .output()
            .unwrap()
    }

    fn cargo_runs(&self) -> Vec<String> {
        std::fs::read_to_string(self.root.join("runs/log"))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

#[cfg(unix)]
fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn the_release_binaries_are_built_beside_the_tests_and_before_any_test_runs() {
    let workspace = Workspace::new("beside");

    let output = workspace.run_tests(&["--shard", "2/2"], "nothing");

    assert!(output.status.success(), "{output:?}");
    let runs = workspace.cargo_runs();
    let (last, builds) = runs.split_last().unwrap();
    let mut builds = builds.to_vec();
    builds.sort_unstable();
    assert_eq!(
        builds,
        [
            "nextest run --workspace --locked --no-run",
            "release-binaries"
        ]
    );
    assert_eq!(
        last,
        "nextest run --workspace --locked --partition count:2/2"
    );
}

#[test]
fn no_build_is_told_the_package_xtask_belongs_to() {
    let workspace = Workspace::new("package");

    let output = workspace.run_tests(&[], "nothing");

    assert!(output.status.success(), "{output:?}");
    assert!(std::env::var_os("CARGO_PKG_NAME").is_some());
    assert_eq!(
        std::fs::read_to_string(workspace.root.join("runs/told-the-package")).unwrap(),
        ""
    );
}

#[test]
fn whatever_fails_is_named_and_a_build_that_fails_lets_no_test_run() {
    let tests_build = "nextest run --workspace --locked --no-run";
    let tests = "nextest run --workspace --locked";
    for (fails, runs) in [
        (&["release-binaries"][..], 2),
        (&[tests_build], 2),
        (&["release-binaries", tests_build], 2),
        (&[tests], 3),
    ] {
        let workspace = Workspace::new("fails");

        let output = workspace.run_tests(&[], &fails.join("\n"));

        assert!(!output.status.success(), "{output:?}");
        let printed = String::from_utf8(output.stderr).unwrap();
        for failed in fails {
            assert!(
                printed.contains(&format!("`cargo {failed}` failed")),
                "{printed}"
            );
        }
        assert_eq!(workspace.cargo_runs().len(), runs);
    }
}

fn read(path: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)).unwrap()
}

#[test]
fn the_tests_ask_for_the_release_binaries_by_the_command_that_built_them() {
    let settings: toml::Table = read(".cargo/config.toml").parse().unwrap();
    let command = settings["alias"]["release-binaries"].as_str().unwrap();
    let acceptance = read("acceptance/src/lib.rs");
    let measured: Vec<&str> = acceptance
        .split("release.join(\"")
        .skip(1)
        .map(|after| after.split_once('"').unwrap().0)
        .collect();

    assert!(acceptance.contains(".arg(\"release-binaries\")"));
    assert_eq!(measured.len(), 6);
    let mut built: Vec<String> = command
        .strip_prefix("build --release --locked --")
        .unwrap()
        .split(" --")
        .map(|asked| match asked.split_once(' ').unwrap() {
            ("bin", program) => program.to_owned(),
            ("example", program) => format!("examples/{program}"),
            other => panic!("{other:?}"),
        })
        .collect();
    let mut measured = measured;
    built.sort_unstable();
    measured.sort_unstable();
    assert_eq!(built, measured);
}

#[test]
fn every_cargo_an_xtask_starts_is_started_in_the_one_way_that_names_no_package() {
    for entry in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() && !path.ends_with("start.rs") {
            let source = std::fs::read_to_string(&path).unwrap();
            assert!(!source.contains("Command::new(\"cargo\")"), "{path:?}");
        }
    }
}
