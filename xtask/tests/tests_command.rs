#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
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
echo \"$DEBAR_BUILT_PROGRAMS $DEBAR_BUILT_UPDATER_TESTS\" > \"$RUNS/told-what-is-built\"
[ \"$1 $2\" != 'nextest list' ] || cat \"$RUNS/listing\"
env | grep -E '^(CARGO_PROFILE|CARGO_INCREMENTAL|RUSTFLAGS|CARGO_ENCODED)' | sort > \"$RUNS/settings-of-$2\"
env | grep -E '^CARGO_(PKG|MANIFEST)_' >> \"$RUNS/told-the-package\"
! echo \"$FAILS\" | grep -qxF -- \"$*\"
";

const LISTING: &str = r#"{"rust-suites": {
    "debar-updater": {"binary-path": "/built/updater-tests", "testcases": {"quick": {"ignored": false}}},
    "scan": {"binary-path": "/built/scan-tests", "testcases": {
        "slow": {"ignored": false}, "quick": {"ignored": false}}}
}}"#;
const BUILDS_THE_TESTS: &str = "nextest run --workspace --locked --no-run";
const LISTS_THE_TESTS: &str = "nextest list --message-format json --workspace --locked";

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
        std::fs::create_dir_all(root.join("xtask")).unwrap();
        std::fs::write(root.join("xtask/Cargo.toml"), "").unwrap();
        std::fs::write(
            root.join("xtask/test-seconds.json"),
            r#"{"debar-updater": {}, "scan": {"slow": 60}}"#,
        )
        .unwrap();
        std::fs::write(root.join("runs/listing"), LISTING).unwrap();
        let repository = Command::new("git")
            .args(["init", "--quiet"])
            .arg(&root)
            .status()
            .unwrap();
        assert!(repository.success());
        let cargo = root.join("bin/cargo");
        std::fs::write(&cargo, FAKE_CARGO).unwrap();
        make_executable(&cargo);
        Self { root }
    }

    fn run_tests(&self, arguments: &[&str], fails: &str) -> Output {
        self.run(&[&["tests"], arguments].concat(), fails)
    }

    fn run(&self, arguments: &[&str], fails: &str) -> Output {
        let search_path = std::env::join_paths(std::iter::once(self.root.join("bin")).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ))
        .unwrap();
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(arguments)
            .current_dir(&self.root)
            .env("PATH", search_path)
            .env("RUNS", self.root.join("runs"))
            .env("FAILS", fails)
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .output()
            .unwrap()
    }

    fn told_what_is_built(&self) -> String {
        std::fs::read_to_string(self.root.join("runs/told-what-is-built"))
            .unwrap()
            .trim()
            .to_owned()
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

#[cfg(unix)]
fn is_a_program(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|found| found.permissions().mode() & 0o111 == 0o111)
}

#[test]
fn the_release_binaries_are_built_beside_the_tests_and_before_any_test_runs() {
    let workspace = Workspace::new("beside");

    let output = workspace.run_tests(&[], "nothing");

    assert!(output.status.success(), "{output:?}");
    let mut runs = workspace.cargo_runs();
    runs[..2].sort_unstable();
    assert_eq!(
        runs,
        [
            BUILDS_THE_TESTS,
            "release-binaries",
            LISTS_THE_TESTS,
            "nextest run --workspace --locked"
        ]
    );
}

#[test]
fn a_test_is_told_where_what_it_starts_was_built() {
    let workspace = Workspace::new("told");

    let output = workspace.run_tests(&[], "nothing");

    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        workspace.told_what_is_built(),
        format!(
            "{}/target/release /built/updater-tests",
            workspace.root.canonicalize().unwrap().display()
        )
    );
}

#[test]
fn a_share_runs_its_own_tests_the_longest_first() {
    let workspace = Workspace::new("share");
    let settings = workspace
        .root
        .canonicalize()
        .unwrap()
        .join("target/tests-of-the-share/longest-first.toml");
    for (share, filter, first) in [
        ("1/2", "(binary_id(=scan) & test(=slow))", 1),
        (
            "2/2",
            "(binary_id(=debar-updater)) | (binary_id(=scan) - test(=slow))",
            0,
        ),
    ] {
        let output = workspace.run_tests(&["--shard", share], "nothing");

        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            workspace.cargo_runs().last().unwrap(),
            &format!(
                "nextest run --workspace --locked --tool-config-file xtask:{} --filterset {filter}",
                settings.display()
            )
        );
        let longest_first = std::fs::read_to_string(&settings).unwrap();
        assert_eq!(longest_first.matches("priority = ").count(), first);
    }
}

#[test]
fn what_one_machine_builds_another_runs_and_builds_nothing() {
    let builder = Workspace::new("builds");
    let release = builder.root.join("target/release");
    std::fs::create_dir_all(release.join("examples")).unwrap();
    for (path, runs) in [
        ("debar", true),
        ("debar.d", false),
        ("examples/program_cost", true),
        ("examples/program_cost.d", false),
    ] {
        std::fs::write(release.join(path), path).unwrap();
        if runs {
            make_executable(&release.join(path));
        }
    }
    let left_before = builder.root.join("target/built/programs/left-before");
    std::fs::create_dir_all(left_before.parent().unwrap()).unwrap();
    std::fs::write(left_before, "").unwrap();
    std::fs::write(builder.root.join("runs/the-tests-build"), "").unwrap();
    for build in ["build-tests", "build-programs"] {
        let output = builder.run(&[build], "nothing");
        assert!(output.status.success(), "{output:?}");
    }
    assert_eq!(
        builder.cargo_runs(),
        [
            "nextest archive --locked --archive-file target/built/tests.tar.zst --package acceptance --package cost-search --package debar-platform --package debar-updater",
            "release-binaries"
        ]
    );

    assert_eq!(
        std::fs::read_to_string(builder.root.join("runs/settings-of-archive")).unwrap(),
        "CARGO_INCREMENTAL=0\nCARGO_PROFILE_DEV_DEBUG=0\n"
    );

    let runner = Workspace::new("runs-what-was-built");
    std::fs::create_dir_all(runner.root.join("target/built")).unwrap();
    std::fs::copy(
        builder.root.join("target/built/programs.tar"),
        runner.root.join("target/built/programs.tar"),
    )
    .unwrap();
    std::fs::create_dir_all(runner.root.join("target/nextest/default")).unwrap();
    std::fs::write(runner.root.join("target/nextest/default/junit.xml"), "ran").unwrap();
    let output = runner.run_tests(&["--shard", "1/1", "--built-before"], "nothing");

    assert!(output.status.success(), "{output:?}");
    let root = runner.root.canonicalize().unwrap();
    let programs = root.join("target/built/programs");
    let root = root.display();
    let runs = runner.cargo_runs();
    assert_eq!(runs.len(), 3, "{runs:?}");
    assert_eq!(runs[0], "fetch --locked");
    assert!(runner.root.join("target/tmp").is_dir());
    assert_eq!(
        runs[1],
        format!(
            "nextest list --message-format json --archive-file target/built/tests.tar.zst --extract-to {root} --extract-overwrite"
        )
    );
    assert!(
        runs[2].starts_with(&format!(
            "nextest run --binaries-metadata target/nextest/binaries-metadata.json \
             --cargo-metadata target/nextest/cargo-metadata.json --workspace-remap {root} \
             --target-dir-remap {root}/target --tool-config-file "
        )),
        "{runs:?}"
    );
    assert_eq!(
        runner.told_what_is_built(),
        format!("{} /built/updater-tests", programs.display())
    );
    let share = runner.root.join("target/tests-of-the-share");
    assert_eq!(
        std::fs::read_to_string(share.join("junit.xml")).unwrap(),
        "ran"
    );
    assert_eq!(
        std::fs::read_to_string(share.join("listed.json")).unwrap(),
        LISTING
    );
    for (path, brought) in [
        ("debar", true),
        ("debar.d", false),
        ("examples/program_cost", true),
        ("examples/program_cost.d", false),
        ("left-before", false),
    ] {
        assert_eq!(is_a_program(&programs.join(path)), brought, "{path}");
    }
}

#[test]
fn the_tests_built_apart_from_those_of_acceptance_are_all_the_others() {
    let workspace = Workspace::new("others");
    std::fs::write(workspace.root.join("runs/the-release-build"), "").unwrap();
    std::fs::create_dir_all(workspace.root.join("target/nextest/default")).unwrap();
    std::fs::write(
        workspace.root.join("target/nextest/default/junit.xml"),
        "ran",
    )
    .unwrap();

    let output = workspace.run_tests(&["--but-those-of-acceptance"], "nothing");

    assert!(output.status.success(), "{output:?}");
    let others = "--workspace --locked --exclude acceptance --exclude cost-search \
                  --exclude debar-platform --exclude debar-updater";
    assert_eq!(
        workspace.cargo_runs(),
        [
            format!("nextest run {others} --no-run"),
            format!("nextest list --message-format json {others}"),
            format!("nextest run {others}"),
        ]
    );
    for run in ["run", "list"] {
        assert_eq!(
            std::fs::read_to_string(workspace.root.join(format!("runs/settings-of-{run}")))
                .unwrap(),
            "CARGO_INCREMENTAL=0\nCARGO_PROFILE_DEV_DEBUG=0\n"
        );
    }
    let share = workspace.root.join("target/tests-of-the-share");
    assert_eq!(
        std::fs::read_to_string(share.join("junit.xml")).unwrap(),
        "ran"
    );
    assert_eq!(
        std::fs::read_to_string(share.join("listed.json")).unwrap(),
        LISTING
    );
    let failed = workspace.run_tests(
        &["--but-those-of-acceptance"],
        &format!("nextest run {others}"),
    );
    assert!(!failed.status.success());
}

fn leaves_a_check_out(manifest: &str) -> bool {
    let manifest: toml::Table = manifest.parse().unwrap();
    let profiles = manifest
        .get("profile")
        .and_then(toml::Value::as_table)
        .unwrap();
    let checked = |settings: &toml::Value, unless_said: bool| {
        ["debug-assertions", "overflow-checks"].iter().all(|check| {
            settings
                .get(check)
                .map_or(unless_said, |said| said.as_bool() == Some(true))
        })
    };
    !profiles.get("dev").is_some_and(|dev| checked(dev, false))
        || ["dev", "test"].iter().any(|name| {
            profiles.get(*name).is_some_and(|profile| {
                !checked(profile, true)
                    || profile
                        .get("package")
                        .and_then(toml::Value::as_table)
                        .is_some_and(|packages| packages.values().any(|own| !checked(own, true)))
            })
        })
}

#[test]
fn the_tests_are_built_with_every_assertion_and_overflow_check() {
    let workspace = read("Cargo.toml");
    assert!(!leaves_a_check_out(&workspace));

    for check in ["debug-assertions", "overflow-checks"] {
        for equals in ["=", " = "] {
            let on = format!("{check} = true");
            assert!(leaves_a_check_out(
                &workspace.replace(&on, &format!("{check}{equals}false"))
            ));
            assert!(leaves_a_check_out(&workspace.replacen(&on, "", 1)));
            for profile in ["test", "test.package.debar-scan", "dev.package.debar-scan"] {
                assert!(leaves_a_check_out(&format!(
                    "{workspace}\n[profile.{profile}]\n{check}{equals}false\n"
                )));
            }
        }
    }
}

fn crates_with_their_features(packages: &[&str]) -> BTreeSet<String> {
    let tree = Command::new(env!("CARGO"))
        .args(["tree", "--locked", "--offline", "--prefix", "none"])
        .args(["--edges", "features,no-proc-macro", "--format", "{p} {f}"])
        .args(packages)
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))
        .output()
        .unwrap();
    assert!(tree.status.success(), "{tree:?}");
    String::from_utf8(tree.stdout)
        .unwrap()
        .lines()
        .map(|line| line.trim_end_matches(" (*)").trim_end().to_owned())
        .filter(|line| !line.is_empty() && !line.contains(" feature \""))
        .collect()
}

#[test]
fn what_is_built_apart_has_the_features_it_has_in_the_whole() {
    let whole = crates_with_their_features(&["--workspace"]);
    let of = |option: &'static str| -> Vec<&str> {
        xtask::test_shares::BUILT_WITH_ACCEPTANCE
            .iter()
            .flat_map(|package| [option, package])
            .collect()
    };
    let acceptance = crates_with_their_features(&of("--package"));
    let others = crates_with_their_features(&[&["--workspace"], &of("--exclude")[..]].concat());

    let differ: Vec<&String> = acceptance.difference(&whole).collect();
    assert!(differ.is_empty(), "{differ:?}");
    let differ: Vec<&String> = others.difference(&whole).collect();
    assert_eq!(differ.len(), 1, "{differ:?}");
    assert!(differ[0].starts_with("debar-platform "), "{differ:?}");
    assert!(xtask::test_shares::BUILT_WITH_ACCEPTANCE.contains(&"debar-platform"));
    assert!(whole.iter().any(|package| {
        package.starts_with("debar-platform ") && package.ends_with(" processor-work")
    }));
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
    let tests = "nextest run --workspace --locked";
    for (fails, reasons, runs) in [
        (
            &["release-binaries"][..],
            &["`cargo release-binaries` failed"][..],
            2,
        ),
        (
            &[BUILDS_THE_TESTS],
            &["`cargo nextest run --workspace --locked --no-run` failed"],
            2,
        ),
        (
            &["release-binaries", BUILDS_THE_TESTS],
            &[
                "`cargo release-binaries` failed",
                "`cargo nextest run --workspace --locked --no-run` failed",
            ],
            2,
        ),
        (&[LISTS_THE_TESTS], &[LISTS_THE_TESTS], 3),
        (&[tests], &["tests failed"], 4),
    ] {
        let workspace = Workspace::new("fails");

        let output = workspace.run_tests(&[], &fails.join("\n"));

        assert!(!output.status.success(), "{output:?}");
        let printed = String::from_utf8(output.stderr).unwrap();
        for reason in reasons {
            assert!(printed.contains(reason), "{printed}");
        }
        assert_eq!(workspace.cargo_runs().len(), runs);
    }
}

fn read(path: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)).unwrap()
}

fn sources_of_acceptance() -> Vec<(PathBuf, String)> {
    let mut sources = Vec::new();
    let mut folders = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("../acceptance")];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let source = std::fs::read_to_string(&path).unwrap();
                sources.push((path, source));
            }
        }
    }
    assert!(sources.len() > 100);
    sources
}

fn named_after<'a>(source: &'a str, call: &str) -> Vec<&'a str> {
    source
        .split(call)
        .skip(1)
        .map(|after| after.split_once('"').unwrap().0)
        .collect()
}

#[test]
fn every_program_a_test_starts_is_one_the_release_binaries_hold() {
    let settings: toml::Table = read(".cargo/config.toml").parse().unwrap();
    let command = settings["alias"]["release-binaries"].as_str().unwrap();
    let acceptance = read("acceptance/src/lib.rs");
    let mut started: BTreeSet<String> = named_after(&acceptance, "release.join(\"")
        .into_iter()
        .filter(|program| *program != "examples")
        .map(str::to_owned)
        .collect();
    assert_eq!(started.len(), 6);
    for (_, source) in sources_of_acceptance() {
        started.extend(
            named_after(&source, "release_example(\"")
                .into_iter()
                .map(|example| format!("examples/{example}")),
        );
    }

    let built: BTreeSet<String> = command
        .strip_prefix("build --release --locked --")
        .unwrap()
        .split(" --")
        .map(|asked| match asked.split_once(' ').unwrap() {
            ("bin", program) => program.to_owned(),
            ("example", program) => format!("examples/{program}"),
            other => panic!("{other:?}"),
        })
        .collect();

    assert!(acceptance.contains(".arg(\"release-binaries\")"));
    assert_eq!(built, started);
}

#[test]
fn no_test_starts_a_build_of_its_own_while_others_wait_for_it() {
    for (path, source) in sources_of_acceptance() {
        if !path.ends_with("acceptance/src/lib.rs") {
            for way in ["(\"cargo\")", "!(\"CARGO\")", "acceptance::cargo("] {
                assert!(
                    !source.contains(way),
                    "{} starts cargo; name the program in `release-binaries` (.cargo/config.toml) and ask acceptance::release_example for it",
                    path.display()
                );
            }
        }
    }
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
