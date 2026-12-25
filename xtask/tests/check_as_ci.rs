#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SCRIPT: &str = "check-as-ci";
const WORKFLOW: &str = ".github/workflows/checks.yml";
const READS_EARLIER_RUNS: &str = "\n      actions: read";
const LEAVES_ONLY_THE_INPUTS: &str =
    "python3 -I .github/scripts/unchanged_inputs.py leave-only-the-inputs-of ";
const SHELL_AROUND_THE_COMMANDS: [&str; 4] = [
    "failed=0",
    "if [ \"$PART\" = 1/2 ]; then",
    "fi",
    "exit \"$failed\"",
];
const RECORDS_AND_FAILS_ON_REQUEST: &str = r#"#!/bin/sh
echo "$(basename "$0") $* [${GH_TOKEN-no token}] [${NEXTEST_PROFILE-every test}]" >> "$COMMANDS_RUN"
case "$*" in *"$FAILING"*) echo "the reason $* failed"; exit 1 ;; esac
"#;
const FAILS_UNLESS_ONLY_THE_COMMIT_IS_THERE: &str =
    "#!/bin/sh\n[ \"$(cat needed)\" = committed ] && [ ! -e forgotten.rs ]\n";

const DOCKER_WITH_ONE_CONTAINER_WHILE_ITS_FILE_EXISTS: &str = r#"#!/bin/sh
echo "docker $*" >> "$COMMANDS_RUN"
tell() { [ ! -p "$CONTAINER.told" ] || echo "$1" 1<> "$CONTAINER.told"; }
if [ -s "$CONTAINER.fails" ]; then
    [ -e "$CONTAINER.fails-for-good" ] || sed -i 1d "$CONTAINER.fails"
    tell asked
    exit 1
fi
case "$1" in
    ps) [ ! -e "$CONTAINER" ] || echo container-1; tell asked ;;
    rm) [ -e "$CONTAINER.stays" ] || { rm -f "$CONTAINER"; tell removed; } ;;
esac
"#;

const NAMES_THE_SCRIPT_TO_INTERRUPT: &str = "#!/bin/sh\necho \"$PPID\" > \"$CONTAINER.script\"\n";

fn step_that_interrupts_the_run(command: &str, signal: &str, then: &str) -> String {
    format!(
        r#"#!/bin/sh
case "$*" in *'{command}'*) ;; *) exit 0 ;; esac
wait_until() {{
    timeout 20 sh -c 'while read -r told; do [ "$told" != "$1" ] || exit 0; done' sh "$1" <&3 ||
        : > "$CONTAINER.waited-in-vain"
}}
interrupt() {{ kill -{signal} "$(cat "$CONTAINER.script")"; }}
mkfifo "$CONTAINER.told"
exec 3<> "$CONTAINER.told"
trap '' TERM
{then}
"#
    )
}

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn read(relative: &str) -> String {
    fs::read_to_string(repository_root().join(relative)).unwrap()
}

fn shares_of(job: &str) -> Vec<&str> {
    job.lines()
        .find_map(|line| line.trim().strip_prefix("part: [")?.strip_suffix(']'))
        .map_or_else(|| vec![""], |shares| shares.split(", ").collect())
}

fn commands_ci_runs() -> BTreeSet<String> {
    let workflow = read(WORKFLOW);
    let (_, jobs) = workflow.split_once("\njobs:\n").unwrap();
    let mut commands = BTreeSet::new();
    for job in jobs
        .split("\n\n")
        .filter(|job| job.contains("actions/checkout@") && !job.contains(READS_EARLIER_RUNS))
    {
        let mut block_indent = None;
        let (_, steps) = job.split_once("\n    steps:\n").unwrap();
        for line in steps.lines() {
            let indent = line
                .chars()
                .take_while(|character| *character == ' ')
                .count();
            let key = line.trim_start().trim_start_matches("- ");
            let command = match (key.strip_prefix("run: "), block_indent) {
                (Some("|"), _) => {
                    block_indent = Some(indent);
                    continue;
                }
                (Some(command), _) => command,
                (None, Some(start)) if indent > start => line.trim(),
                (None, _) => {
                    block_indent = None;
                    continue;
                }
            };
            if SHELL_AROUND_THE_COMMANDS.contains(&command)
                || command.starts_with(LEAVES_ONLY_THE_INPUTS)
            {
                continue;
            }
            let command = command.trim_end_matches(" || failed=1");
            for share in shares_of(job) {
                commands.insert(command.replace("\"$PART\"", share));
            }
        }
    }
    commands
}

fn commands_the_script_runs() -> BTreeSet<String> {
    read(SCRIPT)
        .lines()
        .filter_map(|line| {
            line.strip_prefix("step ")
                .or_else(|| line.strip_prefix("beside_others "))?
                .split_once(' ')
        })
        .map(|(_, command)| {
            command
                .split(" || failed=")
                .next()
                .unwrap()
                .trim_end_matches(" &")
                .to_owned()
        })
        .collect()
}

struct Checkout {
    directory: PathBuf,
    stand_ins: PathBuf,
    commands_run: PathBuf,
}

impl Checkout {
    fn new(name: &str) -> Self {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(SCRIPT)
            .join(name);
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        let checkout = Self {
            directory: root.join("debar"),
            stand_ins: root.join("stand-ins"),
            commands_run: root.join("commands-run"),
        };
        fs::create_dir_all(checkout.directory.join("crates/clamav-signatures")).unwrap();
        fs::create_dir_all(&checkout.stand_ins).unwrap();
        fs::copy(
            repository_root().join(SCRIPT),
            checkout.directory.join(SCRIPT),
        )
        .unwrap();
        checkout.stand_in("in-toolchain", RECORDS_AND_FAILS_ON_REQUEST);
        checkout.stand_in(
            "crates/clamav-signatures/fetch-pinned-databases",
            RECORDS_AND_FAILS_ON_REQUEST,
        );
        checkout.stand_in("../stand-ins/python3", RECORDS_AND_FAILS_ON_REQUEST);
        checkout.stand_in(
            "../stand-ins/docker",
            DOCKER_WITH_ONE_CONTAINER_WHILE_ITS_FILE_EXISTS,
        );
        checkout.git(&["init", "--quiet", "--initial-branch=main"]);
        checkout.commit("the base");
        let origin = root.join("origin.git");
        checkout.git(&["clone", "--quiet", "--bare", ".", origin.to_str().unwrap()]);
        checkout.git(&["remote", "add", "origin", origin.to_str().unwrap()]);
        checkout.git(&["checkout", "--quiet", "-b", "the-work"]);
        checkout
    }

    fn stand_in(&self, relative: &str, content: &str) {
        let path = self.directory.join(relative);
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn container(&self) -> PathBuf {
        self.stand_ins.join("container")
    }

    fn waited_in_vain(&self) -> bool {
        self.stand_ins.join("container.waited-in-vain").exists()
    }

    fn databases(&self) -> PathBuf {
        self.directory.join(".git/check-as-ci/pinned-databases")
    }

    fn used(&self) -> PathBuf {
        self.directory.join(".git/check-as-ci/checkout")
    }

    fn lock(&self) -> PathBuf {
        self.directory.join(".git/check-as-ci/running")
    }

    fn git(&self, arguments: &[&str]) {
        Self::git_in(&self.directory, arguments);
    }

    fn git_in(directory: &Path, arguments: &[&str]) -> String {
        let output = Command::new("git")
            .current_dir(directory)
            .args(["-c", "user.name=A", "-c", "user.email=a@example.org"])
            .args(arguments)
            .output()
            .unwrap();
        assert!(output.status.success(), "git {arguments:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    fn head(&self) -> String {
        Self::git_in(&self.directory, &["rev-parse", "HEAD"])
    }

    fn commit(&self, message: &str) {
        self.git(&["add", "--all"]);
        self.git(&["commit", "--quiet", "--allow-empty", "--message", message]);
    }

    fn check(&self, failing: &str) -> Output {
        self.command(failing).output().unwrap()
    }

    fn command(&self, failing: &str) -> Command {
        self.command_of(&self.directory.join(SCRIPT), failing)
    }

    fn command_of(&self, script: &Path, failing: &str) -> Command {
        let path = std::env::var("PATH").unwrap();
        let mut command = Command::new("timeout");
        command
            .args(["--kill-after=10", "100"])
            .arg(script)
            .env("PATH", format!("{}:{path}", self.stand_ins.display()))
            .env("COMMANDS_RUN", &self.commands_run)
            .env("CONTAINER", self.container())
            .env("FAILING", failing)
            .env("GH_TOKEN", "a-token")
            .env("NEXTEST_PROFILE", "without-ipv6")
            .env_remove("DEBAR_TOOLCHAIN_IMAGE")
            .env("GIT_AUTHOR_NAME", "A")
            .env("GIT_AUTHOR_EMAIL", "a@example.org")
            .env("GIT_COMMITTER_NAME", "A")
            .env("GIT_COMMITTER_EMAIL", "a@example.org");
        command
    }

    fn commands_run(&self) -> String {
        fs::read_to_string(&self.commands_run)
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.starts_with("docker "))
            .fold(String::new(), |lines, line| lines + line + "\n")
    }
}

fn result_line(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .last()
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn it_runs_every_command_the_required_jobs_run_and_no_other() {
    let ci = commands_ci_runs();

    assert!(ci.len() >= 7, "{ci:?}");
    assert_eq!(commands_the_script_runs(), ci);
}

#[test]
fn it_passes_when_every_command_passes() {
    let checkout = Checkout::new("all-pass");

    let output = checkout.check("nothing fails");

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(result_line(&output).starts_with("PASSED after "));
    assert!(result_line(&output).ends_with(&format!(
        " min on {}; left to CI: the other architecture, the same image on both, CodeQL, \
         the release archives and the serverless recipe when their files change",
        checkout.head()
    )));
    for command in commands_the_script_runs() {
        let arguments = command.split_once(' ').map_or("", |(_, rest)| rest);
        let token = if ["xtask check", "xtask tests"]
            .iter()
            .any(|audited| command.contains(audited))
        {
            "a-token"
        } else {
            "no token"
        };
        assert!(
            checkout
                .commands_run()
                .contains(&format!("{arguments} [{token}]")),
            "{command}"
        );
    }
}

#[test]
fn one_failed_command_fails_the_whole_and_the_rest_still_run() {
    let commands = commands_the_script_runs();
    for (position, command) in commands.iter().enumerate() {
        let checkout = Checkout::new(&format!("one-fails-{position}"));
        let arguments = command.split_once(' ').map_or("", |(_, rest)| rest);
        if arguments.is_empty() {
            checkout.stand_in(command, "#!/bin/sh\nexit 1\n");
            checkout.commit("a fetch that fails");
        }

        let output = checkout.check(if arguments.is_empty() {
            "nothing else fails"
        } else {
            arguments
        });

        assert_eq!(output.status.code(), Some(1), "{command}: {output:?}");
        assert!(
            result_line(&output).starts_with("FAILED after "),
            "{command}"
        );
        if !arguments.is_empty() {
            let shown = String::from_utf8_lossy(&output.stdout).into_owned();
            assert!(shown.contains(&format!("the reason {arguments} failed")));
            assert_eq!(
                checkout.commands_run().lines().count(),
                commands.len() + 2,
                "{command}"
            );
        }
    }
}

#[test]
fn it_refuses_what_ci_would_not_see() {
    let checkout = Checkout::new("uncommitted");
    fs::write(checkout.directory.join("forgotten.rs"), "").unwrap();

    let output = checkout.check("nothing fails");

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("forgotten.rs"));
    assert_eq!(checkout.commands_run(), "");
}

#[test]
fn it_refuses_a_branch_that_lacks_a_commit_of_main() {
    let checkout = Checkout::new("behind-main");
    checkout.git(&["checkout", "--quiet", "main"]);
    checkout.commit("later on main");
    checkout.git(&["push", "--quiet", "origin", "main"]);
    checkout.git(&["update-ref", "refs/remotes/origin/main", "the-work"]);
    checkout.git(&["checkout", "--quiet", "the-work"]);

    let output = checkout.check("nothing fails");

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("git merge origin/main"));
    assert_eq!(checkout.commands_run(), "");
}

#[test]
fn it_checks_the_commit_alone_whatever_git_hides_in_the_working_folder() {
    let checkout = Checkout::new("hidden-from-git");
    checkout.stand_in("needed", "committed\n");
    checkout.stand_in(
        "../stand-ins/python3",
        FAILS_UNLESS_ONLY_THE_COMMIT_IS_THERE,
    );
    checkout.commit("a file with one content");
    checkout.git(&["config", "status.showUntrackedFiles", "no"]);
    checkout.git(&["update-index", "--assume-unchanged", "needed"]);
    fs::write(checkout.directory.join("needed"), "edited\n").unwrap();
    fs::write(checkout.directory.join("forgotten.rs"), "").unwrap();

    let output = checkout.check("nothing fails");

    assert_eq!(output.status.code(), Some(0), "{output:?}");
}

#[test]
fn nothing_an_earlier_run_left_but_its_build_output_reaches_the_next() {
    let checkout = Checkout::new("earlier-run");
    assert_eq!(checkout.check("nothing fails").status.code(), Some(0));
    let used = checkout.directory.join(".git/check-as-ci/checkout");
    fs::write(used.join("in-toolchain"), "#!/bin/sh\nexit 1\n").unwrap();
    fs::write(used.join("forgotten.rs"), "").unwrap();
    fs::create_dir_all(used.join(".git/info")).unwrap();
    fs::write(used.join(".git/info/exclude"), "/hidden.rs\n").unwrap();
    fs::write(used.join("hidden.rs"), "").unwrap();
    for built in ["target", "fuzz/target"] {
        fs::create_dir_all(used.join(built)).unwrap();
        fs::write(used.join(built).join("built"), "").unwrap();
    }

    let output = checkout.check("nothing fails");

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(!used.join("forgotten.rs").exists());
    assert!(!used.join("hidden.rs").exists());
    assert!(used.join("target/built").exists());
    assert!(used.join("fuzz/target/built").exists());
}

#[test]
fn an_interrupted_run_stops_its_containers_and_leaves_the_next_free_to_start() {
    for (name, interrupting) in [
        ("interrupted-early", "check --without-tests"),
        ("interrupted-late", "cargo xtask miri"),
    ] {
        for signal in ["HUP", "INT", "QUIT", "TERM"] {
            let checkout = Checkout::new(&format!("{name}-{signal}"));
            checkout.stand_in(
                "in-toolchain",
                &step_that_interrupts_the_run(
                    interrupting,
                    signal,
                    ": > \"$CONTAINER\"\ninterrupt\nwait_until removed",
                ),
            );
            checkout.stand_in("../stand-ins/python3", NAMES_THE_SCRIPT_TO_INTERRUPT);
            checkout.commit("a run that is interrupted");

            let output = checkout.check("nothing fails");

            assert_eq!(
                output.status.code(),
                Some(130),
                "{name} {signal}: {output:?}"
            );
            assert!(!result_line(&output).starts_with("PASSED"));
            assert!(!checkout.container().exists(), "{name} {signal}");
            assert!(!checkout.lock().exists(), "{name} {signal}");
            assert!(!checkout.waited_in_vain(), "{name} {signal}");
        }
    }
}

#[test]
fn a_container_that_appears_only_after_the_interruption_is_stopped_too() {
    for (name, interrupting) in [
        ("late-container-early", "check --without-tests"),
        ("late-container-late", "cargo xtask miri"),
    ] {
        let checkout = Checkout::new(name);
        checkout.stand_in(
            "in-toolchain",
            &step_that_interrupts_the_run(
                interrupting,
                "TERM",
                "interrupt\nwait_until asked\n: > \"$CONTAINER\"\nwait_until removed",
            ),
        );
        checkout.stand_in("../stand-ins/python3", NAMES_THE_SCRIPT_TO_INTERRUPT);
        checkout.commit("a container that is slow to start");

        let output = checkout.check("nothing fails");

        assert_eq!(output.status.code(), Some(130), "{name}: {output:?}");
        assert!(!checkout.container().exists(), "{name}");
        assert!(!checkout.lock().exists(), "{name}");
        assert!(!checkout.waited_in_vain(), "{name}");
    }
}

#[test]
fn a_closed_output_leaves_the_next_free_to_start() {
    let checkout = Checkout::new("closed-output");
    let (nobody_reads, output) = std::io::pipe().unwrap();
    drop(nobody_reads);

    let status = checkout
        .command("nothing fails")
        .stdout(output)
        .status()
        .unwrap();

    assert!(matches!(status.code(), Some(1 | 2 | 130)), "{status:?}");
    assert!(!checkout.lock().exists());
}

#[test]
fn a_shallow_clone_is_checked_too() {
    let checkout = Checkout::new("shallow");
    checkout.commit("the work");
    let shallow = checkout.stand_ins.with_file_name("shallow-clone");
    let origin = checkout.stand_ins.with_file_name("origin.git");
    checkout.git(&["push", "--quiet", "origin", "the-work"]);
    checkout.git(&[
        "clone",
        "--quiet",
        "--depth=2",
        "--branch=the-work",
        &format!("file://{}", origin.display()),
        shallow.to_str().unwrap(),
    ]);

    let output = checkout
        .command_of(&shallow.join(SCRIPT), "nothing fails")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0), "{output:?}");
}

#[test]
fn containers_a_killed_run_left_are_stopped_before_the_checkout_changes() {
    let checkout = Checkout::new("left-containers");
    fs::write(checkout.container(), "").unwrap();

    let output = checkout.check("nothing fails");

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(!checkout.container().exists());
    let asked = fs::read_to_string(&checkout.commands_run).unwrap();
    let used = checkout.used().canonicalize().unwrap();
    assert!(asked.contains(&format!(
        "docker ps --all --quiet --filter label=debar.worktree={}\n",
        used.display()
    )));
}

#[test]
fn a_folder_kept_on_another_disk_is_named_as_its_containers_are() {
    let checkout = Checkout::new("linked-folder");
    let elsewhere = checkout.stand_ins.with_file_name("another-disk");
    fs::create_dir(&elsewhere).unwrap();
    symlink(&elsewhere, checkout.directory.join(".git/check-as-ci")).unwrap();

    let output = checkout.check("nothing fails");

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let asked = fs::read_to_string(&checkout.commands_run).unwrap();
    let used = elsewhere.canonicalize().unwrap().join("checkout");
    assert!(asked.contains(&format!("label=debar.worktree={}\n", used.display())));
}

#[test]
fn it_refuses_when_docker_does_not_answer() {
    let checkout = Checkout::new("no-docker");
    checkout.stand_in("../stand-ins/docker", "#!/bin/sh\nexit 1\n");

    let output = checkout.check("nothing fails");

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("docker does not answer"));
    assert_eq!(checkout.commands_run(), "");
    assert!(!checkout.lock().exists());
}

#[test]
fn an_interrupted_run_cleans_up_as_far_as_docker_answers() {
    for (name, answers_again, then) in [
        ("docker-back-later", true, "wait_until removed"),
        ("docker-gone", false, "wait_until asked"),
    ] {
        let checkout = Checkout::new(name);
        if !answers_again {
            fs::write(checkout.stand_ins.join("container.fails-for-good"), "").unwrap();
        }
        checkout.stand_in(
            "in-toolchain",
            &step_that_interrupts_the_run(
                "check --without-tests",
                "TERM",
                &format!(": > \"$CONTAINER\"\nseq 6 > \"$CONTAINER.fails\"\ninterrupt\n{then}"),
            ),
        );
        checkout.stand_in("../stand-ins/python3", NAMES_THE_SCRIPT_TO_INTERRUPT);
        checkout.commit("a run interrupted while docker fails");

        let output = checkout.check("nothing fails");

        assert_eq!(output.status.code(), Some(130), "{name}: {output:?}");
        assert_eq!(checkout.container().exists(), !answers_again, "{name}");
        assert_eq!(checkout.lock().exists(), !answers_again, "{name}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr).contains("containers may still use"),
            !answers_again,
            "{name}"
        );
        assert!(!checkout.waited_in_vain(), "{name}");
    }
}

#[test]
fn a_failed_answer_in_the_last_clean_up_leaves_no_container() {
    let checkout = Checkout::new("last-clean-up");
    checkout.stand_in("in-toolchain", "#!/bin/sh\ncase \"$*\" in *'xtask fuzz '*) : > \"$CONTAINER\"; echo 1 > \"$CONTAINER.fails\" ;; esac\n");
    checkout.commit("docker fails once at the end");

    let output = checkout.check("nothing fails");

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(!checkout.container().exists());
    assert!(!checkout.lock().exists());
}

#[test]
fn the_databases_are_the_runs_own_and_no_other_folder_is_written() {
    let checkout = Checkout::new("databases");
    checkout.stand_in(
        "crates/clamav-signatures/fetch-pinned-databases",
        "#!/bin/sh\nmkdir -p \"$DEBAR_PINNED_DATABASES\" && echo pinned > \"$DEBAR_PINNED_DATABASES/a.cvd\"\n",
    );
    checkout.stand_in(
        "in-toolchain",
        "#!/bin/sh\ncase \"$1\" in cargo) [ \"$(cat \"$DEBAR_PINNED_DATABASES/a.cvd\")\" = pinned ] ;; esac\n",
    );
    checkout.commit("steps that read the databases");
    let named = checkout.stand_ins.with_file_name("named");
    let shared = checkout.directory.join(".git/pinned-databases");
    for folder in [&named, &shared] {
        fs::create_dir(folder).unwrap();
        fs::write(folder.join("a.cvd"), "another worktree's").unwrap();
    }

    let output = checkout
        .command("nothing fails")
        .env("DEBAR_PINNED_DATABASES", &named)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(checkout.databases().join("a.cvd").exists());
    for folder in [&named, &shared] {
        assert_eq!(
            fs::read_to_string(folder.join("a.cvd")).unwrap(),
            "another worktree's"
        );
    }
}

#[test]
fn no_step_reads_databases_that_are_not_the_pinned_ones() {
    let checkout = Checkout::new("unverified-databases");
    checkout.stand_in(
        "crates/clamav-signatures/fetch-pinned-databases",
        "#!/bin/sh\nexit 1\n",
    );
    checkout.stand_in(
        "in-toolchain",
        "#!/bin/sh\ncase \"$1\" in cargo) [ ! -e \"$DEBAR_PINNED_DATABASES\" ] ;; esac\n",
    );
    checkout.commit("a fetch that fails");
    fs::create_dir_all(checkout.databases()).unwrap();
    fs::write(checkout.databases().join("a.cvd"), "an older one").unwrap();
    let interrupted = checkout
        .databases()
        .with_file_name("pinned-databases.downloading.abc123");
    fs::create_dir(&interrupted).unwrap();

    let output = checkout.check("nothing else fails");

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(result_line(&output).contains(": databases;"), "{output:?}");
    assert!(!interrupted.exists());
}

#[test]
fn it_refuses_while_containers_that_cannot_be_stopped_use_the_checkout() {
    let checkout = Checkout::new("containers-that-stay");
    fs::write(checkout.container(), "").unwrap();
    fs::write(checkout.stand_ins.join("container.stays"), "").unwrap();

    let output = checkout.check("nothing fails");

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(checkout.commands_run(), "");
    assert!(!checkout.used().exists());
    assert!(checkout.lock().exists());
}

#[test]
fn the_next_run_keeps_the_input_a_failed_fuzz_target_left() {
    let checkout = Checkout::new("crash-input");
    let failed = checkout.check("cargo xtask fuzz 60");
    let found = checkout.used().join("fuzz/artifacts/a_target");
    fs::create_dir_all(&found).unwrap();
    fs::write(found.join("crash-1"), "").unwrap();

    checkout.check("nothing fails");

    assert!(
        String::from_utf8_lossy(&failed.stdout).contains("check-as-ci/checkout/fuzz/artifacts")
    );
    assert!(found.join("crash-1").exists());
}

#[test]
fn a_run_started_by_a_git_hook_or_alias_leaves_the_callers_worktree_alone() {
    let checkout = Checkout::new("from-a-hook");
    assert_eq!(checkout.check("nothing fails").status.code(), Some(0));
    checkout.stand_in("in-toolchain", "#!/bin/sh\nexit 1\n");
    checkout.commit("a commit that fails");
    let linked = checkout.stand_ins.with_file_name("linked");
    checkout.git(&[
        "worktree",
        "add",
        "--quiet",
        "-b",
        "linked",
        linked.to_str().unwrap(),
    ]);
    fs::write(checkout.directory.join(".git/info/exclude"), "/study/\n").unwrap();
    fs::create_dir(linked.join("study")).unwrap();
    let git_directory = Checkout::git_in(&linked, &["rev-parse", "--absolute-git-dir"]);

    for with_the_folder in [false, true] {
        let mut command = checkout.command("nothing fails");
        command.env("GIT_DIR", &git_directory);
        if with_the_folder {
            command.env("GIT_WORK_TREE", &linked);
        }
        let output = command.output().unwrap();

        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(linked.join("study").exists());
        assert_eq!(
            Checkout::git_in(&linked, &["branch", "--show-current"]),
            "linked"
        );
    }
}

#[test]
fn a_damaged_clone_never_turns_git_on_the_callers_folder() {
    let checkout = Checkout::new("damaged-clone");
    assert_eq!(checkout.check("nothing fails").status.code(), Some(0));
    checkout.stand_in("in-toolchain", "#!/bin/sh\nexit 1\n");
    checkout.commit("a commit that fails");
    checkout.git(&[
        "config",
        "core.worktree",
        checkout.directory.to_str().unwrap(),
    ]);
    fs::write(checkout.directory.join(".git/info/exclude"), "/study/\n").unwrap();
    fs::create_dir(checkout.directory.join("study")).unwrap();
    fs::write(checkout.used().join(".git/HEAD"), "").unwrap();

    let output = checkout.check("nothing fails");

    assert!(matches!(output.status.code(), Some(1 | 2)), "{output:?}");
    assert!(checkout.directory.join("study").exists());
    assert_eq!(
        Checkout::git_in(&checkout.directory, &["branch", "--show-current"]),
        "the-work"
    );
}

#[test]
fn an_empty_git_folder_where_the_clone_belongs_becomes_the_clone() {
    let checkout = Checkout::new("half-made-clone");
    fs::create_dir_all(checkout.used().join(".git")).unwrap();

    let output = checkout.check("nothing fails");

    assert_eq!(output.status.code(), Some(0), "{output:?}");
}

#[test]
fn a_clone_it_cannot_use_is_named_and_nothing_runs() {
    let checkout = Checkout::new("unusable-clone");
    assert_eq!(checkout.check("nothing fails").status.code(), Some(0));
    fs::write(checkout.used().join(".git/index.lock"), "").unwrap();
    fs::write(&checkout.commands_run, "").unwrap();

    let output = checkout.check("nothing fails");

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("check-as-ci/checkout"));
    assert_eq!(checkout.commands_run(), "");
    assert!(!checkout.lock().exists());
}

#[test]
fn it_sees_the_tags_origin_has_and_no_other() {
    let checkout = Checkout::new("tags");
    checkout.git(&["tag", "v1"]);
    checkout.git(&["push", "--quiet", "origin", "v1"]);
    checkout.git(&["tag", "--delete", "v1"]);
    checkout.git(&["tag", "v2"]);
    let tags = || Checkout::git_in(&checkout.used(), &["tag"]);

    checkout.check("nothing fails");
    assert_eq!(tags(), "v1");

    checkout.git(&["push", "--quiet", "origin", ":v1"]);
    checkout.check("nothing fails");
    assert_eq!(tags(), "");
}

#[test]
fn a_hook_or_line_ending_setting_changes_nothing_in_what_is_checked() {
    let checkout = Checkout::new("hooks-and-line-endings");
    checkout.stand_in("needed", "committed\n");
    checkout.stand_in(
        "../stand-ins/python3",
        "#!/bin/sh\n[ \"$(od -An -c needed | tr -d ' ')\" = 'committed\\n' ]\n",
    );
    checkout.commit("a file with one content");
    checkout.check("nothing fails");
    let hook = checkout.used().join(".git/hooks/post-checkout");
    fs::create_dir_all(hook.parent().unwrap()).unwrap();
    fs::write(&hook, "#!/bin/sh\necho hooked > needed\n").unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    checkout.stand_in("needed", "changed\n");
    checkout.commit("a change of the file");
    checkout.stand_in("needed", "committed\n");
    checkout.commit("the file as it was");
    fs::write(checkout.used().join("needed"), "").unwrap();

    let output = checkout
        .command("nothing fails")
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "core.autocrlf")
        .env("GIT_CONFIG_VALUE_0", "true")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0), "{output:?}");
}

#[test]
fn it_refuses_to_start_beside_another_run() {
    let checkout = Checkout::new("two-at-once");
    let running = checkout.directory.join(".git/check-as-ci/running");
    fs::create_dir_all(&running).unwrap();

    let output = checkout.check("nothing fails");

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(checkout.commands_run(), "");
    assert!(running.exists());
}

#[test]
fn it_compares_with_main_as_it_is_now_whatever_the_clone_fetches() {
    let checkout = Checkout::new("narrow-clone");
    checkout.git(&["checkout", "--quiet", "main"]);
    checkout.commit("later on main");
    checkout.git(&["push", "--quiet", "origin", "main"]);
    checkout.git(&["update-ref", "refs/remotes/origin/main", "the-work"]);
    checkout.git(&[
        "config",
        "remote.origin.fetch",
        "+refs/heads/the-work:refs/remotes/origin/the-work",
    ]);
    checkout.git(&["checkout", "--quiet", "the-work"]);

    let output = checkout.check("nothing fails");

    assert_eq!(output.status.code(), Some(2), "{output:?}");
}

#[test]
fn it_refuses_when_main_cannot_be_fetched() {
    let checkout = Checkout::new("no-origin");
    checkout.git(&["fetch", "--quiet", "origin", "main"]);
    checkout.git(&["remote", "set-url", "origin", "/nowhere"]);

    let output = checkout.check("nothing fails");

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(checkout.commands_run(), "");
}

#[test]
fn it_refuses_another_toolchain_than_the_one_ci_runs() {
    let checkout = Checkout::new("another-toolchain");

    let output = checkout
        .command("nothing fails")
        .env("DEBAR_TOOLCHAIN_IMAGE", "another")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(checkout.commands_run(), "");
}

#[test]
fn it_leaves_the_tests_that_need_ipv6_to_ci_only_where_there_is_none() {
    let with = Checkout::new("ipv6");
    let without = Checkout::new("no-ipv6");

    let complete = with.check("nothing fails");
    let partial = without.check("/proc/net/if_inet6");

    assert!(!result_line(&complete).contains("IPv6"));
    assert!(
        with.commands_run()
            .contains("--shard 1/2 [a-token] [every test]")
    );
    assert_eq!(partial.status.code(), Some(0), "{partial:?}");
    assert!(result_line(&partial).contains("the test that needs IPv6"));
    assert!(
        without
            .commands_run()
            .contains("--shard 1/2 [a-token] [without-ipv6]")
    );
}

#[test]
fn it_says_so_when_github_refuses_the_token_the_workflow_audit_asks_with() {
    let checkout = Checkout::new("token-refused");

    let output = checkout.check("gh api rate_limit");

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("(no GH_TOKEN it accepts)"));
    assert!(
        checkout
            .commands_run()
            .contains("check --without-tests [no token]")
    );
}

#[test]
fn a_machine_without_ipv6_leaves_out_one_test_that_exists_and_ci_leaves_out_none() {
    let settings: toml::Table = read(".config/nextest.toml").parse().unwrap();
    let profiles = settings.get("profile").unwrap();
    let test = "a_tcp_listener_listens_only_on_the_address_it_names";
    let all_but_the_test =
        format!("default-filter = \"not (binary(daemon_listeners_lazyspec) & test(={test}))\"");

    assert!(
        profiles
            .get("default")
            .unwrap()
            .get("default-filter")
            .is_none()
    );
    assert_eq!(
        profiles.get("without-ipv6").unwrap().as_table().unwrap(),
        &all_but_the_test.parse::<toml::Table>().unwrap()
    );
    assert!(
        read("crates/platform/tests/daemon_listeners_lazyspec.rs")
            .contains(&format!("fn {test}()"))
    );
    assert!(!read(WORKFLOW).contains("NEXTEST_PROFILE"));
}

#[test]
fn every_job_ci_shares_out_runs_every_share() {
    let workflow = read(WORKFLOW);
    let (_, jobs) = workflow.split_once("\njobs:\n").unwrap();
    let jobs_in_parts: Vec<&str> = jobs
        .split("\n\n")
        .filter(|job| job.contains("matrix.part"))
        .collect();

    assert_eq!(jobs_in_parts.len(), 2);
    for job in jobs_in_parts {
        let shares = shares_of(job);
        let expected: Vec<String> = (1..=shares.len())
            .map(|number| format!("{number}/{}", shares.len()))
            .collect();
        assert_eq!(shares, expected);
    }
}
