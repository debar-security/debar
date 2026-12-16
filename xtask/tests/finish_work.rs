#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const GITHUB_URL: &str = "https://github.com/acme/debar.git";
const REPOSITORY_ELSEWHERE: &str = "/elsewhere/.git";

const FAKE_GH: &str = r#"#!/bin/sh
echo "gh $*" >> "$FAKE_LOG"
branch=
for argument in "$@"; do
    case "$argument" in head=*) branch="${argument#head=*:}" ;; esac
done
file="$FAKE_PULLS/$(printf '%s' "$branch" | tr / _)"
if [ -f "$file" ]; then cat "$file"; fi
"#;

const FAKE_DOCKER: &str = r#"#!/bin/sh
echo "docker $*" >> "$FAKE_LOG"
repository=
for argument in "$@"; do
    case "$argument" in label=debar.repository=*) repository="${argument#label=debar.repository=}" ;; esac
done
listing() {
    if [ -f "$FAKE_DOCKER_RESOURCES" ]; then
        awk -F '\t' -v kind="$1" -v repository="$repository" 'BEGIN { OFS = "\t" } $1 == kind && $5 == repository { print $1, $2, $3, $4 }' "$FAKE_DOCKER_RESOURCES"
    fi
}
case "$1 ${2:-}" in
    "ps --all") listing container ;;
    "network ls") listing network ;;
    "volume ls") listing volume ;;
esac
"#;

struct Machine {
    root: PathBuf,
    main_checkout: PathBuf,
    origin: PathBuf,
}

impl Machine {
    fn new(name: &str) -> Self {
        let root = new_directory(name);
        let origin = root.join("origin.git");
        let main_checkout = root.join("debar");
        let machine = Self {
            root,
            main_checkout,
            origin,
        };
        git(
            &machine.root,
            &["init", "--quiet", "--bare", "-b", "main", "origin.git"],
        );
        git(&machine.root, &["init", "--quiet", "-b", "main", "debar"]);
        let insteadof = format!("url.{}.insteadOf", machine.origin.display());
        git(&machine.main_checkout, &["config", &insteadof, GITHUB_URL]);
        git(
            &machine.main_checkout,
            &["remote", "add", "origin", GITHUB_URL],
        );
        write(&machine.main_checkout.join(".gitignore"), "/target/\n");
        write(
            &machine.main_checkout.join("finish-work"),
            &fs::read_to_string(script()).unwrap_or_else(|error| panic!("{error}")),
        );
        commit_all(&machine.main_checkout, "The first commit");
        git(
            &machine.main_checkout,
            &["push", "--quiet", "-u", "origin", "main"],
        );
        git(
            &machine.main_checkout,
            &["remote", "set-head", "origin", "main"],
        );
        write(&machine.root.join("fake/bin/gh"), FAKE_GH);
        write(&machine.root.join("fake/bin/docker"), FAKE_DOCKER);
        make_executable(&machine.root.join("fake/bin/gh"));
        make_executable(&machine.root.join("fake/bin/docker"));
        fs::create_dir_all(machine.root.join("fake/pulls"))
            .unwrap_or_else(|error| panic!("{error}"));
        write(&machine.root.join("fake/log"), "");
        machine
    }

    fn common_directory(&self) -> String {
        self.main_checkout.join(".git").display().to_string()
    }

    fn worktree(&self, name: &str) -> PathBuf {
        self.root.join("debar-worktrees").join(name)
    }

    fn start_work(&self, branch: &str, name: &str) -> PathBuf {
        let path = self.worktree(name);
        let path_text = path.display().to_string();
        git(
            &self.main_checkout,
            &[
                "worktree",
                "add",
                "--quiet",
                "-b",
                branch,
                &path_text,
                "origin/main",
            ],
        );
        path
    }

    fn merge_into_main(&self, branch: &str) {
        git(&self.main_checkout, &["fetch", "--quiet", "origin"]);
        let remote_branch = format!("origin/{branch}");
        git(
            &self.main_checkout,
            &[
                "merge",
                "--quiet",
                "--no-ff",
                "-m",
                "Merge the work",
                &remote_branch,
            ],
        );
        git(&self.main_checkout, &["push", "--quiet", "origin", "main"]);
    }

    fn pull_request(&self, branch: &str, line: &str) {
        write(
            &self.root.join("fake/pulls").join(branch.replace('/', "_")),
            &format!("{line}\n"),
        );
    }

    fn docker_resources(&self, lines: &[(&str, &str, &str, &str, &str)]) {
        let text: String = lines
            .iter()
            .map(|(kind, name, branch, worktree, repository)| {
                [*kind, *name, *branch, *worktree, *repository].join("\t") + "\n"
            })
            .collect();
        write(&self.root.join("fake/docker"), &text);
    }

    fn finish_work(&self, from: &Path, arguments: &[&str]) -> Output {
        let path = format!(
            "{}:{}",
            self.root.join("fake/bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        hermetic(
            Command::new("sh")
                .arg(self.main_checkout.join("finish-work"))
                .args(arguments),
        )
        .current_dir(from)
        .env("PATH", path)
        .env("HOME", &self.root)
        .env("FAKE_LOG", self.root.join("fake/log"))
        .env("FAKE_PULLS", self.root.join("fake/pulls"))
        .env("FAKE_DOCKER_RESOURCES", self.root.join("fake/docker"))
        .output()
        .unwrap_or_else(|error| panic!("cannot run finish-work: {error}"))
    }

    fn removed_docker_resources(&self) -> Vec<String> {
        fs::read_to_string(self.root.join("fake/log"))
            .unwrap_or_default()
            .lines()
            .filter(|line| {
                ["docker rm ", "docker volume rm ", "docker network rm "]
                    .iter()
                    .any(|removal| line.starts_with(removal))
            })
            .map(str::to_owned)
            .collect()
    }

    fn has_local_branch(&self, branch: &str) -> bool {
        succeeds(
            &self.main_checkout,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("refs/heads/{branch}"),
            ],
        )
    }

    fn has_origin_branch(&self, branch: &str) -> bool {
        succeeds(
            &self.origin,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("refs/heads/{branch}"),
            ],
        )
    }
}

fn report(output: &Output) -> String {
    format!(
        "exit {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn assert_refused(output: &Output, reason: &str) {
    let text = report(output);
    assert_eq!(output.status.code(), Some(3), "{text}");
    assert!(text.contains(reason), "expected {reason:?} in\n{text}");
}

fn assert_finished(output: &Output) {
    assert_eq!(output.status.code(), Some(0), "{}", report(output));
}

#[test]
fn finishing_merged_work_removes_its_worktree_branches_and_docker_resources_only() {
    let machine = Machine::new("merged");
    let finished = machine.start_work("feature/finished", "finished");
    commit_and_push(&finished, "finished.txt");
    write(&finished.join("target/debug/big"), "build output");
    machine.merge_into_main("feature/finished");
    let ongoing = machine.start_work("feature/ongoing", "ongoing");
    commit_and_push(&ongoing, "ongoing.txt");
    let common = machine.common_directory();
    let finished_text = finished.display().to_string();
    machine.docker_resources(&[
        (
            "volume",
            "finished-volume",
            "feature/finished",
            &finished_text,
            &common,
        ),
        (
            "container",
            "finished-container",
            "feature/finished",
            &finished_text,
            &common,
        ),
        ("volume", "ongoing-volume", "feature/ongoing", "", &common),
        (
            "volume",
            "elsewhere-volume",
            "feature/finished",
            "",
            REPOSITORY_ELSEWHERE,
        ),
    ]);

    let output = machine.finish_work(&finished, &[]);

    assert_finished(&output);
    assert!(!finished.exists(), "{}", report(&output));
    assert!(!machine.has_local_branch("feature/finished"));
    assert!(!machine.has_origin_branch("feature/finished"));
    assert_eq!(
        machine.removed_docker_resources(),
        vec![
            "docker rm --force finished-container".to_owned(),
            "docker volume rm finished-volume".to_owned()
        ]
    );
    assert!(ongoing.join("ongoing.txt").exists());
    assert!(machine.has_local_branch("feature/ongoing"));
    assert!(machine.has_origin_branch("feature/ongoing"));
}

#[test]
fn work_not_in_main_and_held_by_no_closed_pull_request_is_refused() {
    let machine = Machine::new("unmerged");
    let worktree = machine.start_work("feature/unmerged", "unmerged");
    commit_and_push(&worktree, "unmerged.txt");
    let common = machine.common_directory();
    machine.docker_resources(&[("volume", "unmerged-volume", "feature/unmerged", "", &common)]);

    let output = machine.finish_work(&worktree, &[]);

    assert_refused(&output, "no pull request holds it");
    assert!(worktree.join("unmerged.txt").exists());
    assert!(machine.has_local_branch("feature/unmerged"));
    assert!(machine.has_origin_branch("feature/unmerged"));
    assert_eq!(machine.removed_docker_resources(), Vec::<String>::new());
}

#[test]
fn work_whose_pull_request_is_open_is_refused() {
    let machine = Machine::new("open");
    let worktree = machine.start_work("feature/open", "open");
    let tip = commit_and_push(&worktree, "open.txt");
    machine.pull_request("feature/open", &format!("7\topen\tclosed\t{tip}"));

    let output = machine.finish_work(&machine.main_checkout, &["feature/open"]);

    assert_refused(&output, "pull request #7 is open");
    assert!(worktree.exists());
    assert!(machine.has_origin_branch("feature/open"));
}

#[test]
fn work_whose_pull_request_closed_at_its_tip_is_finished() {
    let machine = Machine::new("closed");
    let worktree = machine.start_work("feature/closed", "closed");
    let tip = commit_and_push(&worktree, "closed.txt");
    machine.pull_request("feature/closed", &format!("8\tclosed\tclosed\t{tip}"));

    let output = machine.finish_work(&machine.main_checkout, &["feature/closed"]);

    assert_finished(&output);
    assert!(String::from_utf8_lossy(&output.stdout).contains("pull request #8 closed"));
    assert!(!worktree.exists());
    assert!(!machine.has_local_branch("feature/closed"));
    assert!(!machine.has_origin_branch("feature/closed"));
}

#[test]
fn commits_made_after_the_pull_request_closed_are_refused() {
    let machine = Machine::new("after-close");
    let worktree = machine.start_work("feature/after-close", "after-close");
    let closed_at = commit_and_push(&worktree, "first.txt");
    machine.pull_request(
        "feature/after-close",
        &format!("9\tclosed\tmerged\t{closed_at}"),
    );
    write(&worktree.join("second.txt"), "more work\n");
    commit_all(&worktree, "More work");

    let output = machine.finish_work(&worktree, &[]);

    assert_refused(
        &output,
        "commits that no merged or closed pull request holds",
    );
    assert!(worktree.join("second.txt").exists());
}

#[test]
fn commits_pushed_to_origin_after_the_merge_are_refused() {
    let machine = Machine::new("pushed-after");
    let worktree = machine.start_work("feature/pushed-after", "pushed-after");
    commit_and_push(&worktree, "merged.txt");
    machine.merge_into_main("feature/pushed-after");
    commit_and_push(&worktree, "later.txt");
    git(&worktree, &["reset", "--quiet", "--hard", "HEAD~1"]);

    let output = machine.finish_work(&worktree, &[]);

    assert_refused(&output, "no pull request holds it");
    assert!(worktree.exists());
    assert!(machine.has_origin_branch("feature/pushed-after"));
}

#[test]
fn a_worktree_with_uncommitted_changes_is_refused_even_when_merged() {
    let machine = Machine::new("dirty");
    let worktree = machine.start_work("feature/dirty", "dirty");
    commit_and_push(&worktree, "dirty.txt");
    machine.merge_into_main("feature/dirty");
    write(&worktree.join("notes.md"), "not committed\n");

    let output = machine.finish_work(&worktree, &[]);

    assert_refused(&output, "changes not committed");
    assert!(worktree.join("notes.md").exists());
    assert!(machine.has_local_branch("feature/dirty"));
}

#[test]
fn the_main_checkout_and_the_default_branch_are_never_finished() {
    let machine = Machine::new("main");

    let from_main_checkout = machine.finish_work(&machine.main_checkout, &[]);
    let naming_main = machine.finish_work(&machine.main_checkout, &["main"]);

    assert_refused(&from_main_checkout, "the main checkout is never removed");
    assert_refused(&naming_main, "the main checkout is never removed");
    assert!(machine.main_checkout.join(".git").exists());
    assert!(machine.has_origin_branch("main"));
}

#[test]
fn pushed_work_leaves_the_machine_and_keeps_its_branch_on_origin() {
    let machine = Machine::new("pushed");
    let worktree = machine.start_work("autofix/12", "pushed");
    let tip = commit_and_push(&worktree, "pushed.txt");
    machine.pull_request("autofix/12", &format!("12\topen\tclosed\t{tip}"));
    let common = machine.common_directory();
    machine.docker_resources(&[("volume", "pushed-volume", "autofix/12", "", &common)]);

    let output = machine.finish_work(&worktree, &["--pushed"]);

    assert_finished(&output);
    assert!(!worktree.exists(), "{}", report(&output));
    assert!(!machine.has_local_branch("autofix/12"));
    assert!(machine.has_origin_branch("autofix/12"));
    assert_eq!(
        machine.removed_docker_resources(),
        vec!["docker volume rm pushed-volume".to_owned()]
    );
}

#[test]
fn work_with_a_commit_not_on_origin_is_refused_when_pushed_is_asked() {
    let machine = Machine::new("unpushed");
    let worktree = machine.start_work("autofix/13", "unpushed");
    commit_and_push(&worktree, "pushed.txt");
    write(&worktree.join("unpushed.txt"), "only here\n");
    commit_all(&worktree, "Not pushed");

    let output = machine.finish_work(&worktree, &["--pushed"]);

    assert_refused(&output, "is on neither origin/autofix/13 nor origin/main");
    assert!(worktree.join("unpushed.txt").exists());
    assert!(machine.has_local_branch("autofix/13"));
}

#[test]
fn a_dry_run_reports_and_removes_nothing() {
    let machine = Machine::new("dry-run");
    let worktree = machine.start_work("feature/dry-run", "dry-run");
    commit_and_push(&worktree, "dry-run.txt");
    machine.merge_into_main("feature/dry-run");
    let common = machine.common_directory();
    machine.docker_resources(&[("volume", "dry-run-volume", "feature/dry-run", "", &common)]);

    let output = machine.finish_work(&worktree, &["--dry-run"]);

    assert_finished(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("would remove Docker volume dry-run-volume"),
        "{stdout}"
    );
    assert!(
        stdout.contains("would delete origin/feature/dry-run"),
        "{stdout}"
    );
    assert!(worktree.exists());
    assert!(machine.has_local_branch("feature/dry-run"));
    assert!(machine.has_origin_branch("feature/dry-run"));
    assert_eq!(machine.removed_docker_resources(), Vec::<String>::new());
}

#[test]
fn a_sweep_removes_finished_work_and_leftovers_and_keeps_everything_else() {
    let machine = Machine::new("sweep");
    let finished = machine.start_work("feature/finished", "finished");
    commit_and_push(&finished, "finished.txt");
    machine.merge_into_main("feature/finished");
    let ongoing = machine.start_work("feature/ongoing", "ongoing");
    commit_and_push(&ongoing, "ongoing.txt");
    let fresh = machine.start_work("feature/fresh", "fresh");
    let detached_landed = machine.start_work("feature/detached-landed", "detached-landed");
    commit_and_push(&detached_landed, "detached-landed.txt");
    machine.merge_into_main("feature/detached-landed");
    git(&detached_landed, &["switch", "--quiet", "--detach"]);
    let detached_unlanded = machine.start_work("feature/detached-unlanded", "detached-unlanded");
    write(
        &detached_unlanded.join("detached-unlanded.txt"),
        "only here\n",
    );
    commit_all(&detached_unlanded, "Not landed");
    git(&detached_unlanded, &["switch", "--quiet", "--detach"]);
    let branch_only = machine.start_work("feature/branch-only", "branch-only");
    commit_and_push(&branch_only, "branch-only.txt");
    machine.merge_into_main("feature/branch-only");
    git(
        &machine.main_checkout,
        &["worktree", "remove", &branch_only.display().to_string()],
    );
    let build_output_only = leftover(&machine, "build-output-only");
    let holding_notes = leftover(&machine, "holding-notes");
    write(&holding_notes.join("notes.md"), "a note no commit holds\n");
    let not_a_worktree = machine.worktree("not-a-worktree");
    write(&not_a_worktree.join("target/out"), "someone else's\n");
    let common = machine.common_directory();
    machine.docker_resources(&[
        ("volume", "gone-branch-volume", "feature/gone", "", &common),
        ("volume", "ongoing-volume", "feature/ongoing", "", &common),
        (
            "volume",
            "elsewhere-volume",
            "feature/gone",
            "",
            REPOSITORY_ELSEWHERE,
        ),
    ]);

    let output = machine.finish_work(&machine.main_checkout, &["--sweep"]);

    assert_finished(&output);
    let text = report(&output);
    assert!(!finished.exists(), "{text}");
    assert!(!machine.has_local_branch("feature/finished"), "{text}");
    assert!(!machine.has_local_branch("feature/branch-only"), "{text}");
    assert!(!machine.has_origin_branch("feature/branch-only"), "{text}");
    assert!(!build_output_only.exists(), "{text}");
    assert!(ongoing.join("ongoing.txt").exists(), "{text}");
    assert!(machine.has_origin_branch("feature/ongoing"), "{text}");
    assert!(fresh.exists(), "{text}");
    assert!(!detached_landed.exists(), "{text}");
    assert!(
        detached_unlanded.join("detached-unlanded.txt").exists(),
        "{text}"
    );
    assert!(text.contains("which is not in origin/main"), "{text}");
    assert!(machine.has_local_branch("feature/fresh"), "{text}");
    assert!(holding_notes.join("notes.md").exists(), "{text}");
    assert!(not_a_worktree.join("target/out").exists(), "{text}");
    assert_eq!(
        machine.removed_docker_resources(),
        vec!["docker volume rm gone-branch-volume".to_owned()],
        "{text}"
    );
}

fn leftover(machine: &Machine, name: &str) -> PathBuf {
    let path = machine.start_work(&format!("feature/{name}"), name);
    write(&path.join("target/debug/big"), "build output");
    let metadata = PathBuf::from(machine.common_directory())
        .join("worktrees")
        .join(name);
    fs::remove_dir_all(metadata).unwrap_or_else(|error| panic!("{error}"));
    git(
        &machine.main_checkout,
        &["branch", "--quiet", "-D", &format!("feature/{name}")],
    );
    path
}

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
        .join("finish-work")
}

fn head(directory: &Path) -> String {
    let output = hermetic(Command::new("git").args(["rev-parse", "HEAD"]))
        .current_dir(directory)
        .output()
        .unwrap_or_else(|error| panic!("{error}"));
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn commit_all(directory: &Path, message: &str) {
    git(directory, &["add", "--all"]);
    git(directory, &["commit", "--quiet", "-m", message]);
}

fn git(directory: &Path, arguments: &[&str]) {
    let output = hermetic(Command::new("git").args(arguments))
        .current_dir(directory)
        .output()
        .unwrap_or_else(|error| panic!("cannot run git: {error}"));
    assert!(
        output.status.success(),
        "git {arguments:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn succeeds(directory: &Path, arguments: &[&str]) -> bool {
    hermetic(Command::new("git").args(arguments))
        .current_dir(directory)
        .output()
        .is_ok_and(|output| output.status.success())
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
            "debar-finish-work-{}-{attempt}-{name}",
            std::process::id()
        ));
        match fs::create_dir(&directory) {
            Ok(()) => {
                return fs::canonicalize(&directory).unwrap_or_else(|error| panic!("{error}"));
            }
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
    command
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.org")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.org")
}

#[cfg(unix)]
fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    assert!(fs::set_permissions(path, fs::Permissions::from_mode(0o755)).is_ok());
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) {}

fn commit_and_push(worktree: &Path, file: &str) -> String {
    write(&worktree.join(file), &format!("work on {file}\n"));
    commit_all(worktree, &format!("Add {file}"));
    git(worktree, &["push", "--quiet", "-u", "origin", "HEAD"]);
    head(worktree)
}
