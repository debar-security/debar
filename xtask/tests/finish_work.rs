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
if [ -f "$FAKE_GH_HOOK" ]; then sh "$FAKE_GH_HOOK" > /dev/null 2>&1; rm -f "$FAKE_GH_HOOK"; fi
if [ -f "$FAKE_GH_SIGNAL" ]; then rm -f "$FAKE_GH_SIGNAL"; kill -TERM "$PPID"; sleep 1; fi
"#;

const FAKE_DOCKER: &str = r#"#!/bin/sh
echo "docker $*" >> "$FAKE_LOG"
if [ -f "$FAKE_DOCKER_DOWN" ]; then exit 1; fi
repository=
last=
for argument in "$@"; do
    case "$argument" in label=debar.repository=*) repository="${argument#label=debar.repository=}" ;; esac
    last="$argument"
done
removed() {
    [ -f "$FAKE_DOCKER_REMOVED" ] && grep -qxF "$1" "$FAKE_DOCKER_REMOVED"
}
listing() {
    [ -f "$FAKE_DOCKER_RESOURCES" ] || return 0
    awk -F '\t' -v kind="$1" -v repository="$repository" 'BEGIN { OFS = "\t" } $1 == kind && $5 == repository { print $1, $2, $3, $4 }' "$FAKE_DOCKER_RESOURCES" > "$FAKE_LOG.listing"
    while IFS= read -r line; do
        removed "$(printf '%s' "$line" | cut -f 2)" || printf '%s\n' "$line"
    done < "$FAKE_LOG.listing"
}
inspect() {
    if removed "$last"; then exit 1; fi
    for source in "$FAKE_DOCKER_INSPECT" "$FAKE_DOCKER_RESOURCES"; do
        [ -f "$source" ] || continue
        line="$(awk -F '\t' -v id="$last" 'BEGIN { OFS = "\t" } $2 == id { print $5, $3, $4; exit }' "$source")"
        if [ -n "$line" ]; then printf '%s\n' "$line"; exit 0; fi
    done
    exit 1
}
remove() {
    if removed "$last"; then exit 1; fi
    echo "$last" >> "$FAKE_DOCKER_REMOVED"
    if [ -f "$FAKE_DOCKER_HOOK" ]; then sh "$FAKE_DOCKER_HOOK" > /dev/null 2>&1; rm -f "$FAKE_DOCKER_HOOK"; fi
}
case "$1 ${2:-}" in
    "ps --all") listing container ;;
    "network ls") listing network ;;
    "volume ls") listing volume ;;
    "container inspect" | "network inspect" | "volume inspect") inspect ;;
    "rm --force" | "network rm" | "volume rm") remove ;;
    "volume create" | "run "*) printf '%s\n' "$@" > "$FAKE_DOCKER_ARGUMENTS" ;;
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
        self.finish_work_with_first_on_path(from, arguments, None)
    }

    fn finish_work_with_fuzz_corpus(
        &self,
        from: &Path,
        arguments: &[&str],
        corpus: &Path,
    ) -> Output {
        self.finish_work_in_environment(from, arguments, None, Some(corpus))
    }

    fn finish_work_with_first_on_path(
        &self,
        from: &Path,
        arguments: &[&str],
        first: Option<&Path>,
    ) -> Output {
        self.finish_work_in_environment(from, arguments, first, None)
    }

    fn finish_work_in_environment(
        &self,
        from: &Path,
        arguments: &[&str],
        first: Option<&Path>,
        corpus: Option<&Path>,
    ) -> Output {
        let first = first.map_or_else(String::new, |directory| format!("{}:", directory.display()));
        let path = format!(
            "{first}{}:{}",
            self.root.join("fake/bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let fake = |name: &str| self.root.join("fake").join(name);
        hermetic(
            Command::new("sh")
                .arg(self.main_checkout.join("finish-work"))
                .args(arguments),
        )
        .current_dir(from)
        .env("PATH", path)
        .env("HOME", &self.root)
        .env_remove("DEBAR_FUZZ_CORPUS")
        .envs(corpus.map(|corpus| ("DEBAR_FUZZ_CORPUS", corpus)))
        .env("FAKE_LOG", fake("log"))
        .env("FAKE_PULLS", fake("pulls"))
        .env("FAKE_DOCKER_RESOURCES", fake("docker"))
        .env("FAKE_DOCKER_ARGUMENTS", fake("docker-arguments"))
        .env("FAKE_DOCKER_DOWN", fake("docker-down"))
        .env("FAKE_DOCKER_REMOVED", fake("docker-removed"))
        .env("FAKE_DOCKER_INSPECT", fake("docker-inspect"))
        .env("FAKE_DOCKER_HOOK", fake("docker-hook"))
        .env("FAKE_GH_HOOK", fake("gh-hook"))
        .env("FAKE_GH_SIGNAL", fake("gh-signal"))
        .env("FAKE_CHMOD_HOOK", fake("chmod-hook"))
        .env("FAKE_MV_HOOK", fake("mv-hook"))
        .env("FAKE_MV_SIGNAL", fake("mv-signal"))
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

    assert_refused(&output, "holds what git has not committed: ?? notes.md");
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

#[test]
fn a_sweep_keeps_a_new_worktree_started_from_a_merged_pull_requests_head() {
    let machine = Machine::new("from-merged-head");
    let merged = machine.start_work("feature/merged", "merged");
    commit_and_push(&merged, "merged.txt");
    machine.merge_into_main("feature/merged");
    let follow_up = machine.worktree("follow-up");
    git(
        &machine.main_checkout,
        &[
            "worktree",
            "add",
            "--quiet",
            "-b",
            "feature/follow-up",
            &follow_up.display().to_string(),
            "origin/feature/merged",
        ],
    );

    let output = machine.finish_work(&machine.main_checkout, &["--sweep"]);

    assert_finished(&output);
    let text = report(&output);
    assert!(follow_up.exists(), "{text}");
    assert!(machine.has_local_branch("feature/follow-up"), "{text}");
    assert!(
        text.contains("feature/follow-up: kept, no commits of its own since it was created"),
        "{text}"
    );
}

#[test]
fn a_stale_origin_branch_of_the_same_name_never_finishes_a_new_worktree() {
    let machine = Machine::new("stale-origin");
    let first = machine.start_work("feature/reused", "first");
    commit_and_push(&first, "first.txt");
    machine.merge_into_main("feature/reused");
    git(
        &machine.main_checkout,
        &["worktree", "remove", &first.display().to_string()],
    );
    git(
        &machine.main_checkout,
        &["branch", "--quiet", "-D", "feature/reused"],
    );
    let again = machine.start_work("feature/reused", "again");

    let sweep = machine.finish_work(&machine.main_checkout, &["--sweep"]);
    let by_name = machine.finish_work(&again, &[]);

    assert_finished(&sweep);
    assert_refused(&by_name, "no commits of its own since it was created");
    assert!(again.exists(), "{}", report(&sweep));
    assert!(machine.has_local_branch("feature/reused"));
    assert!(machine.has_origin_branch("feature/reused"));
}

#[test]
fn pushed_work_is_kept_when_origin_cannot_be_fetched() {
    let machine = Machine::new("fetch-fails");
    let worktree = machine.start_work("autofix/20", "fetch-fails");
    commit_and_push(&worktree, "fetch-fails.txt");
    git(&machine.origin, &["branch", "--quiet", "-D", "autofix/20"]);
    fs::rename(&machine.origin, machine.root.join("origin-unreachable.git"))
        .unwrap_or_else(|error| panic!("{error}"));

    let output = machine.finish_work(&worktree, &["--pushed"]);

    assert_eq!(output.status.code(), Some(1), "{}", report(&output));
    assert!(report(&output).contains("fetching origin failed"));
    assert!(worktree.join("fetch-fails.txt").exists());
    assert!(machine.has_local_branch("autofix/20"));
}

#[test]
fn a_commit_made_while_the_work_is_judged_is_kept() {
    let machine = Machine::new("racing");
    let worktree = machine.start_work("feature/racing", "racing");
    let tip = commit_and_push(&worktree, "racing.txt");
    machine.pull_request("feature/racing", &format!("21\tclosed\tmerged\t{tip}"));
    write(
        &machine.root.join("fake/gh-hook"),
        &format!(
            "cd '{}' && echo late > late.txt && git add late.txt && git commit --quiet -m Late\n",
            worktree.display()
        ),
    );

    let output = machine.finish_work(&machine.main_checkout, &["feature/racing"]);

    assert_refused(&output, "changed while it was being judged");
    assert!(worktree.join("late.txt").exists());
    assert_ne!(head(&worktree), tip);
    assert!(machine.has_local_branch("feature/racing"));
    assert!(machine.has_origin_branch("feature/racing"));
}

#[test]
fn ignored_files_that_are_not_build_output_are_refused() {
    let machine = Machine::new("ignored");
    let worktree = machine.start_work("feature/ignored", "ignored");
    commit_and_push(&worktree, "ignored.txt");
    machine.merge_into_main("feature/ignored");
    write(&machine.main_checkout.join(".git/info/exclude"), ".env\n");
    write(&worktree.join(".env"), "SECRET=only-here\n");
    write(&worktree.join("target/debug/big"), "build output");

    let output = machine.finish_work(&worktree, &[]);

    assert_refused(&output, "ignored .env");
    assert!(worktree.join(".env").exists());
    assert!(machine.has_local_branch("feature/ignored"));
}

#[test]
fn a_leftover_holding_content_no_branch_reaches_is_kept() {
    let machine = Machine::new("unreachable");
    let leftover_folder = leftover(&machine, "unreachable");
    write(
        &leftover_folder.join("notes.md"),
        "written into git, reachable from no ref\n",
    );
    git(
        &machine.main_checkout,
        &[
            "hash-object",
            "-w",
            &leftover_folder.join("notes.md").display().to_string(),
        ],
    );

    let output = machine.finish_work(&machine.main_checkout, &["--sweep"]);

    assert_finished(&output);
    assert!(
        leftover_folder.join("notes.md").exists(),
        "{}",
        report(&output)
    );
}

#[test]
fn a_sweep_keeps_work_whose_pull_request_closed_without_merging() {
    let machine = Machine::new("closed-unmerged");
    let worktree = machine.start_work("feature/closed-unmerged", "closed-unmerged");
    let tip = commit_and_push(&worktree, "closed-unmerged.txt");
    machine.pull_request(
        "feature/closed-unmerged",
        &format!("22\tclosed\tclosed\t{tip}"),
    );

    let output = machine.finish_work(&machine.main_checkout, &["--sweep"]);

    assert_finished(&output);
    assert!(worktree.exists(), "{}", report(&output));
    assert!(machine.has_origin_branch("feature/closed-unmerged"));
}

#[test]
fn docker_resources_labelled_with_a_worktrees_physical_path_are_found() {
    let machine = Machine::new("physical");
    fs::create_dir_all(machine.root.join("real")).unwrap_or_else(|error| panic!("{error}"));
    link(&machine.root.join("real"), &machine.root.join("linked"));
    let through_link = machine.root.join("linked/physical");
    git(
        &machine.main_checkout,
        &[
            "worktree",
            "add",
            "--quiet",
            "--detach",
            &through_link.display().to_string(),
            "origin/main",
        ],
    );
    write(&through_link.join("physical.txt"), "work\n");
    commit_all(&through_link, "Physical");
    git(
        &through_link,
        &[
            "push",
            "--quiet",
            "origin",
            "HEAD:refs/heads/feature/physical",
        ],
    );
    machine.merge_into_main("feature/physical");
    let physical = machine.root.join("real/physical").display().to_string();
    let common = machine.common_directory();
    machine.docker_resources(&[("volume", "physical-volume", "", &physical, &common)]);

    let output = machine.finish_work(&through_link, &[]);

    assert_finished(&output);
    assert_eq!(
        machine.removed_docker_resources(),
        vec!["docker volume rm physical-volume".to_owned()],
        "{}",
        report(&output)
    );
}

#[test]
fn docker_labels_keep_a_worktree_path_with_spaces_whole() {
    let machine = Machine::new("spaces");
    let worktree = machine.start_work("feature/spaces", "with spaces");

    let output = machine.finish_work(&worktree, &["--docker", "volume", "create", "probe"]);

    assert_finished(&output);
    let arguments = fs::read_to_string(machine.root.join("fake/docker-arguments"))
        .unwrap_or_else(|error| panic!("{error}: {}", report(&output)));
    let arguments: Vec<&str> = arguments.lines().collect();
    let worktree_label = format!("debar.worktree={}", worktree.display());
    let common_label = format!("debar.repository={}", machine.common_directory());
    assert_eq!(
        arguments,
        vec![
            "volume",
            "create",
            "--label",
            common_label.as_str(),
            "--label",
            "debar.branch=feature/spaces",
            "--label",
            worktree_label.as_str(),
            "probe"
        ]
    );
}

#[cfg(unix)]
fn link(target: &Path, at: &Path) {
    assert!(std::os::unix::fs::symlink(target, at).is_ok());
}

#[test]
fn the_toolchain_labels_its_containers_with_the_worktrees_physical_path() {
    let machine = Machine::new("toolchain-label");
    let in_toolchain = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
        .join("in-toolchain");
    write(
        &machine.main_checkout.join("in-toolchain"),
        &fs::read_to_string(in_toolchain).unwrap_or_else(|error| panic!("{error}")),
    );
    commit_all(&machine.main_checkout, "Add the toolchain runner");
    git(
        &machine.main_checkout,
        &["push", "--quiet", "origin", "main"],
    );
    fs::create_dir_all(machine.root.join("real")).unwrap_or_else(|error| panic!("{error}"));
    link(&machine.root.join("real"), &machine.root.join("linked"));
    let through_link = machine.root.join("linked/labelled");
    git(
        &machine.main_checkout,
        &[
            "worktree",
            "add",
            "--quiet",
            "-b",
            "feature/labelled",
            &through_link.display().to_string(),
            "main",
        ],
    );
    let path = format!(
        "{}:{}",
        machine.root.join("fake/bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let output = hermetic(
        Command::new("sh")
            .arg(through_link.join("in-toolchain"))
            .arg("true"),
    )
    .current_dir(&through_link)
    .env("PATH", path)
    .env("DEBAR_TOOLCHAIN_IMAGE", "toolchain")
    .env("FAKE_LOG", machine.root.join("fake/log"))
    .env(
        "FAKE_DOCKER_ARGUMENTS",
        machine.root.join("fake/docker-arguments"),
    )
    .env_remove("CI")
    .output()
    .unwrap_or_else(|error| panic!("cannot run in-toolchain: {error}"));

    assert!(output.status.success(), "{}", report(&output));
    let arguments = fs::read_to_string(machine.root.join("fake/docker-arguments"))
        .unwrap_or_else(|error| panic!("{error}: {}", report(&output)));
    let physical = format!(
        "debar.worktree={}",
        machine.root.join("real/labelled").display()
    );
    assert!(
        arguments.lines().any(|argument| argument == physical),
        "expected {physical} among\n{arguments}"
    );
    assert!(
        arguments
            .lines()
            .any(|argument| argument == "debar.branch=feature/labelled"),
        "{arguments}"
    );
}

#[test]
fn a_sweep_never_finishes_a_linked_worktree_on_the_default_branch() {
    let machine = Machine::new("linked-main");
    let feature = machine.start_work("feature/landed", "landed");
    commit_and_push(&feature, "landed.txt");
    machine.merge_into_main("feature/landed");
    git(
        &machine.main_checkout,
        &["switch", "--quiet", "-c", "elsewhere"],
    );
    let linked_main = machine.worktree("linked-main");
    git(
        &machine.main_checkout,
        &[
            "worktree",
            "add",
            "--quiet",
            &linked_main.display().to_string(),
            "main",
        ],
    );
    git(
        &linked_main,
        &["reset", "--quiet", "--hard", "origin/feature/landed"],
    );

    let output = machine.finish_work(&machine.main_checkout, &["--sweep"]);

    assert_finished(&output);
    assert!(linked_main.exists(), "{}", report(&output));
    assert!(
        report(&output).contains("main: kept, main is never deleted"),
        "{}",
        report(&output)
    );
    assert!(machine.has_local_branch("main"), "{}", report(&output));
    assert!(machine.has_origin_branch("main"));
}

#[test]
fn a_leftover_is_kept_when_what_the_refs_reach_cannot_be_read() {
    let machine = Machine::new("unreadable-objects");
    let leftover_folder = leftover(&machine, "unreadable-objects");
    write(
        &leftover_folder.join("notes.md"),
        "a note written nowhere else\n",
    );
    let real_git = String::from_utf8_lossy(
        &Command::new("sh")
            .args(["-c", "command -v git"])
            .output()
            .unwrap_or_else(|error| panic!("{error}"))
            .stdout,
    )
    .trim()
    .to_owned();
    let failing = machine.root.join("failing-git");
    write(
        &failing.join("git"),
        &format!(
            "#!/bin/sh\nfor argument in \"$@\"; do\n    case \"$argument\" in cat-file | --objects) exit 1 ;; esac\ndone\nexec '{real_git}' \"$@\"\n"
        ),
    );
    make_executable(&failing.join("git"));

    let output = machine.finish_work_with_first_on_path(
        &machine.main_checkout,
        &["--sweep"],
        Some(&failing),
    );

    assert_finished(&output);
    assert!(
        leftover_folder.join("notes.md").exists(),
        "{}",
        report(&output)
    );
}

#[test]
fn a_docker_resource_whose_labels_changed_after_listing_is_left() {
    let machine = Machine::new("relabelled");
    let worktree = machine.start_work("feature/relabelled", "relabelled");
    commit_and_push(&worktree, "relabelled.txt");
    machine.merge_into_main("feature/relabelled");
    let common = machine.common_directory();
    machine.docker_resources(&[
        (
            "container",
            "reused-container",
            "feature/relabelled",
            "",
            &common,
        ),
        (
            "volume",
            "relabelled-volume",
            "feature/relabelled",
            "",
            &common,
        ),
    ]);
    write(
        &machine.root.join("fake/docker-inspect"),
        &format!("container\treused-container\tfeature/someone-else\t\t{common}\n"),
    );

    let output = machine.finish_work(&worktree, &[]);

    assert_finished(&output);
    assert_eq!(
        machine.removed_docker_resources(),
        vec!["docker volume rm relabelled-volume".to_owned()],
        "{}",
        report(&output)
    );
    assert!(report(&output).contains("left Docker container reused-container: its labels changed"));
}

#[test]
fn a_sweep_removes_each_docker_resource_once() {
    let machine = Machine::new("once");
    let worktree = machine.start_work("feature/once", "once");
    commit_and_push(&worktree, "once.txt");
    machine.merge_into_main("feature/once");
    git(
        &machine.main_checkout,
        &["worktree", "remove", &worktree.display().to_string()],
    );
    let common = machine.common_directory();
    machine.docker_resources(&[("volume", "once-volume", "feature/once", "", &common)]);

    let output = machine.finish_work(&machine.main_checkout, &["--sweep"]);

    assert_finished(&output);
    assert_eq!(
        machine.removed_docker_resources(),
        vec!["docker volume rm once-volume".to_owned()],
        "{}",
        report(&output)
    );
}

#[test]
fn finishing_while_docker_cannot_be_listed_says_docker_is_pending() {
    let machine = Machine::new("docker-down");
    let worktree = machine.start_work("feature/docker-down", "docker-down");
    commit_and_push(&worktree, "docker-down.txt");
    machine.merge_into_main("feature/docker-down");
    write(&machine.root.join("fake/docker-down"), "");

    let output = machine.finish_work(&worktree, &[]);

    assert_eq!(output.status.code(), Some(4), "{}", report(&output));
    assert!(report(&output).contains("Docker could not be listed"));
    assert!(!worktree.exists());
}

#[test]
fn pushed_work_keeps_a_branch_that_moves_while_its_docker_resources_go() {
    let machine = Machine::new("moved-during-removal");
    let worktree = machine.start_work("autofix/30", "moved-during-removal");
    commit_and_push(&worktree, "pushed.txt");
    let common = machine.common_directory();
    machine.docker_resources(&[("volume", "moving-volume", "autofix/30", "", &common)]);
    write(
        &machine.root.join("fake/docker-hook"),
        &format!(
            "cd '{}' && echo late > late.txt && git add late.txt && git commit --quiet -m Late\n",
            worktree.display()
        ),
    );

    let output = machine.finish_work(&worktree, &["--pushed"]);

    assert_refused(&output, "changed while its Docker resources were removed");
    assert!(
        machine.has_local_branch("autofix/30"),
        "{}",
        report(&output)
    );
    let moved_to = String::from_utf8_lossy(
        &hermetic(Command::new("git").args(["log", "-1", "--format=%s", "autofix/30"]))
            .current_dir(&machine.main_checkout)
            .output()
            .unwrap_or_else(|error| panic!("{error}"))
            .stdout,
    )
    .trim()
    .to_owned();
    assert_eq!(moved_to, "Late");
}

#[test]
fn the_toolchain_mounts_an_absolute_own_databases_folder_at_its_path() {
    let machine = Machine::new("own-databases");
    let in_toolchain = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
        .join("in-toolchain");
    write(
        &machine.main_checkout.join("in-toolchain"),
        &fs::read_to_string(in_toolchain).unwrap_or_else(|error| panic!("{error}")),
    );
    let own = machine.root.join("own databases");
    fs::create_dir_all(&own).unwrap_or_else(|error| panic!("{error}"));
    let path = format!(
        "{}:{}",
        machine.root.join("fake/bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let output = hermetic(
        Command::new("sh")
            .arg(machine.main_checkout.join("in-toolchain"))
            .arg("true"),
    )
    .current_dir(&machine.main_checkout)
    .env("PATH", path)
    .env("DEBAR_TOOLCHAIN_IMAGE", "toolchain")
    .env("DEBAR_PINNED_DATABASES", &own)
    .env("FAKE_LOG", machine.root.join("fake/log"))
    .env(
        "FAKE_DOCKER_ARGUMENTS",
        machine.root.join("fake/docker-arguments"),
    )
    .env_remove("CI")
    .output()
    .unwrap_or_else(|error| panic!("cannot run in-toolchain: {error}"));

    assert!(output.status.success(), "{}", report(&output));
    let arguments = fs::read_to_string(machine.root.join("fake/docker-arguments"))
        .unwrap_or_else(|error| panic!("{error}: {}", report(&output)));
    let mount = format!("{}:{}:ro", own.display(), own.display());
    assert!(
        arguments.lines().any(|argument| argument == mount),
        "expected {mount} among\n{arguments}"
    );
}

#[test]
fn a_branch_resumed_from_origin_is_finished_once_its_pull_request_merges() {
    let machine = Machine::new("resumed");
    let first = machine.start_work("feature/resumed", "resumed");
    let tip = commit_and_push(&first, "resumed.txt");
    let pushed = machine.finish_work(&first, &["--pushed"]);
    assert_finished(&pushed);
    git(
        &machine.main_checkout,
        &["fetch", "--quiet", "origin", "feature/resumed"],
    );
    let resumed = machine.worktree("resumed-again");
    git(
        &machine.main_checkout,
        &[
            "worktree",
            "add",
            "--quiet",
            "--track",
            "-b",
            "feature/resumed",
            &resumed.display().to_string(),
            "origin/feature/resumed",
        ],
    );
    machine.merge_into_main("feature/resumed");
    machine.pull_request("feature/resumed", &format!("31\tclosed\tmerged\t{tip}"));

    let output = machine.finish_work(&resumed, &[]);

    assert_finished(&output);
    assert!(!resumed.exists(), "{}", report(&output));
    assert!(!machine.has_origin_branch("feature/resumed"));
}

fn real_program(name: &str) -> String {
    String::from_utf8_lossy(
        &Command::new("sh")
            .args(["-c", &format!("command -v {name}")])
            .output()
            .unwrap_or_else(|error| panic!("{error}"))
            .stdout,
    )
    .trim()
    .to_owned()
}

fn subject_of(git_directory: &Path, revision: &str) -> String {
    let output = hermetic(
        Command::new("git")
            .arg("--git-dir")
            .arg(git_directory)
            .args(["log", "-1", "--format=%s", revision]),
    )
    .output()
    .unwrap_or_else(|error| panic!("{error}"));
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn landed_detached_worktree(machine: &Machine, name: &str) -> PathBuf {
    let worktree = machine.worktree(name);
    git(
        &machine.main_checkout,
        &[
            "worktree",
            "add",
            "--quiet",
            "--detach",
            &worktree.display().to_string(),
            "origin/main",
        ],
    );
    write(&worktree.join(format!("{name}.txt")), "work\n");
    commit_all(&worktree, "Detached work");
    git(
        &worktree,
        &[
            "push",
            "--quiet",
            "origin",
            &format!("HEAD:refs/heads/feature/{name}"),
        ],
    );
    machine.merge_into_main(&format!("feature/{name}"));
    worktree
}

#[test]
fn docker_resources_of_a_worktree_still_on_the_machine_are_left() {
    let machine = Machine::new("live-worktree-docker");
    let worktree = machine.start_work("feature/foo", "w1");
    commit_and_push(&worktree, "foo.txt");
    machine.merge_into_main("feature/foo");
    let common = machine.common_directory();
    let physical = worktree.display().to_string();
    machine.docker_resources(&[("volume", "dbvol", "feature/foo", &physical, &common)]);
    git(&worktree, &["switch", "--quiet", "-c", "feature/bar"]);

    let output = machine.finish_work(&machine.main_checkout, &["--sweep"]);

    assert_finished(&output);
    assert!(worktree.exists(), "{}", report(&output));
    assert_eq!(
        machine.removed_docker_resources(),
        Vec::<String>::new(),
        "{}",
        report(&output)
    );
}

#[test]
fn a_detached_worktree_that_commits_while_its_docker_resources_go_is_kept() {
    let machine = Machine::new("detached-docker-race");
    let worktree = landed_detached_worktree(&machine, "detached-race");
    let common = machine.common_directory();
    let physical = worktree.display().to_string();
    machine.docker_resources(&[("volume", "racing-volume", "", &physical, &common)]);
    write(
        &machine.root.join("fake/docker-hook"),
        &format!(
            "cd '{}' && echo late > late.txt && git add late.txt && git commit --quiet -m Late\n",
            worktree.display()
        ),
    );

    let output = machine.finish_work(&worktree, &[]);

    assert_refused(&output, "changed while its Docker resources were removed");
    assert!(worktree.join("late.txt").exists());
    assert_eq!(subject_of(&worktree.join(".git"), "HEAD"), "Late");
}

#[test]
fn a_file_written_while_docker_resources_go_keeps_a_branch_worktree() {
    let machine = Machine::new("file-docker-race");
    let worktree = machine.start_work("feature/file-race", "file-race");
    commit_and_push(&worktree, "file-race.txt");
    machine.merge_into_main("feature/file-race");
    let common = machine.common_directory();
    machine.docker_resources(&[("volume", "file-volume", "feature/file-race", "", &common)]);
    write(
        &machine.root.join("fake/docker-hook"),
        &format!("echo notes > '{}/notes.md'\n", worktree.display()),
    );

    let output = machine.finish_work(&worktree, &[]);

    assert_refused(&output, "changed while its Docker resources were removed");
    assert!(worktree.join("notes.md").exists());
}

#[test]
fn a_commit_made_after_the_last_check_survives_in_gits_record_of_the_worktree() {
    let machine = Machine::new("late-detached");
    let worktree = landed_detached_worktree(&machine, "late-detached");
    let real_chmod = real_program("chmod");
    let hooked = machine.root.join("hooked-chmod");
    write(
        &hooked.join("chmod"),
        &format!(
            "#!/bin/sh\nif [ -f \"$FAKE_CHMOD_HOOK\" ]; then sh \"$FAKE_CHMOD_HOOK\" > /dev/null 2>&1; rm -f \"$FAKE_CHMOD_HOOK\"; fi\nexec '{real_chmod}' \"$@\"\n"
        ),
    );
    make_executable(&hooked.join("chmod"));
    write(
        &machine.root.join("fake/chmod-hook"),
        &format!(
            "for directory in '{path}'.finish-work.*/worktree '{path}'; do\n    if [ -d \"$directory\" ]; then\n        cd \"$directory\" && echo late > late.txt && git add late.txt && git commit --quiet -m Late\n        break\n    fi\ndone\n",
            path = worktree.display()
        ),
    );

    let output = machine.finish_work_with_first_on_path(&worktree, &[], Some(&hooked));

    assert_eq!(output.status.code(), Some(1), "{}", report(&output));
    assert!(report(&output).contains("moved to"), "{}", report(&output));
    let record = PathBuf::from(machine.common_directory()).join("worktrees/late-detached");
    assert_eq!(subject_of(&record, "HEAD"), "Late", "{}", report(&output));
    assert!(record.join("locked").exists());
}

#[test]
fn edits_hidden_from_git_status_keep_the_worktree() {
    let machine = Machine::new("hidden-edits");
    let worktree = machine.start_work("feature/hidden", "hidden");
    commit_and_push(&worktree, "hidden.txt");
    machine.merge_into_main("feature/hidden");
    write(
        &worktree.join("hidden.txt"),
        "edited, but git status cannot see it\n",
    );
    git(
        &worktree,
        &["update-index", "--skip-worktree", "hidden.txt"],
    );

    let output = machine.finish_work(&worktree, &[]);

    assert_refused(&output, "hidden from git status hidden.txt");
    assert!(worktree.join("hidden.txt").exists());
}

#[test]
fn a_sweep_with_no_worktree_folders_finishes_cleanly() {
    let machine = Machine::new("nothing-to-sweep");

    let output = machine.finish_work(&machine.main_checkout, &["--sweep"]);

    assert_finished(&output);
}

#[test]
fn a_sweep_while_docker_is_down_says_docker_is_pending() {
    let machine = Machine::new("sweep-docker-down");
    write(&machine.root.join("fake/docker-down"), "");

    let output = machine.finish_work(&machine.main_checkout, &["--sweep"]);

    assert_eq!(output.status.code(), Some(4), "{}", report(&output));
    assert!(report(&output).contains("Docker could not be listed"));
}

#[test]
fn a_terminated_run_leaves_no_lock_behind() {
    let machine = Machine::new("terminated");
    let worktree = machine.start_work("feature/terminated", "terminated");
    commit_and_push(&worktree, "terminated.txt");
    write(&machine.root.join("fake/gh-signal"), "");

    let output = machine.finish_work(&machine.main_checkout, &["feature/terminated"]);

    assert_ne!(output.status.code(), Some(0), "{}", report(&output));
    assert!(worktree.join("terminated.txt").exists());
    let listing = hermetic(Command::new("git").args(["worktree", "list", "--porcelain"]))
        .current_dir(&machine.main_checkout)
        .output()
        .unwrap_or_else(|error| panic!("{error}"));
    let listing = String::from_utf8_lossy(&listing.stdout);
    assert!(!listing.contains("locked"), "{listing}");
}

fn fuzzing_worktree(machine: &Machine, branch: &str, name: &str) -> PathBuf {
    let worktree = machine.start_work(branch, name);
    write(
        &worktree.join("fuzz/.gitignore"),
        "target/\ncorpus/\nartifacts/\n",
    );
    commit_and_push(&worktree, &format!("{name}.txt"));
    machine.merge_into_main(branch);
    worktree
}

fn shared_corpus(machine: &Machine) -> PathBuf {
    PathBuf::from(machine.common_directory()).join("fuzz-corpus")
}

fn read(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok()
}

#[test]
fn a_fuzz_corpus_in_a_finished_worktree_joins_the_shared_corpus_and_the_worktree_goes() {
    let machine = Machine::new("fuzz-corpus");
    let worktree = fuzzing_worktree(&machine, "feature/fuzzed", "fuzzed");
    write(
        &worktree.join("fuzz/corpus/target/seed"),
        "an input fuzzing found\n",
    );

    let output = machine.finish_work(&worktree, &[]);

    assert_finished(&output);
    assert!(!worktree.exists(), "{}", report(&output));
    assert_eq!(
        read(&shared_corpus(&machine).join("target/seed")).as_deref(),
        Some("an input fuzzing found\n")
    );
    assert_eq!(
        fs::read_dir(shared_corpus(&machine).join("target"))
            .map(Iterator::count)
            .ok(),
        Some(1)
    );
}

#[test]
fn corpora_of_several_worktrees_add_up_without_repeats_or_overwrites() {
    let machine = Machine::new("fuzz-corpora");
    let first = fuzzing_worktree(&machine, "feature/first", "first");
    let second = fuzzing_worktree(&machine, "feature/second", "second");
    write(&first.join("fuzz/corpus/target/shared"), "found twice\n");
    write(&first.join("fuzz/corpus/target/only-first"), "first\n");
    write(&first.join("fuzz/corpus/target/clash"), "from the first\n");
    write(&second.join("fuzz/corpus/target/shared"), "found twice\n");
    write(&second.join("fuzz/corpus/target/only-second"), "second\n");
    write(
        &second.join("fuzz/corpus/target/clash"),
        "from the second\n",
    );

    assert_finished(&machine.finish_work(&first, &[]));
    assert_finished(&machine.finish_work(&second, &[]));

    let mut kept: Vec<String> = fs::read_dir(shared_corpus(&machine).join("target"))
        .unwrap_or_else(|error| panic!("{error}"))
        .filter_map(|entry| fs::read_to_string(entry.ok()?.path()).ok())
        .collect();
    kept.sort();
    assert_eq!(
        kept,
        vec![
            "first\n",
            "found twice\n",
            "from the first\n",
            "from the second\n",
            "second\n"
        ]
    );
}

#[test]
fn a_dry_run_names_the_corpus_it_would_keep_and_copies_nothing() {
    let machine = Machine::new("fuzz-corpus-dry-run");
    let worktree = fuzzing_worktree(&machine, "feature/fuzzed", "fuzzed");
    write(&worktree.join("fuzz/corpus/target/seed"), "found\n");

    let output = machine.finish_work(&worktree, &["--dry-run"]);

    assert_finished(&output);
    assert!(
        report(&output).contains("would keep fuzz/corpus in "),
        "{}",
        report(&output)
    );
    assert!(worktree.join("fuzz/corpus/target/seed").exists());
    assert!(!shared_corpus(&machine).exists());
}

#[test]
fn the_corpus_setting_names_where_the_shared_corpus_lives() {
    let machine = Machine::new("fuzz-corpus-setting");
    let worktree = fuzzing_worktree(&machine, "feature/fuzzed", "fuzzed");
    write(&worktree.join("fuzz/corpus/target/seed"), "found\n");
    let elsewhere = machine.root.join("elsewhere-corpus");

    let output = machine.finish_work_with_fuzz_corpus(&worktree, &[], &elsewhere);

    assert_finished(&output);
    assert_eq!(
        read(&elsewhere.join("target/seed")).as_deref(),
        Some("found\n")
    );
    assert!(!shared_corpus(&machine).exists());
}

#[test]
fn a_corpus_setting_that_is_not_an_absolute_path_keeps_the_worktree() {
    let machine = Machine::new("fuzz-corpus-relative");
    let worktree = fuzzing_worktree(&machine, "feature/fuzzed", "fuzzed");
    write(&worktree.join("fuzz/corpus/target/seed"), "found\n");

    let output = machine.finish_work_with_fuzz_corpus(&worktree, &[], Path::new("corpus-here"));

    assert_refused(&output, "DEBAR_FUZZ_CORPUS must be an absolute path");
    assert!(worktree.join("fuzz/corpus/target/seed").exists());
}

#[cfg(unix)]
#[test]
fn a_corpus_holding_anything_but_plain_files_keeps_the_worktree() {
    let machine = Machine::new("fuzz-corpus-link");
    let worktree = fuzzing_worktree(&machine, "feature/fuzzed", "fuzzed");
    write(&worktree.join("fuzz/corpus/target/seed"), "found\n");
    assert!(
        std::os::unix::fs::symlink("/etc/hostname", worktree.join("fuzz/corpus/target/link"))
            .is_ok()
    );

    let output = machine.finish_work(&worktree, &[]);

    assert_refused(&output, "is not a plain file");
    assert!(worktree.join("fuzz/corpus/target/seed").exists());
    assert!(!shared_corpus(&machine).exists());
}

#[test]
fn crash_inputs_keep_the_worktree() {
    let machine = Machine::new("fuzz-artifacts");
    let worktree = fuzzing_worktree(&machine, "feature/crashed", "crashed");
    write(&worktree.join("fuzz/artifacts/target/crash-1"), "crash\n");

    let output = machine.finish_work(&worktree, &[]);

    assert_refused(&output, "ignored fuzz/artifacts/");
    assert!(worktree.join("fuzz/artifacts/target/crash-1").exists());
}

#[test]
fn empty_fuzz_artifact_folders_are_build_output_and_go_with_the_worktree() {
    let machine = Machine::new("fuzz-artifacts-empty");
    let worktree = fuzzing_worktree(&machine, "feature/fuzzed", "fuzzed");
    fs::create_dir_all(worktree.join("fuzz/artifacts/target/nested"))
        .unwrap_or_else(|error| panic!("{error}"));
    fs::create_dir_all(worktree.join("fuzz/artifacts/other"))
        .unwrap_or_else(|error| panic!("{error}"));

    let output = machine.finish_work(&worktree, &[]);

    assert_finished(&output);
    assert!(!worktree.exists(), "{}", report(&output));
    assert!(!machine.has_local_branch("feature/fuzzed"));
}

#[test]
fn a_file_deep_in_fuzz_artifacts_keeps_the_worktree_and_is_named() {
    let machine = Machine::new("fuzz-artifacts-deep");
    let worktree = fuzzing_worktree(&machine, "feature/crashed", "crashed");
    fs::create_dir_all(worktree.join("fuzz/artifacts/empty"))
        .unwrap_or_else(|error| panic!("{error}"));
    write(
        &worktree.join("fuzz/artifacts/target/nested/deeper/crash-2"),
        "crash\n",
    );

    let output = machine.finish_work(&worktree, &[]);

    assert_refused(
        &output,
        "ignored fuzz/artifacts/target/nested/deeper/crash-2",
    );
    assert!(
        worktree
            .join("fuzz/artifacts/target/nested/deeper/crash-2")
            .exists()
    );
}

#[test]
fn a_dry_run_finishes_a_worktree_with_empty_fuzz_artifact_folders_and_removes_nothing() {
    let machine = Machine::new("fuzz-artifacts-dry-run");
    let worktree = fuzzing_worktree(&machine, "feature/fuzzed", "fuzzed");
    fs::create_dir_all(worktree.join("fuzz/artifacts/target"))
        .unwrap_or_else(|error| panic!("{error}"));

    let output = machine.finish_work(&worktree, &["--dry-run"]);

    assert_finished(&output);
    assert!(
        report(&output).contains("would remove "),
        "{}",
        report(&output)
    );
    assert!(worktree.join("fuzz/artifacts/target").exists());
}

#[test]
fn a_sweep_removes_a_leftover_folder_whose_fuzz_artifacts_hold_only_empty_folders() {
    let machine = Machine::new("fuzz-artifacts-leftover-empty");
    fuzzing_worktree(&machine, "feature/fuzzed", "fuzzed");
    let leftover_folder = leftover(&machine, "leftover");
    fs::create_dir_all(leftover_folder.join("fuzz/artifacts/target"))
        .unwrap_or_else(|error| panic!("{error}"));

    let output = machine.finish_work(&machine.main_checkout, &["--sweep"]);

    assert_finished(&output);
    assert!(!leftover_folder.exists(), "{}", report(&output));
}

#[test]
fn a_sweep_keeps_a_leftover_folder_whose_fuzz_artifacts_hold_a_file() {
    let machine = Machine::new("fuzz-artifacts-leftover-crash");
    fuzzing_worktree(&machine, "feature/fuzzed", "fuzzed");
    let leftover_folder = leftover(&machine, "leftover");
    write(
        &leftover_folder.join("fuzz/artifacts/target/crash-3"),
        "crash\n",
    );

    let output = machine.finish_work(&machine.main_checkout, &["--sweep"]);

    assert_finished(&output);
    assert!(
        leftover_folder
            .join("fuzz/artifacts/target/crash-3")
            .exists(),
        "{}",
        report(&output)
    );
    assert!(
        report(&output).contains("fuzz/artifacts/target/crash-3"),
        "{}",
        report(&output)
    );
}

#[test]
fn a_sweep_keeps_the_corpus_of_a_leftover_folder_before_removing_it() {
    let machine = Machine::new("fuzz-corpus-leftover");
    fuzzing_worktree(&machine, "feature/fuzzed", "fuzzed");
    let leftover_folder = leftover(&machine, "leftover");
    write(&leftover_folder.join("fuzz/corpus/target/seed"), "found\n");

    let output = machine.finish_work(&machine.main_checkout, &["--sweep"]);

    assert_finished(&output);
    assert!(!leftover_folder.exists(), "{}", report(&output));
    assert_eq!(
        read(&shared_corpus(&machine).join("target/seed")).as_deref(),
        Some("found\n")
    );
}

fn hooked_mv(machine: &Machine) -> PathBuf {
    let real_mv = real_program("mv");
    let hooked = machine.root.join("hooked-mv");
    write(
        &hooked.join("mv"),
        &format!(
            "#!/bin/sh\n'{real_mv}' \"$@\" || exit $?\nif [ -f \"$FAKE_MV_HOOK\" ]; then hook=\"$FAKE_MV_HOOK\"; '{real_mv}' \"$hook\" \"$hook.ran\"; sh \"$hook.ran\" \"$@\" > /dev/null 2>&1; fi\nif [ -f \"$FAKE_MV_SIGNAL\" ]; then rm -f \"$FAKE_MV_SIGNAL\"; kill -TERM \"$PPID\"; sleep 1; fi\n"
        ),
    );
    make_executable(&hooked.join("mv"));
    hooked
}

fn cp_that_saves_a_crash_input_into_a_parked_worktree(machine: &Machine) -> PathBuf {
    let real_cp = real_program("cp");
    let hooked = machine.root.join("hooked-cp");
    write(
        &hooked.join("cp"),
        &format!(
            "#!/bin/sh\n'{real_cp}' \"$@\" || exit $?\nfor parked in '{}'/debar-worktrees/*.finish-work.*/worktree; do mkdir -p \"$parked/fuzz/artifacts/target\" && echo late > \"$parked/fuzz/artifacts/target/late-crash\"; done\n",
            machine.root.display()
        ),
    );
    make_executable(&hooked.join("cp"));
    hooked
}

#[test]
fn a_crash_input_saved_after_a_worktree_is_checked_keeps_the_worktree() {
    let machine = Machine::new("fuzz-artifacts-late-worktree");
    let worktree = fuzzing_worktree(&machine, "feature/fuzzed", "fuzzed");
    write(&worktree.join("fuzz/corpus/target/seed"), "found\n");
    let hooked = cp_that_saves_a_crash_input_into_a_parked_worktree(&machine);

    let output = machine.finish_work_with_first_on_path(&worktree, &[], Some(&hooked));

    assert_refused(&output, "fuzz/artifacts/target/late-crash appeared");
    assert!(
        worktree.join("fuzz/artifacts/target/late-crash").exists(),
        "{}",
        report(&output)
    );
    assert!(!worktree_record(&machine, "fuzzed").join("locked").exists());
    assert!(machine.has_local_branch("feature/fuzzed"));
}

#[test]
fn a_crash_input_saved_after_a_leftover_is_moved_aside_puts_the_leftover_back() {
    let machine = Machine::new("fuzz-artifacts-late-leftover");
    let fuzzed = fuzzing_worktree(&machine, "feature/fuzzed", "fuzzed");
    assert_finished(&machine.finish_work(&fuzzed, &[]));
    let leftover_folder = leftover(&machine, "leftover");
    fs::create_dir_all(leftover_folder.join("fuzz/artifacts/target"))
        .unwrap_or_else(|error| panic!("{error}"));
    let hooked = hooked_mv(&machine);
    write(
        &machine.root.join("fake/mv-hook"),
        "echo late > \"$2/fuzz/artifacts/target/late-crash\"\n",
    );

    let output =
        machine.finish_work_with_first_on_path(&machine.main_checkout, &["--sweep"], Some(&hooked));

    assert_finished(&output);
    assert!(
        report(&output).contains("fuzz/artifacts/target/late-crash appeared"),
        "{}",
        report(&output)
    );
    assert!(
        leftover_folder
            .join("fuzz/artifacts/target/late-crash")
            .exists(),
        "{}",
        report(&output)
    );
    let parked_beside: Vec<_> = fs::read_dir(machine.root.join("debar-worktrees"))
        .unwrap_or_else(|error| panic!("{error}"))
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .contains(".finish-work.")
        })
        .collect();
    assert!(parked_beside.is_empty(), "{}", report(&output));
}

fn worktree_record(machine: &Machine, name: &str) -> PathBuf {
    PathBuf::from(machine.common_directory())
        .join("worktrees")
        .join(name)
}

#[test]
fn a_signal_just_after_the_worktree_is_moved_aside_puts_it_back_unlocked() {
    let machine = Machine::new("signal-after-rename");
    let worktree = machine.start_work("feature/signalled", "signalled");
    commit_and_push(&worktree, "signalled.txt");
    machine.merge_into_main("feature/signalled");
    let hooked = hooked_mv(&machine);
    write(&machine.root.join("fake/mv-signal"), "");

    let output = machine.finish_work_with_first_on_path(&worktree, &[], Some(&hooked));

    assert_eq!(output.status.code(), Some(143), "{}", report(&output));
    assert!(
        worktree.join("signalled.txt").exists(),
        "{}",
        report(&output)
    );
    assert!(
        !worktree_record(&machine, "signalled")
            .join("locked")
            .exists()
    );
    assert!(machine.has_local_branch("feature/signalled"));
}

#[test]
fn a_worktree_that_cannot_go_back_stays_parked_and_locked() {
    let machine = Machine::new("path-recreated");
    let worktree = machine.start_work("feature/recreated", "recreated");
    commit_and_push(&worktree, "recreated.txt");
    machine.merge_into_main("feature/recreated");
    let hooked = hooked_mv(&machine);
    write(
        &machine.root.join("fake/mv-hook"),
        "mkdir \"$1\" && echo changed > \"$2/changed.txt\"\n",
    );

    let output = machine.finish_work_with_first_on_path(&worktree, &[], Some(&hooked));

    assert_eq!(output.status.code(), Some(1), "{}", report(&output));
    let text = report(&output);
    assert!(text.contains("parked at"), "{text}");
    assert!(
        worktree_record(&machine, "recreated")
            .join("locked")
            .exists(),
        "{text}"
    );
    let nested: Vec<_> = fs::read_dir(&worktree)
        .unwrap_or_else(|error| panic!("{error}"))
        .filter_map(Result::ok)
        .collect();
    assert!(
        nested.is_empty(),
        "the worktree was moved inside {}: {text}",
        worktree.display()
    );
    let parked = machine.root.join("debar-worktrees");
    let parked_worktree = fs::read_dir(&parked)
        .unwrap_or_else(|error| panic!("{error}"))
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("worktree"))
        .find(|candidate| candidate.join("recreated.txt").exists());
    assert!(parked_worktree.is_some(), "{text}");
}
