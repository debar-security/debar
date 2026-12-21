#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Display;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use xtask::borrowed_pieces::release_blockers;
use xtask::bound_ledger::{LEDGER, UNSETTLED};
use xtask::bounds::{bound_findings, is_checked_source};
use xtask::exact_versions::loose_requirements;
use xtask::fuzz_allowances::FuzzTree;
use xtask::fuzz_corpus::{OWN_FUZZ_CORPUS_SETTING, fuzz_corpus_directory};
use xtask::fuzz_roots::{WorkspaceMember, fuzz_roots, pinned_channel};
use xtask::fuzz_tree::{
    FuzzTreeReading, lies_under_a_symlink, list_directory, paths_changed_between,
    read_the_fuzz_tree, the_fuzz_tree_screen,
};
use xtask::github::{Repository, gh};
use xtask::layers::{deny_wrapper_findings, fuzz_dependency_findings, layer_findings};
use xtask::library_interface::{
    HIDDEN_FOR_THE_CRATES_OWN_TESTS, foreign_items, interface_findings,
};
use xtask::lint_tables::{
    MemberManifest, clippy_configurations_outside_the_root, lint_table_findings,
};
use xtask::published_crash_inputs::no_crash_inputs_published;
use xtask::reference_mentions::mentions;
use xtask::reference_pages::{
    DOCUMENTED_COMMANDS, ProgramOutput, REFERENCE_DIRECTORY, RESULT_LINE_SCHEMA, reference_pages,
};
use xtask::requirements::{TextFile, is_married_test, is_specification, requirement_findings};
use xtask::semantic_version::{
    LibraryVersion, RELEASE_TAG_PREFIX, ReleaseCheck, last_release, release_check,
};
use xtask::setting_defaults::SETTINGS_TABLE;
use xtask::shard::Shard;
use xtask::task_outcome::{TaskError, TaskReport};
use xtask::unsafe_code::{
    UNSAFE_BLOCKS, crate_roots, roots_without_the_promise, unsafe_inventory_findings, unsafe_uses,
};
use xtask::unsafe_reviews::{
    DependencyWithUnsafe, REVIEW_LIST, SOURCE_DIRECTORIES_NOT_BUILT_INTO_DEBAR, registry_packages,
    unsafe_review_findings,
};
use xtask::workspace::Workspace;
use xtask::{autofix, claiming};

const NIGHTLY_TOOLCHAIN_FILE: &str = "rust-toolchain-nightly";
const STABLE_TOOLCHAIN_FILE: &str = "rust-toolchain.toml";
const ROADMAP: &str = "architecture-overview/ROADMAP.md";
const WORKSPACE_MANIFEST: &str = "Cargo.toml";
const DENY_CONFIGURATION: &str = "deny.toml";
const WORKFLOWS: &str = ".github/workflows";
const MIRI_CRATES: [&str; 1] = ["debar-platform"];
const MIRI_HELD_IMAGE_TESTS: [&str; 4] = ["--package", "debar", "--lib", "held_image::"];
const MIRI_FLAGS_FOR_THE_FILESYSTEM_GATE: &str = "-Zmiri-disable-isolation";
const FUZZ_DIRECTORY: &str = "fuzz";
const XTASK_MANIFEST: &str = "xtask/Cargo.toml";
const FUZZ_MANIFEST: &str = "fuzz/Cargo.toml";
const FUZZ_PACKAGE: &str = "debar-fuzz";
const FUZZ_SECONDS_PER_TARGET: u32 = 60;
const FUZZ_SEEDS_DIRECTORY: &str = "seeds";
const THE_LIBRARY: &str = "debar";
const THE_LIBRARY_MANIFEST: &str = "crates/interfaces/Cargo.toml";
const THE_LIBRARYS_DOCUMENTATION: &str = "target/doc/debar.json";
const RELEASE_TARGETS: [&str; 2] = ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"];

#[derive(Clone, Copy)]
enum Check {
    Format,
    Lints,
    Tests,
    Dependencies,
    LintTables,
    Layers,
    Bounds,
    ReferenceMentions,
    Requirements,
    UnsafeCode,
    Workflows,
    FuzzTargets,
    SemanticVersion,
    ReferencePages,
}

const EVERY_CHANGE: [Check; 14] = [
    Check::Format,
    Check::Lints,
    Check::Tests,
    Check::Dependencies,
    Check::LintTables,
    Check::Layers,
    Check::Bounds,
    Check::ReferenceMentions,
    Check::Requirements,
    Check::UnsafeCode,
    Check::Workflows,
    Check::FuzzTargets,
    Check::SemanticVersion,
    Check::ReferencePages,
];

const EVERY_CHANGE_BUT_TESTS: [Check; 13] = [
    Check::Format,
    Check::Lints,
    Check::Dependencies,
    Check::LintTables,
    Check::Layers,
    Check::Bounds,
    Check::ReferenceMentions,
    Check::Requirements,
    Check::UnsafeCode,
    Check::Workflows,
    Check::FuzzTargets,
    Check::SemanticVersion,
    Check::ReferencePages,
];

const WITHOUT_TESTS: &str = "--without-tests";
const SHARD_OPTION: &str = "--shard";

impl Check {
    fn name(self) -> &'static str {
        match self {
            Self::Format => "format",
            Self::Lints => "lints",
            Self::Tests => "tests",
            Self::Dependencies => "dependencies",
            Self::LintTables => "lint-tables",
            Self::Layers => "layers",
            Self::Bounds => "bounds",
            Self::ReferenceMentions => "reference-mentions",
            Self::Requirements => "requirements",
            Self::UnsafeCode => "unsafe-code",
            Self::Workflows => "workflows",
            Self::FuzzTargets => "fuzz-targets",
            Self::SemanticVersion => "semantic-version",
            Self::ReferencePages => "reference-pages",
        }
    }

    fn reads_the_fuzz_tree(self) -> bool {
        matches!(
            self,
            Self::Dependencies
                | Self::LintTables
                | Self::Layers
                | Self::ReferenceMentions
                | Self::UnsafeCode
                | Self::FuzzTargets
        )
    }

    fn hands_the_fuzz_manifest_to_cargo(self) -> bool {
        matches!(
            self,
            Self::Dependencies | Self::UnsafeCode | Self::FuzzTargets
        )
    }

    fn run(self, root: &Path) -> Result<(), Failure> {
        if self.reads_the_fuzz_tree() {
            screen_the_fuzz_tree(root)?;
        }
        if self.hands_the_fuzz_manifest_to_cargo() {
            screen_the_fuzz_manifest(root)?;
        }
        match self {
            Self::Format => run_command(root, "cargo", &["fmt", "--all", "--check"]),
            Self::Lints => run_command(
                root,
                "cargo",
                &[
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "--locked",
                    "--",
                    "-D",
                    "warnings",
                ],
            ),
            Self::Tests => run_tests(root, None),
            Self::Dependencies => check_dependencies(root),
            Self::LintTables => check_lint_tables(root),
            Self::Layers => check_layers(root),
            Self::Bounds => check_bounds(root),
            Self::ReferenceMentions => check_reference_mentions(root),
            Self::Requirements => check_requirements(root),
            Self::UnsafeCode => check_unsafe_code(root),
            Self::Workflows => run_command(root, "zizmor", &[WORKFLOWS]),
            Self::SemanticVersion => check_semantic_version(root),
            Self::ReferencePages => check_reference_pages(root),
            Self::FuzzTargets => {
                let checked = check_lint_tables_of_the_fuzz_tree(root)?;
                let fuzz = root.join(FUZZ_DIRECTORY);
                let pinned = format!("+{}", pinned_stable_channel(root)?);
                run_command(&fuzz, "cargo", &[&pinned, "fmt", "--check"])?;
                run_command(
                    &fuzz,
                    "cargo",
                    &[
                        &pinned,
                        "clippy",
                        "--all-targets",
                        "--locked",
                        "--",
                        "-D",
                        "warnings",
                    ],
                )?;
                run_command(&fuzz, "cargo", &[&pinned, "test", "--lib", "--locked"])?;
                fuzz_sources_are_unchanged_since(root, &checked)
            }
        }
    }
}

struct Failure(String);

impl<T: Display> From<T> for Failure {
    fn from(error: T) -> Self {
        Self(error.to_string())
    }
}

type BoardTask = fn(&[String]) -> Result<TaskReport, TaskError>;

const BOARD_TASKS: [(&str, BoardTask); 8] = [
    ("claim", claiming::claim),
    ("check-claim", claiming::check_claim),
    ("classify-work", claiming::classify_work),
    (
        "record-pull-request-size",
        claiming::record_pull_request_size,
    ),
    ("ready-for-review", claiming::ready_for_review),
    ("claim-next", autofix::claim_next),
    ("hand-back", autofix::hand_back),
    ("issue-brief", autofix::issue_brief),
];

const BOARD_TASK_USAGE: &str =
    "board tasks (the issue claim workflow, .claude/skills/claim/SKILL.md):
  claim <issue>... [--branch <branch>]
  check-claim <issue>...
  classify-work <issue> [--theme <x>] [--kind <x>] [--area <x>] [--impact <x>] [--why <sentence>]
  classify-work --options
  classify-work --add-area <name> --area-description <sentence>
  record-pull-request-size
  ready-for-review
  claim-next [<issue> [--include-blocked]] | claim-next --peek
  hand-back <issue> (--body-file <comment.md> | --release-only)
  issue-brief <issue>";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some((task, rest)) = arguments.split_first()
        && let Some((_, run)) = BOARD_TASKS.iter().find(|(name, _)| name == task)
    {
        return run_board_task(task, *run, rest);
    }
    let outcome = repository_root().and_then(|root| match arguments.as_slice() {
        [task] if task == "check" => run_every_change_check(&root, &EVERY_CHANGE),
        [task, option] if task == "check" && option == WITHOUT_TESTS => {
            run_every_change_check(&root, &EVERY_CHANGE_BUT_TESTS)
        }
        [task] if task == "miri" => run_miri(&root),
        [task, option, shard] if task == "tests" && option == SHARD_OPTION => {
            let shard = Shard::parse(shard)?;
            run_tests(&root, Some(shard))
        }
        [task] if task == "fuzz" => run_fuzz_targets(&root, FUZZ_SECONDS_PER_TARGET, None),
        [task, seconds] if task == "fuzz" => seconds
            .parse()
            .map_err(|_| usage())
            .and_then(|seconds| run_fuzz_targets(&root, seconds, None)),
        [task, option, shard] if task == "fuzz" && option == SHARD_OPTION => {
            let shard = Shard::parse(shard)?;
            run_fuzz_targets(&root, FUZZ_SECONDS_PER_TARGET, Some(shard))
        }
        [task, seconds, option, shard] if task == "fuzz" && option == SHARD_OPTION => {
            let seconds = seconds.parse().map_err(|_| usage())?;
            let shard = Shard::parse(shard)?;
            run_fuzz_targets(&root, seconds, Some(shard))
        }
        [task] if task == "release-check" => check_release(&root),
        [task] if task == "docs" => write_reference_pages(&root),
        [task] => match EVERY_CHANGE.iter().find(|check| check.name() == task) {
            Some(check) => check.run(&root),
            None => Err(usage()),
        },
        _ => Err(usage()),
    });
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(reason)) => {
            eprintln!("{reason}");
            ExitCode::FAILURE
        }
    }
}

fn run_board_task(name: &str, task: BoardTask, arguments: &[String]) -> ExitCode {
    match task(arguments) {
        Ok(report) => {
            print!("{}", report.output);
            ExitCode::from(report.exit.code())
        }
        Err(error) => {
            eprintln!("{name}: {error}");
            if let TaskError::Usage(_) = error {
                eprintln!("{BOARD_TASK_USAGE}");
            }
            ExitCode::from(error.code())
        }
    }
}

fn usage() -> Failure {
    let checks: Vec<&str> = EVERY_CHANGE.iter().map(|check| check.name()).collect();
    Failure(format!(
        "usage: cargo xtask <task>\n  check          run every check below; `check --without-tests` runs all but tests\n  tests --shard NUMBER/COUNT  run one round-robin share of the tests, the share CI runs\n  {}\n  miri           run the platform crate's tests, and the held image's, under Miri\n  fuzz [SECONDS] [--shard NUMBER/COUNT]  run every fuzz target, or one round-robin share, for SECONDS each (default {FUZZ_SECONDS_PER_TARGET})\n  docs           regenerate the reference pages under docs/reference from the debar program
  release-check  fail while architecture-overview/ROADMAP.md lists a borrowed piece, a fuzzing crash input is still downloadable from the repository's workflow artifacts (needs GH_TOKEN), or debar's version is wrong for what changed since the previous release\n{BOARD_TASK_USAGE}",
        checks.join("\n  ")
    ))
}

fn screen_the_fuzz_tree(root: &Path) -> Result<(), Failure> {
    let tracked = tracked_paths(root)?;
    let is_symlinked = |path: &str| lies_under_a_symlink(root, path);
    report_findings(&the_fuzz_tree_screen(&tracked, &is_symlinked))
}

fn screen_the_fuzz_manifest(root: &Path) -> Result<(), Failure> {
    let manifest = read_text(root, FUZZ_MANIFEST)?;
    let members = workspace_members(root)?;
    let mut findings: Vec<String> = fuzz_roots(&manifest, &[], &members)
        .1
        .iter()
        .map(ToString::to_string)
        .collect();
    findings.extend(
        fuzz_dependency_findings(&manifest, &members)?
            .iter()
            .map(ToString::to_string),
    );
    report_findings(&findings)
}

fn run_tests(root: &Path, shard: Option<Shard>) -> Result<(), Failure> {
    let partition = shard.map(Shard::nextest_partition);
    let mut arguments = vec!["nextest", "run", "--workspace", "--locked"];
    if let Some(partition) = &partition {
        arguments.extend(["--partition", partition]);
    }
    run_command(root, "cargo", &arguments)
}

fn run_every_change_check(root: &Path, checks: &[Check]) -> Result<(), Failure> {
    screen_the_fuzz_tree(root)?;
    let failed: Vec<&str> = checks
        .iter()
        .filter_map(|check| {
            eprintln!("==> {}", check.name());
            match check.run(root) {
                Ok(()) => None,
                Err(Failure(reason)) => {
                    eprintln!("{reason}");
                    Some(check.name())
                }
            }
        })
        .collect();
    if failed.is_empty() {
        eprintln!("==> every check passed");
        Ok(())
    } else {
        Err(Failure(format!("==> failed: {}", failed.join(", "))))
    }
}

fn run_miri(root: &Path) -> Result<(), Failure> {
    let nightly = read_text(root, NIGHTLY_TOOLCHAIN_FILE)?;
    let toolchain = format!("+{}", nightly.trim());
    let mut arguments = vec![toolchain.as_str(), "miri", "test", "--locked"];
    for crate_name in MIRI_CRATES {
        arguments.extend(["--package", crate_name]);
    }
    run_command_with_environment(
        root,
        "cargo",
        &arguments,
        &[("MIRIFLAGS", MIRI_FLAGS_FOR_THE_FILESYSTEM_GATE)],
    )?;
    let mut held_image = vec![toolchain.as_str(), "miri", "test", "--locked"];
    held_image.extend(MIRI_HELD_IMAGE_TESTS);
    run_command_with_environment(
        root,
        "cargo",
        &held_image,
        &[("MIRIFLAGS", MIRI_FLAGS_FOR_THE_FILESYSTEM_GATE)],
    )
}

fn run_fuzz_targets(root: &Path, seconds: u32, shard: Option<Shard>) -> Result<(), Failure> {
    let corpus_directory = shared_fuzz_corpus(root)?;
    let checked = check_lint_tables_of_the_fuzz_tree(root)?;
    screen_the_fuzz_manifest(root)?;
    let nightly = read_text(root, NIGHTLY_TOOLCHAIN_FILE)?;
    let toolchain = format!("+{}", nightly.trim());
    let fuzz = root.join(FUZZ_DIRECTORY);
    run_command(
        &fuzz,
        "cargo",
        &[&toolchain, "metadata", "--locked", "--format-version", "1"],
    )
    .map_err(|Failure(reason)| {
        Failure(format!(
            "{FUZZ_DIRECTORY}/Cargo.lock is out of date: {reason}"
        ))
    })?;
    eprintln!("==> build every fuzz target");
    run_command(&fuzz, "cargo", &[&toolchain, "fuzz", "build"])?;
    fuzz_sources_are_unchanged_since(root, &checked)?;
    let listing = command_output(&fuzz, "cargo", &[&toolchain, "fuzz", "list"])?;
    let time_limit = format!("-max_total_time={seconds}");
    let failed: Vec<&str> = listing
        .lines()
        .map(str::trim)
        .filter(|target| !target.is_empty())
        .enumerate()
        .filter(|(position, _)| shard.is_none_or(|shard| shard.takes_position(*position)))
        .map(|(_, target)| target)
        .filter(|target| {
            eprintln!("==> fuzz {target} for {seconds} s");
            let corpus = corpus_directory.join(target);
            let seeds = format!("{FUZZ_SEEDS_DIRECTORY}/{target}");
            let Some(corpus) = corpus.to_str() else {
                eprintln!("the shared fuzz corpus for {target} has a path that is not UTF-8");
                return true;
            };
            if let Err(error) = std::fs::create_dir_all(corpus) {
                eprintln!("cannot make the shared fuzz corpus {corpus}: {error}");
                return true;
            }
            let mut arguments = vec![toolchain.as_str(), "fuzz", "run", target, corpus];
            if fuzz.join(&seeds).is_dir() {
                arguments.push(&seeds);
            }
            arguments.extend(["--", &time_limit]);
            run_command(&fuzz, "cargo", &arguments).is_err()
        })
        .collect();
    if failed.is_empty() {
        Ok(())
    } else {
        Err(Failure(format!(
            "fuzz targets failed: {}",
            failed.join(", ")
        )))
    }
}

fn shared_fuzz_corpus(root: &Path) -> Result<PathBuf, Failure> {
    let git_directory = command_output(
        root,
        "git",
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
    let git_directory = PathBuf::from(git_directory.strip_suffix('\n').unwrap_or(&git_directory));
    Ok(fuzz_corpus_directory(
        &git_directory,
        std::env::var_os(OWN_FUZZ_CORPUS_SETTING),
    )?)
}

fn check_release(root: &Path) -> Result<(), Failure> {
    release_blockers(&read_text(root, ROADMAP)?)?;
    check_no_crash_inputs_published()?;
    check_semantic_version(root)
}

fn check_no_crash_inputs_published() -> Result<(), Failure> {
    let repository = Repository::current()?;
    let listing = gh(
        &[
            "api",
            "--method",
            "GET",
            "--paginate",
            &format!("{}/actions/artifacts", repository.path()),
            "-f",
            "per_page=100",
            "--jq",
            "[.artifacts[] | {name, expired}]",
        ],
        None,
    )
    .map_err(TaskError::from)?;
    no_crash_inputs_published(&listing)?;
    Ok(())
}

fn check_dependencies(root: &Path) -> Result<(), Failure> {
    let denied = run_command(
        root,
        "cargo",
        &["deny", "--locked", "check", "--allow", "unused-wrapper"],
    );
    let denied_in_the_fuzz_workspace = run_command(
        root,
        "cargo",
        &[
            "deny",
            "--manifest-path",
            FUZZ_MANIFEST,
            "--locked",
            "--config",
            DENY_CONFIGURATION,
            "check",
            "--allow",
            "unused-wrapper",
        ],
    );
    let exact = report_findings(&loose_requirements(&workspace(root)?));
    let exact_in_the_fuzz_workspace = workspace(&root.join(FUZZ_DIRECTORY))
        .and_then(|fuzz| report_findings(&loose_requirements(&fuzz)));
    let reviewed = check_unsafe_reviews(root);
    every_failure([
        denied,
        denied_in_the_fuzz_workspace,
        exact,
        exact_in_the_fuzz_workspace,
        reviewed,
    ])
}

fn check_unsafe_reviews(root: &Path) -> Result<(), Failure> {
    let findings = unsafe_review_findings(
        &dependencies_with_unsafe(root)?,
        &read_text(root, REVIEW_LIST)?,
    )?;
    report_findings(&findings)
}

fn dependencies_with_unsafe(root: &Path) -> Result<Vec<DependencyWithUnsafe>, Failure> {
    let mut packages = Vec::new();
    for directory in [root.to_path_buf(), root.join(FUZZ_DIRECTORY)] {
        for target in RELEASE_TARGETS {
            let metadata = command_output(
                &directory,
                "cargo",
                &[
                    "metadata",
                    "--format-version",
                    "1",
                    "--locked",
                    "--filter-platform",
                    target,
                ],
            )?;
            packages.extend(registry_packages(&metadata)?);
        }
    }
    packages.sort_by(|left, right| (&left.name, &left.version).cmp(&(&right.name, &right.version)));
    packages.dedup();
    let mut found = Vec::new();
    for package in packages {
        let uses = unsafe_uses_under(Path::new(&package.directory), true)?;
        if uses > 0 {
            found.push(DependencyWithUnsafe {
                name: package.name,
                version: package.version,
                uses,
            });
        }
    }
    Ok(found)
}

fn unsafe_uses_under(directory: &Path, is_package_root: bool) -> Result<usize, Failure> {
    let entries = std::fs::read_dir(directory)
        .map_err(|error| Failure(format!("cannot list {}: {error}", directory.display())))?;
    let mut uses = 0usize;
    for entry in entries {
        let entry = entry
            .map_err(|error| Failure(format!("cannot list {}: {error}", directory.display())))?;
        let path = entry.path();
        let kind = entry
            .file_type()
            .map_err(|error| Failure(format!("cannot read {}: {error}", path.display())))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if kind.is_dir() {
            if !(is_package_root
                && SOURCE_DIRECTORIES_NOT_BUILT_INTO_DEBAR.contains(&name.as_str()))
            {
                uses = uses.saturating_add(unsafe_uses_under(&path, false)?);
            }
        } else if kind.is_file() && path.extension().is_some_and(|extension| extension == "rs") {
            let bytes = std::fs::read(&path)
                .map_err(|error| Failure(format!("cannot read {}: {error}", path.display())))?;
            uses = uses.saturating_add(unsafe_uses(&String::from_utf8_lossy(&bytes)).len());
        }
    }
    Ok(uses)
}

fn every_failure<const N: usize>(outcomes: [Result<(), Failure>; N]) -> Result<(), Failure> {
    let reasons: Vec<String> = outcomes
        .into_iter()
        .filter_map(Result::err)
        .map(|Failure(reason)| reason)
        .collect();
    if reasons.is_empty() {
        Ok(())
    } else {
        Err(Failure(reasons.join("\n")))
    }
}

fn check_layers(root: &Path) -> Result<(), Failure> {
    let mut findings = layer_findings(&workspace(root)?);
    findings.extend(deny_wrapper_findings(&read_text(
        root,
        DENY_CONFIGURATION,
    )?)?);
    findings.extend(fuzz_dependency_findings(
        &read_text(root, FUZZ_MANIFEST)?,
        &workspace_members(root)?,
    )?);
    report_findings(&findings)
}

fn check_bounds(root: &Path) -> Result<(), Failure> {
    let sources = tracked_paths(root)?
        .into_iter()
        .filter(|path| is_checked_source(path))
        .map(|path| {
            Ok(TextFile {
                text: read_text(root, &path)?,
                path,
            })
        })
        .collect::<Result<Vec<_>, Failure>>()?;
    let settings_table = TextFile {
        text: read_text(root, SETTINGS_TABLE)?,
        path: SETTINGS_TABLE.to_owned(),
    };
    report_findings(&bound_findings(
        &sources,
        &settings_table,
        &LEDGER,
        &UNSETTLED,
    ))
}

fn workspace_members(root: &Path) -> Result<Vec<WorkspaceMember>, Failure> {
    Ok(workspace(root)?
        .members
        .iter()
        .filter_map(|member| {
            let directory = Path::new(&member.manifest_path)
                .parent()?
                .strip_prefix(root)
                .ok()?
                .to_string_lossy()
                .into_owned();
            Some(WorkspaceMember {
                name: member.name.clone(),
                directory,
            })
        })
        .collect())
}

fn read_the_fuzz_tree_of(root: &Path) -> Result<FuzzTreeReading, Failure> {
    let tracked = tracked_paths(root)?;
    let is_symlinked = |path: &str| lies_under_a_symlink(root, path);
    let linked = the_fuzz_tree_screen(&tracked, &is_symlinked);
    if !linked.is_empty() {
        return Ok(FuzzTreeReading::refused(linked));
    }
    let workspace_members = workspace_members(root)?;
    let read = |path: &str| read_text(root, path).ok();
    let list = |directory: &str| list_directory(root, directory);
    let exists = |path: &str| root.join(path).symlink_metadata().is_ok();
    Ok(read_the_fuzz_tree(
        &tracked,
        &workspace_members,
        &FuzzTree {
            read: &read,
            is_symlinked: &is_symlinked,
            list: &list,
            exists: &exists,
        },
    ))
}

fn check_lint_tables(root: &Path) -> Result<(), Failure> {
    check_lint_tables_of_the_fuzz_tree(root).map(drop)
}

fn fuzz_sources_are_unchanged_since(
    root: &Path,
    checked: &BTreeMap<String, String>,
) -> Result<(), Failure> {
    let reading = read_the_fuzz_tree_of(root)?;
    report_findings(&reading.findings)?;
    let changed: Vec<String> = paths_changed_between(checked, &reading.checked)
        .into_iter()
        .map(|path| format!("{path} changed after it was checked and before it was compiled"))
        .collect();
    report_findings(&changed)
}

fn check_lint_tables_of_the_fuzz_tree(root: &Path) -> Result<BTreeMap<String, String>, Failure> {
    let reading = read_the_fuzz_tree_of(root)?;
    let Some(fuzz_manifest) = reading.manifest else {
        report_findings(&reading.findings)?;
        return Ok(reading.checked);
    };
    let tracked = tracked_paths(root)?;
    let members = workspace(root)?
        .members
        .into_iter()
        .map(|member| {
            Ok(MemberManifest {
                text: read_file(Path::new(&member.manifest_path))?,
                name: member.name,
            })
        })
        .collect::<Result<Vec<_>, Failure>>()?
        .into_iter()
        .chain(std::iter::once(MemberManifest {
            text: fuzz_manifest,
            name: FUZZ_PACKAGE.to_owned(),
        }))
        .collect::<Vec<_>>();
    let mut findings = lint_table_findings(&read_text(root, WORKSPACE_MANIFEST)?, &members)?;
    findings.extend(clippy_configurations_outside_the_root(&tracked));
    findings.extend(reading.findings);
    report_findings(&findings)?;
    Ok(reading.checked)
}

fn pinned_stable_channel(root: &Path) -> Result<String, Failure> {
    pinned_channel(&read_text(root, STABLE_TOOLCHAIN_FILE)?).ok_or_else(|| {
        Failure(format!(
            "{STABLE_TOOLCHAIN_FILE} names no `channel` that is a plain version"
        ))
    })
}

fn check_reference_mentions(root: &Path) -> Result<(), Failure> {
    let mut found = Vec::new();
    for path in tracked_paths(root)? {
        let content = std::fs::read(root.join(&path))
            .map_err(|error| Failure(format!("cannot read {path}: {error}")))?;
        found.extend(mentions(&path, &content));
    }
    report_findings(&found)
}

fn check_requirements(root: &Path) -> Result<(), Failure> {
    let tracked = tracked_paths(root)?;
    let read_all = |wanted: fn(&str) -> bool| {
        tracked
            .iter()
            .filter(|path| wanted(path))
            .map(|path| {
                Ok(TextFile {
                    text: read_text(root, path)?,
                    path: path.clone(),
                })
            })
            .collect::<Result<Vec<_>, Failure>>()
    };
    let specifications = read_all(is_specification)?;
    let married_tests = read_all(is_married_test)?;
    report_findings(&requirement_findings(&specifications, &married_tests))
}

fn check_unsafe_code(root: &Path) -> Result<(), Failure> {
    let prefix = format!("{}/", root.display());
    let mut roots = crate_roots(&metadata_without_dependencies(root)?, &prefix)?;
    roots.extend(crate_roots(
        &metadata_without_dependencies(&root.join(FUZZ_DIRECTORY))?,
        &prefix,
    )?);
    let roots = roots
        .into_iter()
        .map(|crate_root| {
            let source = TextFile {
                text: read_text(root, &crate_root.path)?,
                path: crate_root.path.clone(),
            };
            Ok((crate_root, source))
        })
        .collect::<Result<Vec<_>, Failure>>()?;
    let sources = tracked_paths(root)?
        .into_iter()
        .filter(|path| {
            Path::new(path)
                .extension()
                .is_some_and(|extension| extension == "rs")
        })
        .map(|path| {
            Ok(TextFile {
                text: read_text(root, &path)?,
                path,
            })
        })
        .collect::<Result<Vec<_>, Failure>>()?;
    let mut findings = roots_without_the_promise(&roots);
    findings.extend(unsafe_inventory_findings(&sources, &UNSAFE_BLOCKS));
    report_findings(&findings)
}

fn report_findings<T: Display>(findings: &[T]) -> Result<(), Failure> {
    if findings.is_empty() {
        return Ok(());
    }
    let lines: Vec<String> = findings.iter().map(ToString::to_string).collect();
    Err(Failure(lines.join("\n")))
}

fn workspace(root: &Path) -> Result<Workspace, Failure> {
    Ok(Workspace::from_cargo_metadata(
        &metadata_without_dependencies(root)?,
    )?)
}

fn metadata_without_dependencies(directory: &Path) -> Result<String, Failure> {
    command_output(
        directory,
        "cargo",
        &["metadata", "--format-version", "1", "--no-deps", "--locked"],
    )
}

fn tracked_paths(root: &Path) -> Result<Vec<String>, Failure> {
    let listing = command_output(root, "git", &["ls-files", "-z"])?;
    Ok(listing
        .split('\0')
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
        .collect())
}

fn read_text(root: &Path, relative: &str) -> Result<String, Failure> {
    read_file(&root.join(relative))
}

fn read_file(path: &Path) -> Result<String, Failure> {
    std::fs::read_to_string(path)
        .map_err(|error| Failure(format!("cannot read {}: {error}", path.display())))
}

fn check_semantic_version(root: &Path) -> Result<(), Failure> {
    check_the_library_names_only_its_own_items(root)?;
    let release_tags = |selection: &str| {
        command_output(
            root,
            "git",
            &[
                "tag",
                "--list",
                &format!("{RELEASE_TAG_PREFIX}*"),
                selection,
                "HEAD",
            ],
        )
        .map(|listing| listing.lines().map(str::to_owned).collect::<Vec<_>>())
    };
    let Some(release) = last_release(&release_tags("--merged")?, &release_tags("--points-at")?)
    else {
        println!(
            "no release of {THE_LIBRARY} published before HEAD; nothing to compare its public interface with"
        );
        return Ok(());
    };
    let baseline = git_revision(root, &format!("{}^{{commit}}", release.tag))?;
    let version_then = library_version(&command_output(
        root,
        "git",
        &["show", &format!("{baseline}:{THE_LIBRARY_MANIFEST}")],
    )?)?;
    let version_now = library_version(&std::fs::read_to_string(root.join(THE_LIBRARY_MANIFEST))?)?;
    println!(
        "checking {THE_LIBRARY} {version_now}'s public interface against {version_then}, released as {}",
        release.tag
    );
    let mut arguments = vec![
        "semver-checks",
        "check-release",
        "--package",
        THE_LIBRARY,
        "--baseline-rev",
        &baseline,
    ];
    match release_check(version_then, version_now)? {
        ReleaseCheck::AsAPatch => arguments.extend(["--release-type", "patch"]),
        ReleaseCheck::AsTheVersionChangeSays => {}
    }
    run_command(root, "cargo", &arguments)
}

fn check_the_library_names_only_its_own_items(root: &Path) -> Result<(), Failure> {
    run_command_with_environment(
        root,
        "cargo",
        &[
            "rustdoc",
            "--package",
            THE_LIBRARY,
            "--lib",
            "--locked",
            "--",
            "-Z",
            "unstable-options",
            "--document-hidden-items",
            "--output-format",
            "json",
        ],
        &[("RUSTC_BOOTSTRAP", "1")],
    )?;
    let documentation: serde_json::Value =
        serde_json::from_str(&read_file(&root.join(THE_LIBRARYS_DOCUMENTATION))?)
            .map_err(|error| Failure(format!("{THE_LIBRARYS_DOCUMENTATION}: {error}")))?;
    let found = foreign_items(&documentation).map_err(|error| Failure(error.to_string()))?;
    report_findings(&interface_findings(
        &found,
        &HIDDEN_FOR_THE_CRATES_OWN_TESTS,
    ))
}

fn library_version(manifest: &str) -> Result<LibraryVersion, Failure> {
    let manifest: toml::Table = manifest.parse()?;
    let written = manifest
        .get("package")
        .and_then(|package| package.get("version"))
        .and_then(toml::Value::as_str)
        .ok_or_else(|| Failure(format!("{THE_LIBRARY_MANIFEST} names no package version")))?;
    Ok(LibraryVersion::parse(written)?)
}

fn git_revision(root: &Path, revision: &str) -> Result<String, Failure> {
    command_output(root, "git", &["rev-parse", "--verify", revision])
        .map(|found| found.trim().to_owned())
}

fn run_command(root: &Path, program: &str, arguments: &[&str]) -> Result<(), Failure> {
    run_command_with_environment(root, program, arguments, &[])
}

fn run_command_with_environment(
    root: &Path,
    program: &str,
    arguments: &[&str],
    environment: &[(&str, &str)],
) -> Result<(), Failure> {
    let status = Command::new(program)
        .args(arguments)
        .envs(environment.iter().copied())
        .current_dir(root)
        .status()
        .map_err(|error| Failure(format!("cannot run {program}: {error}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(Failure(format!(
            "`{program} {}` failed: {status}",
            arguments.join(" ")
        )))
    }
}

fn command_output(root: &Path, program: &str, arguments: &[&str]) -> Result<String, Failure> {
    let output = Command::new(program)
        .args(arguments)
        .current_dir(root)
        .output()
        .map_err(|error| Failure(format!("cannot run {program}: {error}")))?;
    if !output.status.success() {
        return Err(Failure(format!(
            "`{program} {}` failed: {}\n{}",
            arguments.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    String::from_utf8(output.stdout).map_err(|_| {
        Failure(format!(
            "`{program} {}` printed text that is not UTF-8",
            arguments.join(" ")
        ))
    })
}

fn repository_root() -> Result<PathBuf, Failure> {
    let directory = std::env::current_dir()?;
    let toplevel = command_output(&directory, "git", &["rev-parse", "--show-toplevel"])?;
    let root = PathBuf::from(toplevel.strip_suffix('\n').unwrap_or(&toplevel));
    if root.join(XTASK_MANIFEST).is_file() {
        Ok(root)
    } else {
        Err(Failure(format!(
            "{} holds no {XTASK_MANIFEST}, so it is not the Debar repository; run cargo xtask from inside it, not from a nested repository",
            root.display()
        )))
    }
}

const RELEASE_DEBAR: &str = "target/release/debar";

fn debar_output(root: &Path, arguments: &[&str]) -> Result<String, Failure> {
    let output = Command::new(root.join(RELEASE_DEBAR))
        .args(arguments)
        .env_clear()
        .current_dir(root)
        .output()
        .map_err(|error| Failure(format!("cannot run {RELEASE_DEBAR}: {error}")))?;
    if !output.status.success() {
        return Err(Failure(format!(
            "`debar {}` failed: {}\n{}",
            arguments.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    String::from_utf8(output.stdout).map_err(|_| {
        Failure(format!(
            "`debar {}` printed text that is not UTF-8",
            arguments.join(" ")
        ))
    })
}

fn generated_reference_pages(root: &Path) -> Result<BTreeMap<String, String>, Failure> {
    run_command(
        root,
        "cargo",
        &["build", "--release", "--locked", "--bin", "debar"],
    )?;
    let mut command_help = BTreeMap::new();
    for command in DOCUMENTED_COMMANDS {
        command_help.insert(
            command.to_owned(),
            debar_output(root, &[command, "--help"])?,
        );
    }
    let program = ProgramOutput {
        settings_described: serde_json::from_str(&debar_output(
            root,
            &["settings", "--describe", "--format", "json"],
        )?)?,
        exit_codes: serde_json::from_str(&debar_output(
            root,
            &["exit-codes", "--format", "json"],
        )?)?,
        command_help,
        result_line_schema: serde_json::from_str(&read_text(root, RESULT_LINE_SCHEMA)?)?,
    };
    Ok(reference_pages(&program)?)
}

fn committed_reference_pages(root: &Path) -> Result<BTreeMap<String, String>, Failure> {
    let mut pages = BTreeMap::new();
    let mut directories = vec![root.join(REFERENCE_DIRECTORY)];
    while let Some(directory) = directories.pop() {
        if !directory.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(&directory)? {
            let path = entry?.path();
            if path.is_dir() {
                directories.push(path);
            } else {
                let relative = path
                    .strip_prefix(root)
                    .map_err(|_| Failure(format!("{} is outside the repository", path.display())))?
                    .to_string_lossy()
                    .into_owned();
                pages.insert(relative, std::fs::read_to_string(&path)?);
            }
        }
    }
    Ok(pages)
}

fn write_reference_pages(root: &Path) -> Result<(), Failure> {
    let generated = generated_reference_pages(root)?;
    for stale in committed_reference_pages(root)?
        .keys()
        .filter(|path| !generated.contains_key(*path))
    {
        std::fs::remove_file(root.join(stale))?;
        eprintln!("removed {stale}");
    }
    for (path, page) in &generated {
        let target = root.join(path);
        if let Some(directory) = target.parent() {
            std::fs::create_dir_all(directory)?;
        }
        if std::fs::read_to_string(&target).ok().as_deref() != Some(page.as_str()) {
            std::fs::write(&target, page)?;
            eprintln!("wrote {path}");
        }
    }
    Ok(())
}

fn check_reference_pages(root: &Path) -> Result<(), Failure> {
    let generated = generated_reference_pages(root)?;
    let committed = committed_reference_pages(root)?;
    let mut differing: Vec<String> = generated
        .iter()
        .filter(|(path, page)| committed.get(*path) != Some(*page))
        .map(|(path, _)| path.clone())
        .collect();
    differing.extend(
        committed
            .keys()
            .filter(|path| !generated.contains_key(*path))
            .cloned(),
    );
    if differing.is_empty() {
        Ok(())
    } else {
        Err(Failure(format!(
            "the reference pages differ from what the debar program says; run `cargo xtask docs` and commit the result: {}",
            differing.join(", ")
        )))
    }
}
