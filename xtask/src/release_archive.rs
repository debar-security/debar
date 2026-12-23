use std::collections::BTreeSet;
use std::fmt;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::unsafe_reviews::registry_packages;
use crate::workspace::MetadataError;

pub const RELEASE_ARCHIVE_DIRECTORY: &str = "target/release-archive";
pub const JOBS_OPTION: &str = "--jobs";
const PROGRAMS: [&str; 2] = ["debar", "debar-compiler"];
const PACKAGE_NAMING_THE_VERSION: &str = "debar-command-line";
const LICENCE: &str = "COPYING";
const CHECKOUT_IN_THE_PROGRAMS: &str = "/debar";
const DEPENDENCIES_IN_THE_PROGRAMS: &str = "/dependencies";
const BETWEEN_ENCODED_FLAGS: &str = "\u{1f}";
const ENVIRONMENT_THAT_FINDS_THE_TOOLCHAIN: [&str; 5] = [
    "PATH",
    "HOME",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
];

#[derive(Debug, PartialEq, Eq)]
pub enum ArchiveError {
    CannotRun { program: String, reason: String },
    CommandFailed { command: String, reason: String },
    Folder { path: PathBuf, reason: String },
    NotCommitted(String),
    NoReleaseFor(String),
    NoVersion,
    Metadata(MetadataError),
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CannotRun { program, reason } => {
                write!(formatter, "cannot run {program}: {reason}")
            }
            Self::CommandFailed { command, reason } => {
                write!(formatter, "`{command}` failed: {reason}")
            }
            Self::Folder { path, reason } => write!(formatter, "{}: {reason}", path.display()),
            Self::NotCommitted(changes) => write!(
                formatter,
                "a release archive is built from a commit, and this checkout holds work that is not committed:\n{changes}"
            ),
            Self::NoReleaseFor(architecture) => {
                write!(formatter, "Debar has no release for {architecture}")
            }
            Self::NoVersion => write!(
                formatter,
                "the workspace has no package {PACKAGE_NAMING_THE_VERSION} to name the version"
            ),
            Self::Metadata(error) => error.fmt(formatter),
        }
    }
}

impl From<MetadataError> for ArchiveError {
    fn from(error: MetadataError) -> Self {
        Self::Metadata(error)
    }
}

pub fn build_release_archive(
    root: &Path,
    jobs: Option<NonZeroUsize>,
) -> Result<String, ArchiveError> {
    refuse_uncommitted_work(root)?;
    let metadata = output_of(cargo(root).args(["metadata", "--format-version", "1", "--locked"]))?;
    let name = archive_name(&released_version(&metadata)?, std::env::consts::ARCH)?;
    let directory = root.join(RELEASE_ARCHIVE_DIRECTORY);
    empty_directory(&directory)?;
    let built = directory.join("build");
    build_programs(root, &built, jobs, &path_remappings(&metadata)?)?;
    let contents = directory.join(&name);
    empty_directory(&contents)?;
    for program in PROGRAMS {
        copy(
            &built.join("release").join(program),
            &contents.join(program),
        )?;
    }
    copy(&root.join(LICENCE), &contents.join(LICENCE))?;
    let archive = format!("{name}.tar.gz");
    pack(&directory, &name, &archive, &commit_time(root)?)?;
    digests(&directory, &name, &archive)
}

pub fn archive_name(version: &str, architecture: &str) -> Result<String, ArchiveError> {
    let architecture = match architecture {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => return Err(ArchiveError::NoReleaseFor(other.to_owned())),
    };
    Ok(format!("debar-v{version}-linux-{architecture}"))
}

pub fn path_remappings(metadata: &str) -> Result<Vec<String>, MetadataError> {
    let checkout = parsed(metadata)?
        .get("workspace_root")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(MetadataError::MissingField("workspace_root"))?;
    let dependency_folders: BTreeSet<PathBuf> = registry_packages(metadata)?
        .iter()
        .filter_map(|package| Path::new(&package.directory).parent())
        .map(Path::to_path_buf)
        .collect();
    let mut remappings = vec![remapping(&checkout, CHECKOUT_IN_THE_PROGRAMS)];
    remappings.extend(
        dependency_folders
            .iter()
            .map(|folder| remapping(&folder.to_string_lossy(), DEPENDENCIES_IN_THE_PROGRAMS)),
    );
    Ok(remappings)
}

fn remapping(folder: &str, in_the_programs: &str) -> String {
    format!("--remap-path-prefix={folder}={in_the_programs}")
}

fn parsed(metadata: &str) -> Result<Value, MetadataError> {
    serde_json::from_str(metadata).map_err(|error| MetadataError::NotJson(error.to_string()))
}

fn released_version(metadata: &str) -> Result<String, ArchiveError> {
    let metadata = parsed(metadata)?;
    let packages = metadata
        .get("packages")
        .and_then(Value::as_array)
        .ok_or(MetadataError::MissingField("packages"))?;
    packages
        .iter()
        .find(|package| {
            package.get("name").and_then(Value::as_str) == Some(PACKAGE_NAMING_THE_VERSION)
                && package.get("source").is_none_or(Value::is_null)
        })
        .and_then(|package| package.get("version"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(ArchiveError::NoVersion)
}

fn refuse_uncommitted_work(root: &Path) -> Result<(), ArchiveError> {
    let changes = output_of(
        Command::new("git")
            .args(["status", "--porcelain", "--untracked-files=all"])
            .current_dir(root),
    )?;
    if changes.is_empty() {
        Ok(())
    } else {
        Err(ArchiveError::NotCommitted(changes))
    }
}

fn build_programs(
    root: &Path,
    target_directory: &Path,
    jobs: Option<NonZeroUsize>,
    remappings: &[String],
) -> Result<(), ArchiveError> {
    let mut build = cargo(root);
    only_what_finds_the_toolchain(&mut build);
    build
        .env(
            "CARGO_ENCODED_RUSTFLAGS",
            remappings.join(BETWEEN_ENCODED_FLAGS),
        )
        .args([
            "build",
            "--release",
            "--locked",
            "--offline",
            "--target-dir",
        ])
        .arg(target_directory);
    for program in PROGRAMS {
        build.args(["--bin", program]);
    }
    if let Some(jobs) = jobs {
        build.args([JOBS_OPTION, &jobs.to_string()]);
    }
    run(&mut build)
}

fn pack(
    directory: &Path,
    name: &str,
    archive: &str,
    commit_time: &str,
) -> Result<(), ArchiveError> {
    let mut tar = Command::new("tar");
    only_what_finds_the_toolchain(&mut tar);
    run(tar
        .env("LC_ALL", "C")
        .args(["--create", "--format=gnu", "--sort=name"])
        .arg(format!("--mtime=@{commit_time}"))
        .args(["--owner=0", "--group=0", "--numeric-owner"])
        .arg("--mode=u=rwX,go=rX")
        .arg("--use-compress-program=gzip --no-name --best")
        .args(["--file", archive, name])
        .current_dir(directory))
}

fn digests(directory: &Path, name: &str, archive: &str) -> Result<String, ArchiveError> {
    let mut sha256sum = Command::new("sha256sum");
    sha256sum.arg("--").arg(archive);
    for program in PROGRAMS {
        sha256sum.arg(format!("{name}/{program}"));
    }
    output_of(sha256sum.current_dir(directory))
}

fn commit_time(root: &Path) -> Result<String, ArchiveError> {
    output_of(
        Command::new("git")
            .args(["log", "-1", "--format=%ct"])
            .current_dir(root),
    )
    .map(|time| time.trim().to_owned())
}

fn cargo(root: &Path) -> Command {
    let mut cargo = Command::new("cargo");
    cargo.current_dir(root);
    cargo
}

fn only_what_finds_the_toolchain(command: &mut Command) {
    command.env_clear();
    for name in ENVIRONMENT_THAT_FINDS_THE_TOOLCHAIN {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
}

fn empty_directory(directory: &Path) -> Result<(), ArchiveError> {
    let failed = |error: std::io::Error| ArchiveError::Folder {
        path: directory.to_path_buf(),
        reason: error.to_string(),
    };
    if directory.exists() {
        std::fs::remove_dir_all(directory).map_err(failed)?;
    }
    std::fs::create_dir_all(directory).map_err(failed)
}

fn copy(from: &Path, to: &Path) -> Result<(), ArchiveError> {
    std::fs::copy(from, to)
        .map(drop)
        .map_err(|error| ArchiveError::Folder {
            path: from.to_path_buf(),
            reason: error.to_string(),
        })
}

fn run(command: &mut Command) -> Result<(), ArchiveError> {
    let status = command
        .status()
        .map_err(|error| cannot_run(command, &error))?;
    if status.success() {
        Ok(())
    } else {
        Err(failure(command, status.to_string()))
    }
}

fn output_of(command: &mut Command) -> Result<String, ArchiveError> {
    let output = command
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| cannot_run(command, &error))?;
    if !output.status.success() {
        return Err(failure(command, output.status.to_string()));
    }
    String::from_utf8(output.stdout)
        .map_err(|_| failure(command, "it printed text that is not UTF-8".to_owned()))
}

fn cannot_run(command: &Command, error: &std::io::Error) -> ArchiveError {
    ArchiveError::CannotRun {
        program: command.get_program().to_string_lossy().into_owned(),
        reason: error.to_string(),
    }
}

fn failure(command: &Command, reason: String) -> ArchiveError {
    let words: Vec<String> = std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(|word| word.to_string_lossy().into_owned())
        .collect();
    ArchiveError::CommandFailed {
        command: words.join(" "),
        reason,
    }
}
