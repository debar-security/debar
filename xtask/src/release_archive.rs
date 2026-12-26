use std::collections::BTreeSet;
use std::fmt;
use std::fs::Permissions;
use std::num::NonZeroUsize;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::linked_notices::{NoticeError, TEXTS_THEIR_CRATES_LACK, notices_of_what_is_linked};
use crate::unsafe_reviews::registry_packages;
use crate::workspace::MetadataError;

pub const RELEASE_ARCHIVE_DIRECTORY: &str = "target/release-archive";
pub const JOBS_OPTION: &str = "--jobs";
const PROGRAMS: [&str; 2] = ["debar", "debar-compiler"];
const PACKAGES: [&str; 2] = ["debar-command-line", "debar-compiler"];
const LICENCE: &str = "COPYING";
const NOTICES: &str = "THIRD-PARTY-NOTICES";
const STANDARD_LIBRARY_NOTICES: &str = "RUST-STANDARD-LIBRARY-NOTICES.html";
const STANDARD_LIBRARY_NOTICES_IN_THE_TOOLCHAIN: &str = "share/doc/rust/COPYRIGHT-library.html";
const SYSTEMS_IT_RUNS_ON: &str = "docs/checking-a-release.md";
const BEFORE_THE_DOCUMENTED_GLIBC: &str = "glibc ";
const BEFORE_A_NEEDED_GLIBC: &str = "Name: GLIBC_";
const CHECKOUT_IN_THE_PROGRAMS: &str = "/debar";
const DEPENDENCIES_IN_THE_PROGRAMS: &str = "/dependencies";
const UNUSED_SYMBOLS_NEWER_THAN_THE_DOCUMENTED_GLIBC: [&str; 2] = ["pidfd_spawnp", "pidfd_getpid"];
const LINKER_THAT_LEAVES_THEM_MISSING: &str = "LLD";
const BEFORE_THE_LINKER_S_NAME: &str = "Linker: ";
const BETWEEN_ENCODED_FLAGS: &str = "\u{1f}";
const ENVIRONMENT_THAT_FINDS_THE_TOOLCHAIN: [&str; 4] =
    ["PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME"];
const TOOLCHAIN_CHOSEN_BY_THE_CALLER: &str = "RUSTUP_TOOLCHAIN";
const CONFIGURATION_FOLDER: &str = ".cargo";
const CONFIGURATION_FILES: [&str; 2] = ["config.toml", "config"];
const NO_SETTINGS_OF_THE_MACHINE: [&str; 2] = ["GIT_CONFIG_NOSYSTEM", "GIT_ATTR_NOSYSTEM"];
const FOR_EVERYBODY_TO_RUN: u32 = 0o755;
const FOR_EVERYBODY_TO_READ: u32 = 0o644;

#[derive(Debug, PartialEq, Eq)]
pub enum ArchiveError {
    CannotRun {
        program: String,
        reason: String,
    },
    CommandFailed {
        command: String,
        reason: String,
    },
    Folder {
        path: PathBuf,
        reason: String,
    },
    ConfiguredOutsideTheCommit(PathBuf),
    NamesItsFolder {
        program: String,
        folder: String,
    },
    NotCommitted(String),
    NoReleaseFor(String),
    NoVersion(&'static str),
    VersionsDiffer,
    NoGlibcDocumented,
    NoGlibcRead(String),
    GlibcNotUnderstood {
        program: String,
        name: String,
    },
    AnotherLinker(String),
    NewerGlibc {
        program: String,
        needed: GlibcVersion,
        documented: GlibcVersion,
    },
    Notices(NoticeError),
    Metadata(MetadataError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct GlibcVersion {
    major: u32,
    minor: u32,
}

impl GlibcVersion {
    fn named(name: &str) -> Option<Self> {
        name.bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
            .then(|| Self::at_the_start_of(name))
            .flatten()
    }

    fn at_the_start_of(text: &str) -> Option<Self> {
        let end = text
            .find(|character: char| !character.is_ascii_digit() && character != '.')
            .unwrap_or(text.len());
        let mut numbers = text.get(..end)?.split('.');
        Some(Self {
            major: numbers.next()?.parse().ok()?,
            minor: numbers.next()?.parse().ok()?,
        })
    }
}

impl fmt::Display for GlibcVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.major, self.minor)
    }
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
            Self::ConfiguredOutsideTheCommit(path) => write!(
                formatter,
                "{} configures Cargo and is not in the commit or differs from the commit, so it could change the programs; build with ./in-toolchain, or from a clone where no such file applies",
                path.display()
            ),
            Self::NamesItsFolder { program, folder } => write!(
                formatter,
                "{program} names {folder}, a folder of this machine, so another machine would build other bytes"
            ),
            Self::NotCommitted(changes) => write!(
                formatter,
                "a release archive is built from a commit, and this checkout holds work that is not committed:\n{changes}"
            ),
            Self::NoReleaseFor(architecture) => {
                write!(formatter, "Debar has no release for {architecture}")
            }
            Self::NoVersion(package) => write!(
                formatter,
                "the workspace has no package {package} to name the version"
            ),
            Self::VersionsDiffer => write!(
                formatter,
                "the packages {} have different versions, so the programs of one release would name two",
                PACKAGES.join(" and ")
            ),
            Self::NoGlibcDocumented => write!(
                formatter,
                "{SYSTEMS_IT_RUNS_ON} does not say which glibc a release needs, as in \"glibc 2.34\""
            ),
            Self::NoGlibcRead(program) => {
                write!(formatter, "readelf names no glibc that {program} needs")
            }
            Self::GlibcNotUnderstood { program, name } => write!(
                formatter,
                "{program} names GLIBC_{name}, which is no version by its number: find out which glibc first has it, and whether {SYSTEMS_IT_RUNS_ON} still says the truth"
            ),
            Self::AnotherLinker(program) => write!(
                formatter,
                "{program} was not linked by {LINKER_THAT_LEAVES_THEM_MISSING}: another linker can make {} read as present where they are given 0, and the standard library may then call them; try both architectures on the oldest system {SYSTEMS_IT_RUNS_ON} names before naming another linker here",
                UNUSED_SYMBOLS_NEWER_THAN_THE_DOCUMENTED_GLIBC.join(" and ")
            ),
            Self::NewerGlibc {
                program,
                needed,
                documented,
            } => write!(
                formatter,
                "{program} names glibc {needed}, and {SYSTEMS_IT_RUNS_ON} says that glibc {documented} is enough: an older system refuses to start it, or prints a warning at each start"
            ),
            Self::Notices(error) => error.fmt(formatter),
            Self::Metadata(error) => error.fmt(formatter),
        }
    }
}

impl From<NoticeError> for ArchiveError {
    fn from(error: NoticeError) -> Self {
        Self::Notices(error)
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
    let directory = root.join(RELEASE_ARCHIVE_DIRECTORY);
    empty_directory(&directory)?;
    let directory = resolved(&directory)?;
    let commit = Commit::checked_out(root, &directory)?;
    let commit_time = commit.time()?;
    let source = directory.join("source");
    commit.export(&directory, &source)?;
    refuse_configuration_outside_the_commit(root, &source)?;
    let metadata =
        output_of(cargo(&source).args(["metadata", "--format-version", "1", "--locked"]))?;
    let name = archive_name(&released_version(&metadata)?, std::env::consts::ARCH)?;
    let documented = documented_glibc(&source)?;
    let notices = linked_notices(&source, &metadata)?;
    let folders = folders_named_when_building(&metadata)?;
    let built = source.join("target");
    build_programs(&source, &built, jobs, &remappings(&folders))?;
    let contents = directory.join(&name);
    empty_directory(&contents)?;
    permit(&contents, FOR_EVERYBODY_TO_RUN)?;
    for program in PROGRAMS {
        let from = built.join("release").join(program);
        refuse_a_folder_of_this_machine(program, &from, &folders)?;
        refuse_another_linker(program, &from)?;
        refuse_a_newer_glibc(program, &from, documented)?;
        copy(&from, &contents.join(program), FOR_EVERYBODY_TO_RUN)?;
    }
    copy(
        &source.join(LICENCE),
        &contents.join(LICENCE),
        FOR_EVERYBODY_TO_READ,
    )?;
    copy(
        &standard_library_notices(&source)?,
        &contents.join(STANDARD_LIBRARY_NOTICES),
        FOR_EVERYBODY_TO_READ,
    )?;
    let written = contents.join(NOTICES);
    std::fs::write(&written, notices).map_err(|error| folder_error(&written, &error))?;
    permit(&written, FOR_EVERYBODY_TO_READ)?;
    let archive = format!("{name}.tar.gz");
    pack(&directory, &name, &archive, &commit_time)?;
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
    folders_named_when_building(metadata).map(|folders| remappings(&folders))
}

struct NamedFolder {
    here: String,
    in_the_programs: &'static str,
}

fn folders_named_when_building(metadata: &str) -> Result<Vec<NamedFolder>, MetadataError> {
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
    let mut folders = vec![NamedFolder {
        here: checkout,
        in_the_programs: CHECKOUT_IN_THE_PROGRAMS,
    }];
    folders.extend(dependency_folders.iter().map(|folder| NamedFolder {
        here: folder.to_string_lossy().into_owned(),
        in_the_programs: DEPENDENCIES_IN_THE_PROGRAMS,
    }));
    Ok(folders)
}

fn remappings(folders: &[NamedFolder]) -> Vec<String> {
    folders
        .iter()
        .map(|folder| {
            format!(
                "--remap-path-prefix={}={}",
                folder.here, folder.in_the_programs
            )
        })
        .collect()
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
    let [program, compiler] = PACKAGES.map(|name| {
        packages
            .iter()
            .find(|package| {
                package.get("name").and_then(Value::as_str) == Some(name)
                    && package.get("source").is_none_or(Value::is_null)
            })
            .and_then(|package| package.get("version"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or(ArchiveError::NoVersion(name))
    });
    let version = program?;
    if version == compiler? {
        Ok(version)
    } else {
        Err(ArchiveError::VersionsDiffer)
    }
}

pub fn linked_notices(source: &Path, metadata: &str) -> Result<String, ArchiveError> {
    let mut tree = cargo(source);
    tree.args([
        "tree",
        "--locked",
        "--offline",
        "--edges=normal,no-proc-macro",
        "--prefix=none",
        "--no-dedupe",
        "--format={p}",
    ]);
    for package in PACKAGES {
        tree.args(["--package", package]);
    }
    let list = source.join(TEXTS_THEIR_CRATES_LACK);
    let list = std::fs::read_to_string(&list).map_err(|error| folder_error(&list, &error))?;
    Ok(notices_of_what_is_linked(
        &output_of(&mut tree)?,
        metadata,
        &list,
    )?)
}

fn standard_library_notices(source: &Path) -> Result<PathBuf, ArchiveError> {
    let mut rustc = Command::new("rustc");
    only_what_finds_the_toolchain(&mut rustc);
    let toolchain = output_of(rustc.args(["--print", "sysroot"]).current_dir(source))?;
    Ok(Path::new(toolchain.trim_end()).join(STANDARD_LIBRARY_NOTICES_IN_THE_TOOLCHAIN))
}

fn documented_glibc(source: &Path) -> Result<GlibcVersion, ArchiveError> {
    let page = source.join(SYSTEMS_IT_RUNS_ON);
    let page = std::fs::read_to_string(&page).map_err(|error| folder_error(&page, &error))?;
    page.split(BEFORE_THE_DOCUMENTED_GLIBC)
        .skip(1)
        .find_map(GlibcVersion::at_the_start_of)
        .ok_or(ArchiveError::NoGlibcDocumented)
}

fn refuse_a_newer_glibc(
    program: &str,
    path: &Path,
    documented: GlibcVersion,
) -> Result<(), ArchiveError> {
    let versions = readelf("--version-info", path)?;
    let needed = versions
        .split(BEFORE_A_NEEDED_GLIBC)
        .skip(1)
        .filter_map(|rest| rest.split_whitespace().next())
        .map(|name| {
            GlibcVersion::named(name).ok_or_else(|| ArchiveError::GlibcNotUnderstood {
                program: program.to_owned(),
                name: name.to_owned(),
            })
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .max()
        .ok_or_else(|| ArchiveError::NoGlibcRead(program.to_owned()))?;
    if needed > documented {
        return Err(ArchiveError::NewerGlibc {
            program: program.to_owned(),
            needed,
            documented,
        });
    }
    Ok(())
}

fn refuse_another_linker(program: &str, path: &Path) -> Result<(), ArchiveError> {
    readelf("--string-dump=.comment", path)?
        .split(BEFORE_THE_LINKER_S_NAME)
        .skip(1)
        .any(|name| name.starts_with(LINKER_THAT_LEAVES_THEM_MISSING))
        .then_some(())
        .ok_or_else(|| ArchiveError::AnotherLinker(program.to_owned()))
}

fn readelf(shown: &str, path: &Path) -> Result<String, ArchiveError> {
    let mut readelf = Command::new("readelf");
    only_what_finds_the_toolchain(&mut readelf);
    output_of(readelf.env("LC_ALL", "C").args([shown, "--wide"]).arg(path))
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

struct Commit {
    name: String,
    repository: PathBuf,
}

impl Commit {
    fn checked_out(root: &Path, directory: &Path) -> Result<Self, ArchiveError> {
        let asked = |arguments: &[&str]| {
            output_of(Command::new("git").args(arguments).current_dir(root))
                .map(|answer| answer.trim_end_matches('\n').to_owned())
        };
        let commit = Self {
            name: asked(&["rev-parse", "HEAD"])?,
            repository: directory.join("repository"),
        };
        let objects = asked(&[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "objects",
        ])?;
        let format = asked(&["rev-parse", "--show-object-format"])?;
        run(commit
            .git()
            .args(["init", "--quiet", "--bare", "--template="])
            .arg(format!("--object-format={format}")))?;
        let information = commit.repository.join("objects/info");
        empty_directory(&information)?;
        let borrowed = information.join("alternates");
        std::fs::write(&borrowed, format!("{objects}\n"))
            .map_err(|error| folder_error(&borrowed, &error))?;
        Ok(commit)
    }

    fn git(&self) -> Command {
        let mut git = Command::new("git");
        only_what_finds_the_toolchain(&mut git);
        git.env_remove("HOME")
            .envs(NO_SETTINGS_OF_THE_MACHINE.map(|name| (name, "1")))
            .env("GIT_DIR", &self.repository);
        git
    }

    fn time(&self) -> Result<String, ArchiveError> {
        let mut log = self.git();
        log.args(["log", "--no-walk", "--format=%ct", &self.name]);
        let time = output_of(&mut log)?.trim().to_owned();
        if time.is_empty() {
            return Err(failure(&log, "the commit names no time".to_owned()));
        }
        Ok(time)
    }

    fn export(&self, directory: &Path, source: &Path) -> Result<(), ArchiveError> {
        let exported = directory.join("source.tar");
        run(self
            .git()
            .args([
                "-c",
                "core.abbrev=no",
                "archive",
                "--format=tar",
                "--output",
            ])
            .arg(&exported)
            .arg(&self.name))?;
        empty_directory(source)?;
        let mut tar = Command::new("tar");
        only_what_finds_the_toolchain(&mut tar);
        run(tar
            .args(["--extract", "--no-same-owner", "--file"])
            .arg(&exported)
            .current_dir(source))
    }
}

fn refuse_configuration_outside_the_commit(root: &Path, source: &Path) -> Result<(), ArchiveError> {
    let committed = |name: &str| std::fs::read(source.join(CONFIGURATION_FOLDER).join(name)).ok();
    let cargo_home = std::env::var_os("CARGO_HOME")
        .filter(|home| !home.is_empty())
        .map(|home| source.join(home))
        .or_else(|| std::env::home_dir().map(|home| home.join(CONFIGURATION_FOLDER)));
    let above = source
        .ancestors()
        .skip(1)
        .map(|folder| folder.join(CONFIGURATION_FOLDER));
    let outside = above
        .chain(cargo_home)
        .flat_map(|folder| CONFIGURATION_FILES.map(|name| folder.join(name)))
        .filter(|path| path.exists())
        .find(|path| {
            !CONFIGURATION_FILES.iter().any(|name| {
                *path == root.join(CONFIGURATION_FOLDER).join(name)
                    && std::fs::read(path).ok() == committed(name)
            })
        });
    outside.map_or(Ok(()), |path| {
        Err(ArchiveError::ConfiguredOutsideTheCommit(path))
    })
}

fn refuse_a_folder_of_this_machine(
    program: &str,
    path: &Path,
    folders: &[NamedFolder],
) -> Result<(), ArchiveError> {
    let bytes = std::fs::read(path).map_err(|error| folder_error(path, &error))?;
    let named = folders.iter().find(|folder| {
        bytes
            .windows(folder.here.len())
            .any(|window| window == folder.here.as_bytes())
    });
    named.map_or(Ok(()), |folder| {
        Err(ArchiveError::NamesItsFolder {
            program: program.to_owned(),
            folder: folder.here.clone(),
        })
    })
}

fn build_programs(
    root: &Path,
    target_directory: &Path,
    jobs: Option<NonZeroUsize>,
    remappings: &[String],
) -> Result<(), ArchiveError> {
    let mut flags = remappings.to_vec();
    flags.extend(
        UNUSED_SYMBOLS_NEWER_THAN_THE_DOCUMENTED_GLIBC
            .map(|symbol| format!("-Clink-arg=-Wl,--defsym={symbol}=0")),
    );
    let mut build = cargo(root);
    only_what_finds_the_toolchain(&mut build);
    build
        .env("CARGO_ENCODED_RUSTFLAGS", flags.join(BETWEEN_ENCODED_FLAGS))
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

fn cargo(root: &Path) -> Command {
    let mut cargo = crate::start::program("cargo");
    cargo
        .current_dir(root)
        .env_remove(TOOLCHAIN_CHOSEN_BY_THE_CALLER);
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

fn resolved(path: &Path) -> Result<PathBuf, ArchiveError> {
    path.canonicalize()
        .map_err(|error| folder_error(path, &error))
}

fn empty_directory(directory: &Path) -> Result<(), ArchiveError> {
    if directory.exists() {
        std::fs::remove_dir_all(directory).map_err(|error| folder_error(directory, &error))?;
    }
    std::fs::create_dir_all(directory).map_err(|error| folder_error(directory, &error))
}

fn copy(from: &Path, to: &Path, mode: u32) -> Result<(), ArchiveError> {
    std::fs::copy(from, to).map_err(|error| folder_error(from, &error))?;
    permit(to, mode)
}

fn permit(path: &Path, mode: u32) -> Result<(), ArchiveError> {
    std::fs::set_permissions(path, Permissions::from_mode(mode))
        .map_err(|error| folder_error(path, &error))
}

fn folder_error(path: &Path, error: &std::io::Error) -> ArchiveError {
    ArchiveError::Folder {
        path: path.to_path_buf(),
        reason: error.to_string(),
    }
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
