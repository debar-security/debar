#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use xtask::release_archive::{ArchiveError, archive_name, path_remappings};

const VERSION: &str = "1.2.3";
const PROGRAMS: [(&str, &str, &str); 2] = [
    ("command-line", "debar-command-line", "debar"),
    ("compiler", "debar-compiler", "debar-compiler"),
];
const WRITES_ITS_OWN_PATH: &str = r#"fn main() {
    let folder = std::env::var("OUT_DIR").unwrap();
    std::fs::write(
        std::path::Path::new(&folder).join("written.rs"),
        "pub fn path() -> &'static str { file!() }",
    )
    .unwrap();
}
"#;
const PRINTS_WHERE_IT_WAS_BUILT: &str = r#"mod written {
    include!(concat!(env!("OUT_DIR"), "/written.rs"));
}

fn main() {
    println!("{} {:?}", written::path(), cfg!(debug_assertions));
}
"#;

struct Checkout {
    root: PathBuf,
}

impl Checkout {
    fn new(root: &Path) -> Self {
        let members: Vec<String> = PROGRAMS
            .iter()
            .map(|(folder, _, _)| format!("\"crates/{folder}\""))
            .collect();
        write(
            &root.join("Cargo.toml"),
            &format!(
                "[workspace]\nresolver = \"3\"\nmembers = [{}]\nexclude = [\"xtask\"]\n",
                members.join(", ")
            ),
        );
        for (folder, package, program) in PROGRAMS {
            let member = root.join("crates").join(folder);
            write(
                &member.join("Cargo.toml"),
                &format!(
                    "[package]\nname = \"{package}\"\nversion = \"{VERSION}\"\nedition = \"2024\"\n\n[[bin]]\nname = \"{program}\"\npath = \"src/main.rs\"\n"
                ),
            );
            write(&member.join("build.rs"), WRITES_ITS_OWN_PATH);
            write(&member.join("src/main.rs"), PRINTS_WHERE_IT_WAS_BUILT);
        }
        write(&root.join("xtask/Cargo.toml"), "");
        write(&root.join(".gitignore"), "/target/\n");
        write(&root.join("COPYING"), "the licence\n");
        run(root, "cargo", &["generate-lockfile", "--offline"]);
        run(root, "git", &["init", "--quiet"]);
        run(root, "git", &["add", "--all"]);
        run(
            root,
            "git",
            &[
                "-c",
                "user.name=A Person",
                "-c",
                "user.email=person@example.org",
                "commit",
                "--quiet",
                "--message",
                "the release",
                "--date",
                "2026-01-02T03:04:05Z",
            ],
        );
        Self {
            root: root.to_path_buf(),
        }
    }

    fn release_archive(&self, umask: &str, environment: &[(&str, &str)]) -> Output {
        Command::new("sh")
            .args([
                "-c",
                &format!("umask {umask} && exec \"$0\" release-archive $JOBS"),
                env!("CARGO_BIN_EXE_xtask"),
            ])
            .envs(environment.iter().copied())
            .current_dir(&self.root)
            .output()
            .unwrap_or_else(|error| panic!("cannot run the release archive task: {error}"))
    }

    fn archive(&self) -> PathBuf {
        self.root
            .join("target/release-archive")
            .join(format!("{}.tar.gz", expected_name()))
    }
}

#[test]
fn the_same_commit_gives_the_same_archive_wherever_and_however_it_is_built() {
    let folder = new_directory("the-same-archive");
    let here = Checkout::new(&folder.join("here"));
    let there = folder.join("a place far away/debar");
    run(
        &folder,
        "git",
        &["clone", "--quiet", "here", "a place far away/debar"],
    );
    let there = Checkout { root: there };

    let first = succeeded(&here.release_archive("022", &[]));
    let second = succeeded(&there.release_archive(
        "077",
        &[
            ("JOBS", "--jobs 1"),
            ("RUSTFLAGS", "-C debug-assertions=yes"),
            ("CARGO_PROFILE_RELEASE_DEBUG", "2"),
            ("CARGO_PROFILE_RELEASE_OPT_LEVEL", "0"),
            ("CARGO_TARGET_DIR", "elsewhere"),
            ("TAR_OPTIONS", "--owner=someone:7"),
            ("TZ", "Asia/Tokyo"),
        ],
    ));

    assert_eq!(first, second, "the digests the two builds print");
    assert!(
        read(&here.archive()) == read(&there.archive()),
        "the two archives differ"
    );
}

#[test]
fn an_archive_holds_the_programs_and_the_licence_with_fixed_owners_modes_and_times() {
    let folder = new_directory("what-an-archive-holds");
    let checkout = Checkout::new(&folder.join("checkout"));
    let commit_time = run(&checkout.root, "git", &["log", "-1", "--format=%ct"]);
    succeeded(&checkout.release_archive("077", &[]));

    let listing = run(
        &folder,
        "tar",
        &[
            "--list",
            "--verbose",
            "--numeric-owner",
            "--full-time",
            "--utc",
            "--file",
            &checkout.archive().to_string_lossy(),
        ],
    );
    let entries: Vec<(String, String, String)> = listing
        .lines()
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            match fields.as_slice() {
                [mode, owner, _, _, _, name] => {
                    ((*mode).to_owned(), (*owner).to_owned(), (*name).to_owned())
                }
                _ => panic!("an entry tar lists in another form: {line}"),
            }
        })
        .collect();
    let name = expected_name();
    let expected = [
        ("drwxr-xr-x", format!("{name}/")),
        ("-rw-r--r--", format!("{name}/COPYING")),
        ("-rwxr-xr-x", format!("{name}/debar")),
        ("-rwxr-xr-x", format!("{name}/debar-compiler")),
    ]
    .map(|(mode, entry)| (mode.to_owned(), "0/0".to_owned(), entry));
    assert_eq!(entries, expected);

    run(
        &folder,
        "tar",
        &["--extract", "--file", &checkout.archive().to_string_lossy()],
    );
    let modified = run(
        &folder,
        "stat",
        &["--format=%Y", &format!("{name}/debar"), &name],
    );
    assert_eq!(modified, format!("{commit_time}{commit_time}"));
}

#[test]
fn a_program_does_not_tell_where_it_was_built() {
    let folder = new_directory("where-it-was-built");
    let checkout = Checkout::new(&folder.join("checkout"));
    succeeded(&checkout.release_archive("022", &[]));
    run(
        &folder,
        "tar",
        &["--extract", "--file", &checkout.archive().to_string_lossy()],
    );
    for (_, _, program) in PROGRAMS {
        let said = run(&folder.join(expected_name()), &format!("./{program}"), &[]);
        assert!(
            said.starts_with("/debar/target/release-archive/") && said.ends_with(" false\n"),
            "{program} was built as {said}"
        );
    }
}

#[test]
fn work_that_is_not_committed_is_refused() {
    let folder = new_directory("not-committed");
    let checkout = Checkout::new(&folder.join("checkout"));
    write(&checkout.root.join("crates/compiler/src/other.rs"), "");
    let output = checkout.release_archive("022", &[]);
    assert!(!output.status.success());
    let said = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(said.contains("crates/compiler/src/other.rs"), "{said}");
    assert!(!checkout.archive().exists());
}

#[test]
fn the_folder_of_every_dependency_and_of_the_checkout_is_remapped() {
    let metadata = r#"{
        "workspace_root": "/home/someone/debar",
        "packages": [
            {"name": "debar", "version": "1.2.3", "source": null,
             "manifest_path": "/home/someone/debar/crates/interfaces/Cargo.toml"},
            {"name": "weezl", "version": "0.1.10",
             "source": "registry+https://github.com/rust-lang/crates.io-index",
             "manifest_path": "/home/someone/debar/cargo/registry/src/index-0/weezl-0.1.10/Cargo.toml"},
            {"name": "gif", "version": "0.14.1",
             "source": "registry+https://github.com/rust-lang/crates.io-index",
             "manifest_path": "/home/someone/debar/cargo/registry/src/index-0/gif-0.14.1/Cargo.toml"}
        ]
    }"#;
    assert_eq!(
        path_remappings(metadata).unwrap_or_else(|error| panic!("{error}")),
        [
            "--remap-path-prefix=/home/someone/debar=/debar",
            "--remap-path-prefix=/home/someone/debar/cargo/registry/src/index-0=/dependencies",
        ],
        "the dependencies last, since rustc applies the last prefix that fits"
    );
}

#[test]
fn an_archive_is_named_for_its_version_and_architecture() {
    assert_eq!(
        archive_name("0.5.0", "x86_64"),
        Ok("debar-v0.5.0-linux-amd64".to_owned())
    );
    assert_eq!(
        archive_name("0.5.0", "aarch64"),
        Ok("debar-v0.5.0-linux-arm64".to_owned())
    );
    assert_eq!(
        archive_name("0.5.0", "riscv64"),
        Err(ArchiveError::NoReleaseFor("riscv64".to_owned()))
    );
}

fn expected_name() -> String {
    archive_name(VERSION, std::env::consts::ARCH).unwrap_or_else(|error| panic!("{error}"))
}

fn succeeded(output: &Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn run(directory: &Path, program: &str, arguments: &[&str]) -> String {
    succeeded(
        &Command::new(program)
            .args(arguments)
            .current_dir(directory)
            .output()
            .unwrap_or_else(|error| panic!("cannot run {program}: {error}")),
    )
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap_or_else(|error| panic!("{error}"));
    }
    fs::write(path, text).unwrap_or_else(|error| panic!("{error}"));
}

fn new_directory(name: &str) -> PathBuf {
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("release-archive")
        .join(name);
    if directory.exists() {
        fs::remove_dir_all(&directory).unwrap_or_else(|error| panic!("{error}"));
    }
    fs::create_dir_all(&directory).unwrap_or_else(|error| panic!("{error}"));
    directory
}
