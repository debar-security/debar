#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::fs;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use xtask::linked_notices::{NoticeError, notices_of_what_is_linked};
use xtask::release_archive::{ArchiveError, archive_name, linked_notices, path_remappings};

const VERSION: &str = "1.2.3";
const PROGRAMS: [(&str, &str, &str); 2] = [
    ("command-line", "debar-command-line", "debar"),
    ("compiler", "debar-compiler", "debar-compiler"),
];
const DEPENDENCY: &str = "weezl = \"=0.1.10\"";
const DEPENDENCY_WITH_ONE_OF_ITS_OWN: &str = "crc32fast = \"=1.5.5\"";
const DEPENDENCY_WITHOUT_A_LICENCE_TEXT: &str = "fax = \"=0.2.6\"";
const TEXTS_THEIR_CRATES_LACK: &str = "licence-texts.toml";
const SYSTEMS_IT_RUNS_ON: &str = "docs/checking-a-release.md";
const WRITES_ITS_OWN_PATH: &str = r#"fn main() {
    println!("cargo::warning=jobs {}", std::env::var("NUM_JOBS").unwrap());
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
    if let Some(compressed) = std::env::args().nth(1) {
        let mut decoder = weezl::decode::Decoder::new(weezl::BitOrder::Msb, 8);
        println!("{:?}", decoder.decode(compressed.as_bytes()));
        println!("{:?}", std::process::Command::new(compressed).status());
    }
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
                    "[package]\nname = \"{package}\"\nversion = \"{VERSION}\"\nedition = \"2024\"\n\n[[bin]]\nname = \"{program}\"\npath = \"src/main.rs\"\n\n[dependencies]\n{DEPENDENCY}\n"
                ),
            );
            write(&member.join("build.rs"), WRITES_ITS_OWN_PATH);
            write(&member.join("src/main.rs"), PRINTS_WHERE_IT_WAS_BUILT);
        }
        write(&root.join("xtask/Cargo.toml"), "");
        write(&root.join(".gitignore"), "/target/\n");
        write(&root.join("COPYING"), "the licence of $Format:%H$\n");
        write(&root.join(TEXTS_THEIR_CRATES_LACK), "");
        write(&root.join(SYSTEMS_IT_RUNS_ON), "It needs glibc 2.34.\n");
        write(&root.join(".cargo/config.toml"), "[alias]\nb = \"build\"\n");
        run(root, "cargo", &["generate-lockfile", "--offline"]);
        run(root, "git", &["init", "--quiet"]);
        let checkout = Self {
            root: root.to_path_buf(),
        };
        checkout.commit();
        checkout
    }

    fn commits(&self, file: &str, text: &str) {
        write(&self.root.join(file), text);
        self.commit();
    }

    fn unpacked_file(&self, folder: &Path, name: &str) -> String {
        run(
            folder,
            "tar",
            &[
                "--extract",
                "--to-stdout",
                "--file",
                &self.archive().to_string_lossy(),
                &format!("{}/{name}", expected_name()),
            ],
        )
    }

    fn links(&self, folders: &[&str], dependency: &str) {
        for folder in folders {
            let manifest = self.root.join("crates").join(folder).join("Cargo.toml");
            let text = String::from_utf8_lossy(&read(&manifest)).into_owned();
            write(&manifest, &format!("{text}{dependency}\n"));
        }
        run(&self.root, "cargo", &["generate-lockfile", "--offline"]);
        self.commit();
    }

    fn links_its_compiler_with(&self, argument: &str) {
        self.commits(
            "crates/compiler/build.rs",
            &WRITES_ITS_OWN_PATH.replace(
                "fn main() {",
                &format!("fn main() {{\n    println!(\"cargo::rustc-link-arg-bins={argument}\");"),
            ),
        );
    }

    fn commit(&self) {
        run(&self.root, "git", &["add", "--all"]);
        run(
            &self.root,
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
    }

    fn clone_to(&self, root: PathBuf) -> Self {
        run(
            &self.root,
            "git",
            &["clone", "--quiet", ".", &root.to_string_lossy()],
        );
        Self { root }
    }

    fn refusal(&self, environment: &[(&str, &str)]) -> String {
        let output = self.release_archive("022", environment);
        assert!(!output.status.success(), "the archive was built");
        assert!(!self.archive().exists(), "an archive was left behind");
        String::from_utf8_lossy(&output.stderr).into_owned()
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
    let there = here.clone_to(folder.join("a place far away/debar"));
    let cargo_home = another_cargo_home(&folder, &here);

    let first = succeeded(&here.release_archive("022", &[]));
    let built_there = there.release_archive(
        "077",
        &[
            ("CARGO_HOME", &cargo_home),
            ("RUSTUP_TOOLCHAIN", "a-toolchain-nobody-has"),
            ("JOBS", "--jobs 1"),
            ("RUSTFLAGS", "-C debug-assertions=yes"),
            ("CARGO_PROFILE_RELEASE_DEBUG", "2"),
            ("CARGO_PROFILE_RELEASE_OPT_LEVEL", "0"),
            ("CARGO_TARGET_DIR", "elsewhere"),
            ("TAR_OPTIONS", "--transform=s/debar/other/"),
            ("TZ", "Asia/Tokyo"),
        ],
    );
    let second = succeeded(&built_there);
    let said = String::from_utf8_lossy(&built_there.stderr).into_owned();
    assert!(said.contains("jobs 1"), "{said}");

    assert_eq!(first, second, "the digests the two builds print");
    let name = expected_name();
    let printed: Vec<&str> = first
        .lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .collect();
    assert_eq!(
        printed,
        [
            format!("{name}.tar.gz"),
            format!("{name}/debar"),
            format!("{name}/debar-compiler"),
        ]
    );
    assert!(
        read(&here.archive()) == read(&there.archive()),
        "the two archives differ"
    );
}

#[test]
fn an_archive_holds_the_programs_the_licence_and_the_notices_with_fixed_owners_modes_and_times() {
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
        (
            "-rw-r--r--",
            format!("{name}/RUST-STANDARD-LIBRARY-NOTICES.html"),
        ),
        ("-rw-r--r--", format!("{name}/THIRD-PARTY-NOTICES")),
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
fn an_archive_holds_the_notices_of_what_is_linked_into_its_programs() {
    let folder = new_directory("notices");
    let checkout = Checkout::new(&folder.join("checkout"));
    write(
        &checkout.root.join("crates/compiler/THIRD-PARTY-NOTICES"),
        "src/main.rs holds a table taken from elsewhere\n",
    );
    write(
        &checkout.root.join("crates/compiler/src/licence.rs"),
        "not a notice\n",
    );
    checkout.commit();
    succeeded(&checkout.release_archive("022", &[]));

    let notices = checkout.unpacked_file(&folder, "THIRD-PARTY-NOTICES");
    for said in [
        "weezl 0.1.10: MIT OR Apache-2.0, https://github.com/image-rs/weezl",
        "weezl 0.1.10 (LICENSE-MIT)",
        "Copyright (c) HeroicKatora 2020",
        "weezl 0.1.10 (LICENSE-APACHE)",
        "debar-compiler 1.2.3 (THIRD-PARTY-NOTICES)",
        "a table taken from elsewhere",
    ] {
        assert!(notices.contains(said), "{said} is not in {notices}");
    }
    assert!(!notices.contains("not a notice"), "{notices}");
    let standard_library = checkout.unpacked_file(&folder, "RUST-STANDARD-LIBRARY-NOTICES.html");
    assert!(standard_library.contains("Copyright notices for The Rust Standard Library"));
}

#[test]
fn a_linked_crate_without_a_licence_text_is_refused_unless_it_is_listed() {
    let folder = new_directory("without-a-licence-text");
    let checkout = Checkout::new(&folder.join("checkout"));
    checkout.links(&["compiler"], DEPENDENCY_WITHOUT_A_LICENCE_TEXT);
    let said = checkout.refusal(&[]);
    assert!(
        said.contains("fax 0.2.6") && said.contains(TEXTS_THEIR_CRATES_LACK),
        "{said}"
    );

    let entry = |rest: &str| format!("[[crate]]\nname = \"fax\"\nversion = \"0.2.6\"\n{rest}\n");
    for (list, refused_for) in [
        (entry("text = \"its text\""), "`reason`"),
        (entry("reason = \"left out\""), "`as-in`"),
        (
            entry("reason = \"left out\"\nas-in = \"gif\""),
            "text of gif",
        ),
        (
            entry("reason = \"left out\"\ntext = \"its text\"").repeat(2),
            "remove the entry",
        ),
    ] {
        checkout.commits(TEXTS_THEIR_CRATES_LACK, &list);
        let said = checkout.refusal(&[]);
        assert!(said.contains(refused_for), "{list}: {said}");
    }

    for (text, expected) in [
        ("text = \"its text\"", "its text"),
        ("as-in = \"weezl\"", "fax 0.2.6 (LICENSE-MIT)"),
    ] {
        checkout.commits(
            TEXTS_THEIR_CRATES_LACK,
            &entry(&format!("reason = \"left out of its package\"\n{text}")),
        );
        succeeded(&checkout.release_archive("022", &[]));
        let notices = checkout.unpacked_file(&folder, "THIRD-PARTY-NOTICES");
        assert!(
            notices.contains("fax 0.2.6: left out of its package") && notices.contains(expected),
            "{notices}"
        );
        assert!(
            !notices.contains("fax_derive"),
            "a macro runs in the compiler and is not linked: {notices}"
        );
    }
}

#[test]
fn a_program_that_names_a_newer_glibc_than_the_documented_one_is_refused() {
    let folder = new_directory("newer-glibc");
    let checkout = Checkout::new(&folder.join("checkout"));
    checkout.commits(SYSTEMS_IT_RUNS_ON, "It needs glibc 2.17 or later.\n");
    let said = checkout.refusal(&[]);
    assert!(
        said.contains("debar names glibc 2.34") && said.contains("glibc 2.17 is enough"),
        "{said}"
    );
    checkout.commits(SYSTEMS_IT_RUNS_ON, "It needs glibc.\n");
    let said = checkout.refusal(&[]);
    assert!(said.contains(SYSTEMS_IT_RUNS_ON), "{said}");
}

#[test]
fn a_program_that_names_a_glibc_by_no_number_is_refused() {
    let folder = new_directory("glibc-by-no-number");
    let checkout = Checkout::new(&folder.join("checkout"));
    checkout.links_its_compiler_with("-Wl,-z,pack-relative-relocs");
    let said = checkout.refusal(&[]);
    assert!(
        said.contains("debar-compiler names GLIBC_ABI_DT_RELR"),
        "{said}"
    );
}

#[test]
fn a_program_another_linker_made_is_refused() {
    let folder = new_directory("another-linker");
    let checkout = Checkout::new(&folder.join("checkout"));
    checkout.links_its_compiler_with("-fuse-ld=bfd");
    let said = checkout.refusal(&[]);
    assert!(
        said.contains("debar-compiler was not linked by LLD") && said.contains("pidfd_spawnp"),
        "{said}"
    );
}

#[test]
fn a_crate_linked_twice_is_named_once() {
    let folder = new_directory("linked-twice");
    let checkout = Checkout::new(&folder.join("checkout"));
    checkout.links(
        &["command-line", "compiler"],
        DEPENDENCY_WITH_ONE_OF_ITS_OWN,
    );
    succeeded(&checkout.release_archive("022", &[]));
    let notices = checkout.unpacked_file(&folder, "THIRD-PARTY-NOTICES");
    assert_eq!(notices.matches("crc32fast 1.5.5: ").count(), 1, "{notices}");
}

struct Published {
    folder: TemporaryFolder,
}

impl Published {
    fn holding(name: &str, files: &[(&str, &str)]) -> Self {
        let folder = new_directory(name);
        for (file, text) in files {
            write(&folder.join(file), text);
        }
        Self { folder }
    }

    fn notices(&self, list: &str) -> Result<String, NoticeError> {
        let metadata = format!(
            r#"{{"packages": [{{"name": "linked", "version": "1.0.0", "license": "MIT",
                "source": "registry", "manifest_path": "{}/Cargo.toml"}}]}}"#,
            self.folder.display()
        );
        notices_of_what_is_linked("linked v1.0.0\n", &metadata, list)
    }
}

#[test]
fn the_notices_hold_the_texts_in_the_inner_folders_that_are_built_and_no_others() {
    let published = Published::holding(
        "inner-folders",
        &[
            ("LICENSE", "of the crate"),
            ("third_party/fiat/LICENSE", "of what it took over"),
            ("tests/COPYRIGHT", "of a file only its tests read"),
        ],
    );
    let notices = published
        .notices("")
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(
        notices.contains("linked 1.0.0 (third_party/fiat/LICENSE)")
            && notices.contains("of what it took over"),
        "{notices}"
    );
    assert!(!notices.contains("only its tests read"), "{notices}");
}

#[test]
fn a_notice_alone_is_no_licence_text_and_an_entry_is_for_one_version() {
    let published = Published::holding("a-notice-alone", &[("NOTICE", "a notice")]);
    assert_eq!(
        published.notices(""),
        Err(NoticeError::NoLicenceText("linked 1.0.0".to_owned()))
    );
    let entry = |version: &str| {
        format!(
            "[[crate]]\nname = \"linked\"\nversion = \"{version}\"\nreason = \"left out\"\ntext = \"its text\"\n"
        )
    };
    assert_eq!(
        published.notices(&entry("0.9.0")),
        Err(NoticeError::EntryOfNoCrateWithoutText(
            "linked 0.9.0".to_owned()
        ))
    );
    let notices = published
        .notices(&entry("1.0.0"))
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(
        notices.contains("a notice") && notices.contains("its text"),
        "{notices}"
    );
}

#[test]
fn a_notice_can_stand_beside_the_licence_text_of_a_crate() {
    let entry = "[[crate]]\nname = \"linked\"\nversion = \"1.0.0\"\nreason = \"left out\"\ntext-beside-its-own = \"of what it took over\"\n";
    let whole = Published::holding("beside", &[("LICENSE", "of the crate")]);
    let notices = whole
        .notices(entry)
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(
        notices.contains("of the crate") && notices.contains("of what it took over"),
        "{notices}"
    );

    let without = Published::holding("beside-nothing", &[]);
    assert_eq!(
        without.notices(entry),
        Err(NoticeError::NoLicenceText("linked 1.0.0".to_owned()))
    );
    assert_eq!(
        whole.notices(&entry.replace("1.0.0", "0.9.0")),
        Err(NoticeError::EntryOfNoLinkedCrate("linked 0.9.0".to_owned()))
    );
}

#[test]
fn a_notice_of_debars_own_crate_names_the_files_it_is_for_and_they_are_there() {
    let notices_of = |name: &str, notice: &str| {
        let folder = new_directory(name);
        write(&folder.join("src/taken_over.rs"), "");
        write(&folder.join("THIRD-PARTY-NOTICES"), notice);
        let metadata = format!(
            r#"{{"packages": [{{"name": "own", "version": "1.0.0", "source": null,
                "manifest_path": "{}/Cargo.toml"}}]}}"#,
            folder.display()
        );
        notices_of_what_is_linked("own v1.0.0\n", &metadata, "")
    };
    let named = "The tables (src/taken_over.rs) are those\nof src/taken_over.rs.";
    assert!(notices_of("own-files-there", named).is_ok_and(|notices| notices.contains(named)));
    assert_eq!(
        notices_of("own-file-gone", "src/taken_over.rs and\nsrc/gone.rs, too"),
        Err(NoticeError::NoticeOfAFileThatIsGone {
            notice: "own 1.0.0 (THIRD-PARTY-NOTICES)".to_owned(),
            file: "src/gone.rs".to_owned(),
        })
    );
    assert_eq!(
        notices_of("own-file-not-named", "taken_over.rs is of another project"),
        Err(NoticeError::NoticeOfNoFile(
            "own 1.0.0 (THIRD-PARTY-NOTICES)".to_owned()
        ))
    );
}

const PROJECTS_DEBAR_TOOK_CODE_FROM: [(&str, &str); 5] = [
    (
        "crates/formats/THIRD-PARTY-NOTICES",
        "https://github.com/fragglet/lhasa",
    ),
    (
        "crates/image-decoding/THIRD-PARTY-NOTICES",
        "https://github.com/ARM-software/optimized-routines",
    ),
    (
        "crates/image-decoding/THIRD-PARTY-NOTICES",
        "https://github.com/etemesi254/zune-image",
    ),
    (
        "crates/image-decoding/THIRD-PARTY-NOTICES",
        "https://github.com/ejmahler/rust_dct",
    ),
    (
        "crates/image-decoding/THIRD-PARTY-NOTICES",
        "https://github.com/image-rs/image",
    ),
];

#[test]
fn every_notice_in_debars_own_crates_is_among_those_an_archive_holds() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let metadata = run(
        &root,
        "cargo",
        &["metadata", "--format-version", "1", "--locked"],
    );
    let written = linked_notices(&root, &metadata).unwrap_or_else(|error| panic!("{error}"));
    let files = run(&root, "git", &["ls-files", "crates", ":!*.rs"]);
    let notices: Vec<&str> = files
        .lines()
        .filter(|file| {
            let name = file.rsplit('/').next().unwrap_or(file).to_lowercase();
            ["notice", "licen", "copying", "copyright", "third"]
                .iter()
                .any(|word| name.contains(word))
        })
        .collect();
    for (notice, taken_from) in PROJECTS_DEBAR_TOOK_CODE_FROM {
        assert!(notices.contains(&notice), "{notice} is gone");
        let text = String::from_utf8_lossy(&read(&root.join(notice))).into_owned();
        assert!(
            text.lines().any(|line| line == taken_from),
            "{notice} no longer gives the notice of {taken_from}"
        );
    }
    for file in notices {
        let text = String::from_utf8_lossy(&read(&root.join(file))).into_owned();
        assert!(
            written.contains(text.trim()),
            "an archive would not hold {file}"
        );
    }
}

#[test]
fn the_notes_of_a_release_give_the_documented_check_of_who_built_it() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let text = |file: &str| String::from_utf8_lossy(&read(&root.join(file))).into_owned();
    let page = text(SYSTEMS_IT_RUNS_ON);
    let options_of = |command: &str| -> Vec<String> {
        command
            .split_whitespace()
            .filter(|word| *word != "\\")
            .skip_while(|word| !word.starts_with("--"))
            .map(str::to_owned)
            .collect()
    };
    let (_, documented) = page
        .split_once("\ngh attestation verify ")
        .unwrap_or_else(|| panic!("the page gives no check"));
    let (documented, _) = documented
        .split_once("```")
        .unwrap_or_else(|| panic!("the documented check does not end"));
    let workflow = text(".github/workflows/release.yml");
    let notes = workflow
        .lines()
        .find(|line| line.contains("gh attestation verify "))
        .unwrap_or_else(|| panic!("the notes give no check"));
    let as_run_for_the_tag = notes
        .replace("$GITHUB_REPOSITORY", "debar-security/debar")
        .replace("$GITHUB_REF_NAME", "vX.Y.Z")
        .replace("$GITHUB_REF", "refs/tags/vX.Y.Z");
    let (_, given) = as_run_for_the_tag
        .split_once("gh attestation verify ")
        .unwrap_or_else(|| panic!("the notes give no check"));
    let (given, _) = given
        .split_once("\\`")
        .unwrap_or_else(|| panic!("the check in the notes does not end"));
    assert_eq!(options_of(given), options_of(documented));
    assert_eq!(options_of(given).len(), 6, "{given}");
}

#[test]
fn programs_of_two_versions_are_refused() {
    let folder = new_directory("two-versions");
    let checkout = Checkout::new(&folder.join("checkout"));
    let manifest = "crates/compiler/Cargo.toml";
    let text = String::from_utf8_lossy(&read(&checkout.root.join(manifest))).into_owned();
    write(
        &checkout.root.join(manifest),
        &text.replace(VERSION, "1.2.4"),
    );
    run(&checkout.root, "cargo", &["generate-lockfile", "--offline"]);
    checkout.commit();
    let said = checkout.refusal(&[]);
    assert!(said.contains("different versions"), "{said}");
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
            said.starts_with("/debar/target/release/") && said.ends_with(" false\n"),
            "{program} was built as {said}"
        );
    }
}

#[test]
fn the_commit_is_built_whatever_git_hides_in_the_checkout() {
    let folder = new_directory("what-git-hides");
    let plain = Checkout::new(&folder.join("plain"));
    let expected = succeeded(&plain.release_archive("022", &[]));

    let hiding = plain.clone_to(folder.join("hiding"));
    run(&hiding.root, "git", &["config", "core.fileMode", "false"]);
    run(&hiding.root, "chmod", &["+x", "COPYING"]);
    write(&hiding.root.join(".git/info/exclude"), "hidden.rs\n");
    write(&hiding.root.join("crates/compiler/src/bin/hidden.rs"), "");
    let source = "crates/compiler/src/main.rs";
    run(
        &hiding.root,
        "git",
        &["update-index", "--assume-unchanged", source],
    );
    write(&hiding.root.join(source), "fn main() {}\n");
    assert_eq!(succeeded(&hiding.release_archive("022", &[])), expected);
}

#[test]
fn the_commit_is_built_whatever_the_repository_is_set_to_do_with_it() {
    let folder = new_directory("a-repository-with-settings");
    let plain = Checkout::new(&folder.join("plain"));
    let expected = succeeded(&plain.release_archive("022", &[]));

    let changing = "* export-subst ident eol=crlf\n/COPYING export-ignore\n";
    let attributes = plain.clone_to(folder.join("attributes"));
    write(&attributes.root.join(".git/info/attributes"), changing);
    assert_eq!(
        succeeded(&attributes.release_archive("022", &[])),
        expected,
        "attributes of the clone"
    );

    let home = folder.join("home");
    write(&home.join(".config/git/attributes"), changing);
    assert_eq!(
        succeeded(&plain.release_archive("022", &[("HOME", &home.to_string_lossy())])),
        expected,
        "attributes of the person"
    );

    let settings = home.join(".config");
    assert_eq!(
        succeeded(
            &plain.release_archive("022", &[("XDG_CONFIG_HOME", &settings.to_string_lossy())])
        ),
        expected,
        "attributes in another folder of the person"
    );

    let replaced = plain.clone_to(folder.join("replaced"));
    write(&replaced.root.join("COPYING"), "another licence\n");
    replaced.commit();
    run(&replaced.root, "git", &["replace", "HEAD~1", "HEAD"]);
    run(
        &replaced.root,
        "git",
        &["reset", "--quiet", "--hard", "HEAD~1"],
    );
    assert_eq!(
        succeeded(&replaced.release_archive("022", &[])),
        expected,
        "a commit replaced by another"
    );
}

#[test]
fn a_clone_without_the_history_gives_the_same_archive() {
    let folder = new_directory("without-the-history");
    let whole = Checkout::new(&folder.join("whole"));
    write(&whole.root.join("COPYING"), "another licence\n");
    whole.commit();
    let shallow = folder.join("shallow");
    run(
        &folder,
        "git",
        &[
            "clone",
            "--quiet",
            "--depth=1",
            &format!("file://{}", whole.root.display()),
            &shallow.to_string_lossy(),
        ],
    );
    let shallow = Checkout { root: shallow };
    assert_eq!(
        succeeded(&shallow.release_archive("022", &[])),
        succeeded(&whole.release_archive("022", &[]))
    );
}

#[test]
fn a_second_working_folder_of_a_repository_gives_the_same_archive() {
    let folder = new_directory("a-second-working-folder");
    let first = Checkout::new(&folder.join("first"));
    let second = folder.join("second");
    run(
        &first.root,
        "git",
        &["worktree", "add", "--quiet", &second.to_string_lossy()],
    );
    let second = Checkout { root: second };
    assert_eq!(
        succeeded(&second.release_archive("022", &[])),
        succeeded(&first.release_archive("022", &[]))
    );
}

#[test]
fn a_repository_of_either_object_format_and_any_message_is_built() {
    let folder = new_directory("any-repository");
    let checkout = Checkout::new(&folder.join("checkout"));
    fs::remove_dir_all(checkout.root.join(".git")).unwrap_or_else(|error| panic!("{error}"));
    run(
        &checkout.root,
        "git",
        &["init", "--quiet", "--object-format=sha256"],
    );
    run(
        &checkout.root,
        "git",
        &["config", "i18n.commitEncoding", "ISO-8859-1"],
    );
    fs::write(
        folder.join("message"),
        b"caf\xe9\n\ncommitter nobody 1 +0000\n",
    )
    .unwrap_or_else(|error| panic!("{error}"));
    run(&checkout.root, "git", &["config", "user.name", "A Person"]);
    run(
        &checkout.root,
        "git",
        &["config", "user.email", "person@example.org"],
    );
    run(&checkout.root, "git", &["add", "--all"]);
    run(
        &checkout.root,
        "git",
        &["commit", "--quiet", "--file", "../message"],
    );
    succeeded(&checkout.release_archive("022", &[]));
}

#[test]
fn a_committed_configuration_with_other_line_ends_is_refused() {
    let folder = new_directory("line-ends");
    Checkout::new(&folder.join("plain"));
    run(
        &folder,
        "git",
        &[
            "clone",
            "--quiet",
            "--config",
            "core.autocrlf=true",
            "plain",
            "line-ends",
        ],
    );
    let line_ends = Checkout {
        root: folder.join("line-ends"),
    };
    let said = line_ends.refusal(&[]);
    assert!(
        said.contains(".cargo/config.toml") && said.contains("differs from the commit"),
        "{said}"
    );
}

#[test]
fn work_that_is_not_committed_is_refused() {
    let folder = new_directory("not-committed");
    let checkout = Checkout::new(&folder.join("checkout"));
    write(&checkout.root.join("crates/compiler/src/other.rs"), "");
    let said = checkout.refusal(&[]);
    assert!(said.contains("crates/compiler/src/other.rs"), "{said}");
}

#[test]
fn a_cargo_configuration_from_outside_the_commit_is_refused() {
    let folder = new_directory("configuration-outside");
    let checkout = Checkout::new(&folder.join("above/checkout"));
    let configuration = "[profile.release]\nopt-level = 0\n";

    let cargo_home = another_cargo_home(&folder, &checkout);
    let in_the_cargo_home = Path::new(&cargo_home).join("config.toml");
    write(&in_the_cargo_home, configuration);
    let said = checkout.refusal(&[("CARGO_HOME", &cargo_home)]);
    assert!(
        said.contains(&*in_the_cargo_home.to_string_lossy()),
        "{said}"
    );

    for place in ["above/.cargo/config.toml", "above/.cargo/config"] {
        let above = folder.join(place);
        write(&above, configuration);
        let said = checkout.refusal(&[]);
        assert!(said.contains(&*above.to_string_lossy()), "{said}");
        fs::remove_file(&above).unwrap_or_else(|error| panic!("{error}"));
    }

    let home = folder.join("home");
    let in_the_home = home.join(".cargo/config.toml");
    write(&in_the_home, configuration);
    let said = checkout.refusal(&[("CARGO_HOME", ""), ("HOME", &home.to_string_lossy())]);
    assert!(said.contains(&*in_the_home.to_string_lossy()), "{said}");

    let elsewhere = folder.join("elsewhere");
    let above_the_target = elsewhere.join(".cargo/config.toml");
    write(&above_the_target, configuration);
    fs::create_dir_all(elsewhere.join("target")).unwrap_or_else(|error| panic!("{error}"));
    let linked = checkout.clone_to(folder.join("linked"));
    write(&linked.root.join(".git/info/exclude"), "/target\n");
    std::os::unix::fs::symlink(elsewhere.join("target"), linked.root.join("target"))
        .unwrap_or_else(|error| panic!("{error}"));
    let said = linked.refusal(&[]);
    assert!(
        said.contains(&*above_the_target.to_string_lossy()),
        "{said}"
    );

    let hidden = checkout.root.join(".cargo/config");
    write(&checkout.root.join(".git/info/exclude"), ".cargo/config\n");
    write(&hidden, configuration);
    let said = checkout.refusal(&[]);
    assert!(said.contains(&*hidden.to_string_lossy()), "{said}");

    run(&checkout.root, "git", &["add", "--force", ".cargo"]);
    checkout.commit();
    succeeded(&checkout.release_archive("022", &[]));
}

#[test]
fn a_program_that_names_the_folder_it_was_built_in_is_refused() {
    let folder = new_directory("names-its-folder");
    let checkout = Checkout::new(&folder.join("checkout"));
    write(
        &checkout.root.join("crates/compiler/src/main.rs"),
        "fn main() {\n    println!(\"{}\", env!(\"CARGO_MANIFEST_DIR\"));\n}\n",
    );
    checkout.commit();
    let said = checkout.refusal(&[]);
    assert!(
        said.contains("debar-compiler") && said.contains(&*checkout.root.to_string_lossy()),
        "{said}"
    );

    let dependencies = folder_of_the_dependencies(&checkout.root);
    write(
        &checkout.root.join("crates/compiler/src/main.rs"),
        &format!("fn main() {{\n    println!(\"{dependencies}/weezl\");\n}}\n"),
    );
    checkout.commit();
    let said = checkout.refusal(&[]);
    assert!(
        said.contains("debar-compiler") && said.contains(&dependencies),
        "{said}"
    );
}

#[test]
fn a_source_that_does_not_compile_gives_no_archive() {
    let folder = new_directory("does-not-compile");
    let checkout = Checkout::new(&folder.join("checkout"));
    succeeded(&checkout.release_archive("022", &[]));
    write(&checkout.root.join("crates/compiler/src/main.rs"), "fn");
    checkout.commit();
    let said = checkout.refusal(&[]);
    assert!(said.contains("cargo build"), "{said}");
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

fn folder_of_the_dependencies(workspace: &Path) -> String {
    let metadata = run(
        workspace,
        "cargo",
        &["metadata", "--format-version", "1", "--locked", "--offline"],
    );
    path_remappings(&metadata)
        .unwrap_or_else(|error| panic!("{error}"))
        .last()
        .and_then(|remapping| {
            remapping
                .strip_prefix("--remap-path-prefix=")?
                .strip_suffix("=/dependencies")
                .map(str::to_owned)
        })
        .unwrap_or_else(|| panic!("no dependency comes from a registry"))
}

fn another_cargo_home(folder: &Path, checkout: &Checkout) -> String {
    let dependencies = folder_of_the_dependencies(&checkout.root);
    let registry = Path::new(&dependencies)
        .ancestors()
        .nth(2)
        .unwrap_or_else(|| panic!("{dependencies} is not in a registry"));
    let home = folder.join("another cargo home");
    fs::create_dir_all(&home).unwrap_or_else(|error| panic!("{error}"));
    std::os::unix::fs::symlink(registry, home.join("registry"))
        .unwrap_or_else(|error| panic!("{error}"));
    home.to_string_lossy().into_owned()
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

struct TemporaryFolder(PathBuf);

impl Deref for TemporaryFolder {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TemporaryFolder {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

fn new_directory(name: &str) -> TemporaryFolder {
    let directory = std::env::temp_dir().join(format!(
        "debar-release-archive-{}-{name}",
        std::process::id()
    ));
    fs::create_dir_all(&directory).unwrap_or_else(|error| panic!("{error}"));
    TemporaryFolder(directory)
}
