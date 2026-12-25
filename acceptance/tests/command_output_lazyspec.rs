#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::fs::{self, File};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use acceptance::{
    ScratchDirectory, compile, release_binaries, scratch_directory, workspace_root, write_file,
};

const DATABASE: &[u8] = b"Test.Body:0:0:42434445\n";
const DETECTED: &[u8] = b"BCDE and the rest of a detected file";
const CLEAN: &[u8] = b"nothing the signature looks for";
const WARNED_OF_AT_START: &str = "--spill.space=17MiB";

struct Scene {
    root: ScratchDirectory,
    databases: PathBuf,
    image: PathBuf,
    detected: PathBuf,
    clean: PathBuf,
}

impl Scene {
    fn new(test: &str) -> Self {
        let root = scratch_directory(test).unwrap();
        let databases = root.join("databases");
        fs::create_dir(&databases).unwrap();
        write_file(&databases.join("local.ndb"), DATABASE).unwrap();
        let image = compile(&databases, &root, "scene").unwrap().image;
        let detected = root.join("detected");
        write_file(&detected, DETECTED).unwrap();
        let clean = root.join("clean");
        write_file(&clean, CLEAN).unwrap();
        Self {
            root,
            databases,
            image,
            detected,
            clean,
        }
    }

    fn scan(&self, option: &str, file: &Path) -> Command {
        let mut command = debar(&["scan", option, "--image"]);
        command.arg(&self.image).arg(file);
        command
    }

    fn tool(&self, tool: &str, input: &Path) -> Command {
        let mut command = debar(&[tool, "--image"]);
        command.arg(&self.image).arg(input);
        command
    }

    fn compiler(&self, image: &Path, account: &Path) -> Command {
        let mut command = Command::new(&release_binaries().unwrap().compiler);
        command
            .env_clear()
            .arg("--databases")
            .arg(&self.databases)
            .arg("--image")
            .arg(image)
            .arg("--account")
            .arg(account);
        command
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

type Making<'a> = &'a dyn Fn(&Path);

fn debar(arguments: &[&str]) -> Command {
    let mut command = Command::new(&release_binaries().unwrap().debar);
    command.env_clear().args(arguments);
    command
}

fn debar_compiler(arguments: &[&str]) -> Command {
    let mut command = Command::new(&release_binaries().unwrap().compiler);
    command.env_clear().args(arguments);
    command
}

fn version_of_the_package(folder: &str) -> String {
    let manifest = workspace_root().join("crates").join(folder);
    fs::read_to_string(manifest.join("Cargo.toml"))
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix("version = \"")?
                .strip_suffix('"')
                .map(str::to_owned)
        })
        .unwrap()
}

fn closed_pipe() -> Stdio {
    std::io::pipe().unwrap().1.into()
}

fn with_standard_error_closed(command: &Command) -> Command {
    let mut closing = Command::new("/bin/sh");
    closing
        .env_clear()
        .args(["-c", r#"exec "$0" "$@" 2>&-"#])
        .arg(command.get_program())
        .args(command.get_args());
    closing
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn debar_s_programs_print_their_version() {
    const REQUIREMENT: &str = "Debar's Programs Print Their Version";
    type Program = fn(&[&str]) -> Command;
    let programs: [(&str, &str, Program); 2] = [
        ("debar", "command-line", debar),
        ("debar-compiler", "compiler", debar_compiler),
    ];
    for (name, folder, program) in programs {
        let said = program(&["--version"]).output().unwrap();
        assert_eq!(
            (
                said.status.code(),
                text(&said.stdout),
                said.stderr.is_empty()
            ),
            (
                Some(0),
                format!("{name} {}\n", version_of_the_package(folder)),
                true
            ),
            "{REQUIREMENT}"
        );
        let help = program(&["--help"]).output().unwrap();
        assert_eq!(help.status.code(), Some(0), "{REQUIREMENT}: {help:?}");
        let help = text(&help.stdout);
        assert!(
            help.starts_with(&format!("usage: {name} ")) && help.contains("--version"),
            "{REQUIREMENT}: {help}"
        );
    }
    let help = text(&debar(&["--help"]).output().unwrap().stdout);
    for also_help in ["-h", "help"] {
        let said = debar(&[also_help]).output().unwrap();
        assert_eq!(
            (said.status.code(), text(&said.stdout)),
            (Some(0), help.clone()),
            "{REQUIREMENT}: {also_help}"
        );
    }
    let without_a_command = debar(&[]).output().unwrap();
    assert_eq!(
        (
            without_a_command.status.code(),
            text(&without_a_command.stderr)
        ),
        (Some(2), help.clone()),
        "{REQUIREMENT}"
    );
    for unknown in ["scna", "-V"] {
        let said = debar(&[unknown, "a-file"]).output().unwrap();
        assert_eq!(
            (said.status.code(), said.stdout.len(), text(&said.stderr)),
            (
                Some(2),
                0,
                format!("debar: no command is called {unknown}\n{help}")
            ),
            "{REQUIREMENT}"
        );
    }
}

#[test]
fn a_message_that_cannot_be_written_changes_no_result_and_no_exit_code() {
    const REQUIREMENT: &str = "A Message That Cannot Be Written Changes No Result And No Exit Code";
    let scene = Scene::new("command-output-messages");
    let image = scene.root.join("compiled.image");
    let account = scene.root.join("compiled.account");
    for (what, mut command, code) in [
        (
            "detected",
            scene.scan("--limits.depth=3", &scene.detected),
            1,
        ),
        ("clean", scene.scan("--limits.depth=3", &scene.clean), 0),
        (
            "detected after a warning",
            scene.scan(WARNED_OF_AT_START, &scene.detected),
            1,
        ),
        (
            "clean after a warning",
            scene.scan(WARNED_OF_AT_START, &scene.clean),
            0,
        ),
        ("refused", scene.scan("--no.such=1", &scene.clean), 4),
        (
            "listed after a warning",
            debar(&["settings", WARNED_OF_AT_START]),
            0,
        ),
        ("a listing refused", debar(&["settings", "nothing"]), 4),
        ("compiled", scene.compiler(&image, &account), 0),
        (
            "a compile refused",
            scene.compiler(&scene.root.join("no").join("image"), &account),
            1,
        ),
    ] {
        let heard = command.output().unwrap();
        assert_eq!(
            heard.status.code(),
            Some(code),
            "{REQUIREMENT}: {what}: {heard:?}"
        );
        let to_no_one = command.stderr(closed_pipe()).output().unwrap();
        let closed = with_standard_error_closed(&command).output().unwrap();
        for unheard in [to_no_one, closed] {
            assert_eq!(
                (unheard.status.code(), text(&unheard.stdout)),
                (heard.status.code(), text(&heard.stdout)),
                "{REQUIREMENT}: {what}"
            );
        }
    }

    for (file, code) in [(&scene.detected, 1), (&scene.clean, 5)] {
        let status = scene
            .scan("--limits.depth=3", file)
            .stdout(closed_pipe())
            .stderr(closed_pipe())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(code), "{REQUIREMENT}: {status:?}");
    }
}

#[test]
fn a_command_that_cannot_write_its_results_to_standard_output_exits_5() {
    const REQUIREMENT: &str = "A Command That Cannot Write Its Results To Standard Output Exits 5";
    let scene = Scene::new("command-output-results");
    let open_only_for_reading = || Stdio::from(File::open(&scene.clean).unwrap());
    for mut command in [
        debar(&["--version"]),
        debar(&["--help"]),
        debar_compiler(&["--version"]),
        debar_compiler(&["--help"]),
        debar(&["settings"]),
        debar(&["settings", "--help"]),
        debar(&["scan", "--help"]),
        debar(&["update", "--help"]),
        scene.scan("--limits.depth=3", &scene.clean),
        scene.tool("measure-scan", &scene.clean),
        scene.tool("matched-content", &scene.clean),
    ] {
        let written = command.output().unwrap();
        assert_eq!(
            written.status.code(),
            Some(0),
            "{REQUIREMENT}: {command:?}: {written:?}"
        );
        for unwritable in [closed_pipe(), open_only_for_reading()] {
            let lost: Output = command
                .stdout(unwritable)
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
                .wait_with_output()
                .unwrap();
            assert_eq!(
                lost.status.code(),
                Some(5),
                "{REQUIREMENT}: {command:?}: {lost:?}"
            );
            assert!(
                text(&lost.stderr).contains("cannot write the results"),
                "{REQUIREMENT}: {command:?}: {lost:?}"
            );
        }
    }
    let detected = scene
        .scan("--limits.depth=3", &scene.detected)
        .stdout(open_only_for_reading())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(detected.code(), Some(1), "{REQUIREMENT}");
}

#[test]
fn an_output_path_that_is_not_a_regular_file_is_refused_and_left_as_it_was() {
    const REQUIREMENT: &str =
        "An Output Path That Is Not A Regular File Is Refused, And Left As It Was";
    let scene = Scene::new("command-output-paths");
    let output = scene.root.join("output");
    let other = scene.root.join("other");
    let writers = || {
        let mut report = scene.tool("comparison-report", &scene.clean);
        report.arg(&output);
        [
            scene.compiler(&output, &other),
            scene.compiler(&other, &output),
            report,
        ]
    };
    let pointed_to = scene.root.join("pointed-to");
    let made_by = |program: &str, path: &Path, arguments: &[&str]| {
        let made = Command::new(program)
            .arg(path)
            .args(arguments)
            .status()
            .unwrap();
        assert!(made.success(), "{program}");
    };
    let state = |path: &Path| {
        fs::symlink_metadata(path)
            .ok()
            .map(|found| (found.ino(), found.mode(), found.rdev(), found.size()))
    };

    let making: [(&str, Making<'_>); 5] = [
        ("a device", &|path| made_by("mknod", path, &["c", "1", "3"])),
        ("a FIFO", &|path| made_by("mkfifo", path, &[])),
        ("a folder", &|path| fs::create_dir(path).unwrap()),
        ("a file", &|path| write_file(path, b"kept").unwrap()),
        ("nothing", &|_| {}),
    ];
    for (what, make) in making {
        for a_link in [false, true] {
            if a_link {
                make(&pointed_to);
                std::os::unix::fs::symlink(&pointed_to, &output).unwrap();
            } else if ["a file", "nothing"].contains(&what) {
                continue;
            } else {
                make(&output);
            }
            let names = scene.names();
            let before = (state(&output), state(&pointed_to));
            for mut command in writers() {
                let refused = command.output().unwrap();
                assert_eq!(
                    refused.status.code(),
                    Some(1),
                    "{REQUIREMENT}: {what}, a link {a_link}: {refused:?}"
                );
                let said = text(&refused.stderr);
                assert!(
                    said.contains(output.to_str().unwrap())
                        && said.contains("name the file itself") == a_link,
                    "{REQUIREMENT}: {what}, a link {a_link}: {refused:?}"
                );
                assert_eq!(
                    (state(&output), state(&pointed_to)),
                    before,
                    "{REQUIREMENT}: {what}, a link {a_link}"
                );
                assert_eq!(scene.names(), names, "{REQUIREMENT}: {what}");
            }
            for made in [&output, &pointed_to] {
                match fs::symlink_metadata(made) {
                    Ok(found) if found.is_dir() => fs::remove_dir(made).unwrap(),
                    Ok(_) => fs::remove_file(made).unwrap(),
                    Err(_) => {}
                }
            }
        }
    }

    for mut command in writers() {
        write_file(&output, b"replaced").unwrap();
        let written = command.output().unwrap();
        assert!(written.status.success(), "{REQUIREMENT}: {written:?}");
        assert!(
            fs::symlink_metadata(&output).unwrap().is_file(),
            "{REQUIREMENT}"
        );
        assert_ne!(fs::read(&output).unwrap(), b"replaced", "{REQUIREMENT}");
        fs::remove_file(&output).unwrap();
    }
}
