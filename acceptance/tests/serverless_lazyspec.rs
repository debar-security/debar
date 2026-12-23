#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use acceptance::{
    CompiledImage, ScratchDirectory, compile, lowercase_hex, release_binaries, scratch_directory,
    write_file,
};
use md5::{Digest as _, Md5};
use serde_json::Value;

const SETTINGS_REFUSED: i32 = 4;
const DETECTED: i32 = 1;
const CHECK_AT_START: &str = "--spill.check-at-start=true";
const RECIPE: &str = "docs/serverless.md";
const MORE_THAN_ANY_DISK: &str = "--spill.space=1048576TiB";
const MORE_THAN_ANY_DISK_IN_BYTES: &str = "1152921504606846976";
const MORE_THAN_ANY_MACHINE: &str = "--memory.produced-bytes=1048576TiB";
const TYPED_AS_A_WEB_PAGE: &str = "0:0:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML\n";
const DETECTED_CONTENTS: &[u8] = b"an object a serverless function was handed to scan";
const SCRIPT_OF_AN_APPLICATION: usize = 10 * 1024 * 1024;
const SIGNATURE_NAME: &str = "Serverless.Test.Detected";
const SIZED_FOR_ANY_TEST_MACHINE: &[&str] = &[
    CHECK_AT_START,
    "--threads.scans=1",
    "--spill.space=64MiB",
    "--limits.scan-size=100MiB",
    "--limits.file-size=50MiB",
    "--limits.objects=1000",
    "--limits.decoded-solid-archive-size=128MiB",
    "--memory.picture-or-script=64MiB",
    "--memory.type-finds=16384",
];

struct Function {
    directory: ScratchDirectory,
    image: CompiledImage,
    object: PathBuf,
    spill_directory: PathBuf,
}

impl Function {
    fn in_scratch(name: &str) -> Self {
        let hash = format!(
            "{}:{}:{SIGNATURE_NAME}\n",
            lowercase_hex(&Md5::digest(DETECTED_CONTENTS)),
            DETECTED_CONTENTS.len()
        );
        Self::with_the_databases(name, &[("serverless.hdb", hash.as_str())])
    }

    fn with_the_databases(name: &str, files: &[(&str, &str)]) -> Self {
        let directory = scratch_directory(name).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        for (file, contents) in files {
            write_file(&databases.join(file), contents.as_bytes()).unwrap();
        }
        let image = compile(&databases, &directory, "serverless").unwrap();
        let object = directory.join("object");
        write_file(&object, DETECTED_CONTENTS).unwrap();
        let spill_directory = directory.join("spill");
        std::fs::create_dir(&spill_directory).unwrap();
        std::fs::set_permissions(&spill_directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            directory,
            image,
            object,
            spill_directory,
        }
    }

    fn scan(&self, settings: &[&str]) -> Output {
        Command::new(&release_binaries().unwrap().debar)
            .env_clear()
            .arg("scan")
            .arg("--image")
            .arg(&self.image.image)
            .arg("--confinement.required=false")
            .arg("--output.format=json-lines")
            .arg(format!(
                "--spill.directory={}",
                self.spill_directory.display()
            ))
            .args(settings)
            .arg(&self.object)
            .output()
            .unwrap()
    }

    fn left_by_an_ended_process(&self) -> PathBuf {
        let left = self
            .spill_directory
            .join("debar-spill-0123456789abcdef0123456789abcdef");
        std::fs::create_dir_all(left.join("nested")).unwrap();
        write_file(&left.join("nested/spill-left"), &[0; 4096]).unwrap();
        std::fs::set_permissions(&left, std::fs::Permissions::from_mode(0o700)).unwrap();
        left
    }
}

fn said(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_refused(requirement: &str, output: &Output, named: &[&str]) {
    let said = said(output);
    assert_eq!(
        output.status.code(),
        Some(SETTINGS_REFUSED),
        "{requirement}: {said}"
    );
    assert!(
        output.stdout.is_empty(),
        "{requirement}: something was scanned"
    );
    for name in named.iter().chain(&["spill.check-at-start", RECIPE]) {
        assert!(
            said.contains(name),
            "{requirement}: {name} not named: {said}"
        );
    }
}

fn assert_detected(requirement: &str, output: &Output) {
    let results = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(DETECTED),
        "{requirement}: {}",
        said(output)
    );
    assert!(results.contains(SIGNATURE_NAME), "{requirement}: {results}");
}

#[test]
fn with_spill_check_at_start_debar_scan_refuses_to_start_when_this_process_may_use_less_memory_than_one_scans_peak()
 {
    const REQUIREMENT: &str = "With spill.check-at-start, debar scan Refuses To Start When This Process May Use Less Memory Than One Scan's Peak";
    let function = Function::in_scratch("serverless-memory");

    let refused = function.scan(&[CHECK_AT_START, MORE_THAN_ANY_MACHINE]);
    assert_refused(
        REQUIREMENT,
        &refused,
        &["memory", "peak", "bytes", "threads.scans"],
    );

    let unbounded = function.scan(&[CHECK_AT_START, "--memory.produced-bytes=unbounded"]);
    assert_refused(REQUIREMENT, &unbounded, &["peak", "unbounded"]);

    assert_detected(REQUIREMENT, &function.scan(SIZED_FOR_ANY_TEST_MACHINE));
}

#[test]
fn with_spill_check_at_start_debar_scan_refuses_to_start_when_spill_directory_has_less_free_space_than_spill_space()
 {
    const REQUIREMENT: &str = "With spill.check-at-start, debar scan Refuses To Start When spill.directory Has Less Free Space Than spill.space";
    let function = Function::in_scratch("serverless-spill-space");

    let refused = function.scan(&[CHECK_AT_START, MORE_THAN_ANY_DISK]);
    assert_refused(
        REQUIREMENT,
        &refused,
        &[
            "spill.directory",
            "bytes free",
            "spill.space",
            "threads.scans",
            MORE_THAN_ANY_DISK_IN_BYTES,
        ],
    );

    let missing = function.directory.join("no-spill-directory");
    let unmade = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(&function.image.image)
        .arg("--confinement.required=false")
        .arg(CHECK_AT_START)
        .arg(format!("--spill.directory={}", missing.display()))
        .arg("--spill.space=64MiB")
        .arg(&function.object)
        .output()
        .unwrap();
    assert_refused(REQUIREMENT, &unmade, &[path_text(&missing)]);
}

#[test]
fn with_spill_check_at_start_debar_scan_removes_the_spill_directories_ended_processes_left_before_it_scans()
 {
    const REQUIREMENT: &str = "With spill.check-at-start, debar scan Removes The Spill Directories Ended Processes Left Before It Scans";
    let function = Function::in_scratch("serverless-warm-sandbox");
    let left = function.left_by_an_ended_process();

    let scanned = function.scan(SIZED_FOR_ANY_TEST_MACHINE);
    assert_detected(REQUIREMENT, &scanned);
    assert!(!left.exists(), "{REQUIREMENT}: {} is kept", left.display());
}

#[test]
fn spill_check_at_start_is_off_by_default_and_off_it_refuses_nothing() {
    const REQUIREMENT: &str = "spill.check-at-start Is Off By Default, And Off It Refuses Nothing";
    let function = Function::in_scratch("serverless-off");

    let listed = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("settings")
        .output()
        .unwrap();
    let listed = String::from_utf8(listed.stdout).unwrap();
    assert!(
        listed
            .lines()
            .any(|line| line == "spill.check-at-start = false # default"),
        "{REQUIREMENT}: {listed}"
    );

    let short_of_both = function.scan(&[MORE_THAN_ANY_MACHINE, MORE_THAN_ANY_DISK]);
    assert_detected(REQUIREMENT, &short_of_both);
    assert!(
        said(&short_of_both).contains("spill.directory")
            && !said(&short_of_both).contains("spill.check-at-start"),
        "{REQUIREMENT}: {}",
        said(&short_of_both)
    );

    let switched_off = function.scan(&["--spill.check-at-start=false", MORE_THAN_ANY_MACHINE]);
    assert_detected(REQUIREMENT, &switched_off);
}

fn path_text(path: &Path) -> &str {
    path.to_str().unwrap()
}

const SPILL_STEP: u64 = 16_842_752;
const MOST_SCANS_SURE_TO_FIT_IN_MEMORY: u64 = 6;
const SMALL_PEAK: [&str; 3] = [
    "--limits.objects=1000",
    "--memory.picture-or-script=64MiB",
    "--memory.type-finds=16384",
];
const SMALL_MEMORY_FILESYSTEM: &str = "/dev";

fn free_bytes_for_this_user(directory: &Path) -> u64 {
    let output = Command::new("df")
        .args(["-B1", "--output=avail"])
        .arg(directory)
        .output()
        .unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .nth(1)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

#[test]
fn with_spill_check_at_start_debar_scan_refuses_to_start_when_spill_space_at_auto_gives_each_scan_less_than_one_spill_step()
 {
    const REQUIREMENT: &str = "With spill.check-at-start, debar scan Refuses To Start When spill.space At auto Gives Each Scan Less Than One Spill Step";
    let function = Function::in_scratch("serverless-below-one-step");
    let small = Path::new(SMALL_MEMORY_FILESYSTEM)
        .join(format!("debar-below-one-step-{}", std::process::id()));
    std::fs::create_dir(&small).unwrap();
    std::fs::set_permissions(&small, std::fs::Permissions::from_mode(0o700)).unwrap();
    let steps_the_whole_share_holds = free_bytes_for_this_user(&small) / 8 * 7 / SPILL_STEP;
    let scans_at_once = steps_the_whole_share_holds + 1;
    assert!(
        scans_at_once <= MOST_SCANS_SURE_TO_FIT_IN_MEMORY,
        "{REQUIREMENT}: {SMALL_MEMORY_FILESYSTEM} is too large to share below one step"
    );
    let spill_directory = format!("--spill.directory={}", small.display());
    let threads = format!("--threads.scans={scans_at_once}");

    let refused = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(&function.image.image)
        .args(["--confinement.required=false", CHECK_AT_START])
        .args([&spill_directory, &threads])
        .args(SMALL_PEAK)
        .arg(&function.object)
        .output()
        .unwrap();
    assert_refused(
        REQUIREMENT,
        &refused,
        &[
            "spill.space",
            "spill.directory",
            "bytes free",
            "threads.scans",
            path_text(&small),
        ],
    );

    let listed = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .args(["settings", &spill_directory, &threads])
        .args(SMALL_PEAK)
        .output()
        .unwrap();
    let listing = String::from_utf8_lossy(&listed.stdout);
    assert!(
        listed.status.success() && listing.contains("auto: 0 steps"),
        "{REQUIREMENT}: off: {listing}"
    );
    std::fs::remove_dir_all(&small).unwrap();
}

fn page_with_a_large_script_declaring(value: &str) -> String {
    let mut script = String::new();
    let mut number = 0;
    while script.len() < SCRIPT_OF_AN_APPLICATION {
        write!(
            script,
            "function f{number}(a,b){{var c=a.items[{number}]||\"key{number}\";\
             if(c&&b!==null){{return c.map(function(d){{return d+{number}}})}}return b}}"
        )
        .unwrap();
        number += 1;
    }
    format!("<html><p>text</p><script>var One={value};{script}</script></html>")
}

#[test]
fn the_recipes_settings_match_a_web_page_with_a_script_of_10_mebibytes_through_every_view() {
    const REQUIREMENT: &str =
        "The Recipe's Settings Match A Web Page With A Script Of 10 MiB Through Every View";
    let in_the_script = lowercase_hex(b"var n000=\"ab\"");
    let signature = format!("{SIGNATURE_NAME}:7:*:{in_the_script}\n");
    let function = Function::with_the_databases(
        "serverless-large-script",
        &[
            ("types.ftm", TYPED_AS_A_WEB_PAGE),
            ("local.ndb", signature.as_str()),
        ],
    );

    let detected = page_with_a_large_script_declaring("'ab'");
    write_file(&function.object, detected.as_bytes()).unwrap();
    assert_detected(REQUIREMENT, &function.scan(SIZED_FOR_ANY_TEST_MACHINE));

    let clean = page_with_a_large_script_declaring("'cd'");
    write_file(&function.object, clean.as_bytes()).unwrap();
    let scanned = function.scan(SIZED_FOR_ANY_TEST_MACHINE);
    let result: Value = serde_json::from_slice(&scanned.stdout).unwrap();
    assert_eq!(result["verdict"], "clean", "{REQUIREMENT}: {result}");
}
