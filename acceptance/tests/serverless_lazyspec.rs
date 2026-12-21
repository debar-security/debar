#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use acceptance::zero_filled_gzip::gzip_of_zeros_decoding_to_at_least;
use acceptance::{
    CompiledImage, compile, instruction_counter, lowercase_hex, native_scan_under_massif,
    official_image, release_binaries, scratch_directory, workspace_root, write_file,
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
const DETECTED_CONTENTS: &[u8] = b"an object a serverless function was handed to scan";
const GZIP_FILE_TYPES: &str = "0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ\n";
const READY_BUDGET_INSTRUCTIONS: u64 = 50_000_000;
const PRIVATE_MEMORY_ONCE_READY_BYTES: u64 = 64 * 1024 * 1024;
const FUNCTION_MEMORY_THE_RECIPE_FITS_BYTES: u64 = 1536 * 1024 * 1024;
const BOMB_DECODES_TO_BYTES: u64 = 400 * 1024 * 1024;
const NOT_WHOLLY_SCANNED: i32 = 2;
const SIGKILL: i32 = 9;
const SIGNATURE_NAME: &str = "Serverless.Test.Detected";
const SIZED_FOR_ANY_TEST_MACHINE: &[&str] = &[
    CHECK_AT_START,
    "--threads.scans=1",
    "--spill.space=64MiB",
    "--limits.scan-size=100MiB",
    "--limits.file-size=50MiB",
    "--limits.files=1000",
    "--limits.extra-files=1000",
    "--limits.solid-blocks-kept=128MiB",
    "--memory.picture=64MiB",
    "--memory.type-finds=16384",
];

struct Function {
    directory: PathBuf,
    image: CompiledImage,
    object: PathBuf,
    spill_directory: PathBuf,
}

impl Function {
    fn in_scratch(name: &str) -> Self {
        let directory = scratch_directory(name).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        write_file(
            &databases.join("serverless.hdb"),
            format!(
                "{}:{}:{SIGNATURE_NAME}\n",
                lowercase_hex(&Md5::digest(DETECTED_CONTENTS)),
                DETECTED_CONTENTS.len()
            )
            .as_bytes(),
        )
        .unwrap();
        write_file(&databases.join("types.ftm"), GZIP_FILE_TYPES.as_bytes()).unwrap();
        let image = compile(&databases, &directory, "serverless").unwrap();
        let object = directory.join("object");
        write_file(&object, DETECTED_CONTENTS).unwrap();
        let spill_directory = std::env::temp_dir().join(format!("debar-{name}-spill"));
        let _ = std::fs::remove_dir_all(&spill_directory);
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
        self.scan_object(&self.object, settings)
    }

    fn scan_object(&self, object: &Path, settings: &[&str]) -> Output {
        Command::new(&release_binaries().unwrap().debar)
            .env_clear()
            .args(self.invocation_arguments(settings))
            .arg(object)
            .output()
            .unwrap()
    }

    fn invocation_arguments(&self, settings: &[&str]) -> Vec<String> {
        self.arguments_for(&self.image.image, settings)
    }

    fn arguments_for(&self, image: &Path, settings: &[&str]) -> Vec<String> {
        [
            "scan".to_owned(),
            "--image".to_owned(),
            image.display().to_string(),
            "--confinement.required=false".to_owned(),
            "--output.format=json-lines".to_owned(),
            format!("--spill.directory={}", self.spill_directory.display()),
        ]
        .into_iter()
        .chain(settings.iter().map(|setting| (*setting).to_owned()))
        .collect()
    }

    fn recipe_settings_file(&self) -> PathBuf {
        let recipe = std::fs::read_to_string(workspace_root().join(RECIPE)).unwrap();
        let blocks: Vec<&str> = recipe
            .split("```toml\n")
            .skip(1)
            .map(|block| block.split("```").next().unwrap())
            .collect();
        assert_eq!(
            blocks.len(),
            2,
            "{RECIPE} holds the settings and the limits"
        );
        let file = self.directory.join("debar.toml");
        let settings = blocks
            .join("\n")
            .replace(
                "\"/var/task/debar.image\"",
                &format!("\"{}\"", self.image.image.display()),
            )
            .replace(
                "\"/tmp\"",
                &format!("\"{}\"", self.spill_directory.display()),
            );
        write_file(&file, settings.as_bytes()).unwrap();
        file
    }

    fn recipe_arguments(&self) -> [String; 2] {
        [
            "--settings-file".to_owned(),
            self.recipe_settings_file().display().to_string(),
        ]
    }

    fn bomb(&self) -> PathBuf {
        let bomb = self.directory.join("bomb.gz");
        write_file(
            &bomb,
            &gzip_of_zeros_decoding_to_at_least(BOMB_DECODES_TO_BYTES),
        )
        .unwrap();
        bomb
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

impl Drop for Function {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
        let _ = std::fs::remove_dir_all(&self.spill_directory);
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

fn instructions_of_one_invocation(function: &Function, image: &Path, object: &Path) -> u64 {
    let profile = function.directory.join("callgrind.out");
    let counted = instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .args(
            function.arguments_for(
                image,
                &[
                    SIZED_FOR_ANY_TEST_MACHINE,
                    &["--image.map-overlay-in-place=true"],
                ]
                .concat(),
            ),
        )
        .arg(object)
        .output()
        .unwrap();
    assert_eq!(counted.status.code(), Some(0), "{}", said(&counted));
    std::fs::read_to_string(&profile)
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .unwrap()
}

#[test]
fn a_serverless_invocation_scans_its_object_within_50_ms_of_starting_with_spill_check_at_start_on()
{
    const REQUIREMENT: &str = "A Serverless Invocation Scans Its Object Within 50 ms Of Starting, With spill.check-at-start On";
    let official = official_image().unwrap();
    let function = Function::in_scratch("serverless-cold-start");
    let small = function.directory.join("small.txt");
    write_file(&small, b"a small clean file to scan\n").unwrap();

    let swept_nothing = instructions_of_one_invocation(&function, &official.image, &small);
    let left = function.left_by_an_ended_process();
    let swept_a_leftover = instructions_of_one_invocation(&function, &official.image, &small);

    println!("instructions of an invocation with an empty spill directory: {swept_nothing}");
    println!("instructions of an invocation sweeping a leftover: {swept_a_leftover}");
    assert!(!left.exists(), "{REQUIREMENT}: {} is kept", left.display());
    for (case, instructions) in [
        ("an empty spill directory", swept_nothing),
        ("a leftover to sweep", swept_a_leftover),
    ] {
        assert!(
            instructions <= READY_BUDGET_INSTRUCTIONS,
            "{REQUIREMENT}: {instructions} instructions with {case}"
        );
    }
}

fn with_thousands_separators(number: u64) -> String {
    let digits = number.to_string();
    let first_group = digits.len() % 3;
    digits
        .char_indices()
        .fold(String::new(), |mut text, (position, digit)| {
            if position > 0 && position % 3 == first_group {
                text.push(',');
            }
            text.push(digit);
            text
        })
}

fn one_scans_peak_under(settings_file: &Path) -> u64 {
    let effective = debar::EffectiveSettings::from_given(&debar::GivenSettings {
        settings_file: Some(settings_file.to_path_buf()),
        environment: Vec::new(),
        command_line: Vec::new(),
    })
    .unwrap();
    let bounded = match effective.one_scans_peak_memory() {
        debar::PeakMemory::Bounded(bytes) => Some(bytes),
        debar::PeakMemory::Unbounded => None,
    };
    assert!(
        bounded.is_some(),
        "the recipe's settings give a bounded peak"
    );
    bounded.unwrap()
}

#[test]
fn one_serverless_invocations_peak_memory_stays_within_the_function_the_recipe_sizes() {
    const REQUIREMENT: &str =
        "One Serverless Invocation's Peak Memory Stays Within The Function The Recipe Sizes";
    let function = Function::in_scratch("serverless-peak-memory");
    let settings_file = function.recipe_settings_file();
    let peak = one_scans_peak_under(&settings_file);

    let recipe = std::fs::read_to_string(workspace_root().join(RECIPE)).unwrap();
    assert!(
        recipe.contains(&format!(
            "hold one scan within {} bytes of memory",
            with_thousands_separators(peak)
        )),
        "{REQUIREMENT}: {RECIPE} does not state the peak of {peak} bytes its settings give"
    );
    assert!(
        peak + PRIVATE_MEMORY_ONCE_READY_BYTES <= FUNCTION_MEMORY_THE_RECIPE_FITS_BYTES,
        "{REQUIREMENT}: {peak} bytes and the process do not fit the 1.5 GiB function"
    );

    let settings = [
        "--settings-file".to_owned(),
        settings_file.display().to_string(),
        "--spill.check-at-start=false".to_owned(),
    ];
    for (what, object) in [
        ("a detected object", function.object.clone()),
        ("a decompression bomb", function.bomb()),
    ] {
        let measured = native_scan_under_massif(
            &function.image.image,
            &settings,
            &object,
            &function.directory,
        )
        .unwrap();
        println!(
            "{what}: {} bytes of peak heap, one scan's peak {peak} bytes",
            measured.peak_heap_bytes
        );
        assert!(
            measured.peak_heap_bytes <= peak + PRIVATE_MEMORY_ONCE_READY_BYTES,
            "{REQUIREMENT}: {what} held {} bytes of heap, more than {peak} and the process's own 64 MiB",
            measured.peak_heap_bytes
        );
    }
}

fn files_in(directory: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(directory)
        .unwrap()
        .flat_map(|entry| {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files_in(&path)
            } else {
                vec![path]
            }
        })
        .collect()
}

fn record_of(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn a_decompression_bomb_ends_its_own_serverless_invocation_not_wholly_scanned() {
    const REQUIREMENT: &str =
        "A Decompression Bomb Ends Its Own Serverless Invocation Not Wholly Scanned";
    let function = Function::in_scratch("serverless-bomb");
    let recipe = function.recipe_arguments();
    let recipe: Vec<&str> = std::iter::once(CHECK_AT_START)
        .chain(recipe.iter().map(String::as_str))
        .collect();
    let bomb = function.bomb();

    let before = function.scan(&recipe);
    assert_detected(REQUIREMENT, &before);

    for spilling in [&[][..], &["--memory.produced-bytes=0B"][..]] {
        let ended = function.scan_object(&bomb, &[&recipe[..], spilling].concat());
        let record = record_of(&ended);
        assert_eq!(
            ended.status.code(),
            Some(NOT_WHOLLY_SCANNED),
            "{REQUIREMENT}: {}",
            said(&ended)
        );
        assert_eq!(record["verdict"], "incomplete", "{REQUIREMENT}: {record}");
        assert_eq!(record["detections"], serde_json::json!([]), "{REQUIREMENT}");
        assert_eq!(
            record["findings"],
            serde_json::json!([
                { "kind": "not-scanned", "limit": "file-size", "setting": "limits.file-size" }
            ]),
            "{REQUIREMENT}: {record}"
        );
        assert!(
            files_in(&function.spill_directory)
                .iter()
                .all(|file| file.file_name().unwrap() == "lock"
                    && std::fs::metadata(file).unwrap().len() == 0),
            "{REQUIREMENT}: {:?} is kept",
            files_in(&function.spill_directory)
        );
    }

    let after = function.scan(&recipe);
    assert_eq!(after.status, before.status, "{REQUIREMENT}");
    assert_eq!(after.stdout, before.stdout, "{REQUIREMENT}");
}

fn private_directories_in(spill_directory: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(spill_directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_dir())
        .collect()
}

fn invocation_killed_while_spilling(function: &Function) -> PathBuf {
    let mut invocation = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .args(function.invocation_arguments(&[
            "--memory.produced-bytes=0B",
            "--limits.file-size=1GiB",
            "--limits.scan-size=1GiB",
            "--spill.space=1GiB",
        ]))
        .arg(function.bomb())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let spilling_in = loop {
        if let Some(private_directory) = private_directories_in(&function.spill_directory).pop() {
            break private_directory;
        }
        assert!(
            invocation.try_wait().unwrap().is_none(),
            "the invocation ended before it spilled"
        );
        std::thread::yield_now();
    };
    invocation.kill().unwrap();
    let ended = invocation.wait().unwrap();
    assert_eq!(
        ended.signal(),
        Some(SIGKILL),
        "the invocation ended before it was killed: {ended}"
    );
    spilling_in
}

#[test]
fn a_warm_sandbox_scans_after_an_invocation_was_killed_while_spilling() {
    const REQUIREMENT: &str = "A Warm Sandbox Scans After An Invocation Was Killed While Spilling";
    let function = Function::in_scratch("serverless-killed-while-spilling");
    let in_a_sandbox_where_nothing_was_killed = function.scan(SIZED_FOR_ANY_TEST_MACHINE);
    assert_detected(REQUIREMENT, &in_a_sandbox_where_nothing_was_killed);

    let left = invocation_killed_while_spilling(&function);
    assert!(
        left.is_dir(),
        "{REQUIREMENT}: {} was not left",
        left.display()
    );

    let next = function.scan(SIZED_FOR_ANY_TEST_MACHINE);
    assert_eq!(
        next.status,
        in_a_sandbox_where_nothing_was_killed.status,
        "{REQUIREMENT}: {}",
        said(&next)
    );
    assert_eq!(
        next.stdout, in_a_sandbox_where_nothing_was_killed.stdout,
        "{REQUIREMENT}"
    );
    assert!(!left.exists(), "{REQUIREMENT}: {} is kept", left.display());
}
