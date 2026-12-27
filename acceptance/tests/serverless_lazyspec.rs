#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use acceptance::{
    CompiledImage, ScratchDirectory, compile, debar_scan_under_massif, instruction_counter,
    lowercase_hex, official_image, peak_heap_of, release_binaries, scratch_directory, write_file,
};
use flate2::{Compress, Compression, Crc, FlushCompress};
use md5::{Digest as _, Md5};
use serde_json::Value;

const SETTINGS_REFUSED: i32 = 4;
const DETECTED: i32 = 1;
const CHECK_AT_START: &str = "--spill.check-at-start=true";
const RECIPE: &str = "docs/serverless.md";
const RECIPE_PAGE: &str = include_str!("../../docs/serverless.md");
const RECIPE_FOR_GVISOR: &str = "\n## On gVisor\n";
const GZIP_FILE_TYPE: &str = "0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ\n";
const CLEAN_CONTENTS: &[u8] = b"a small clean file to scan\n";
const CLEAN: i32 = 0;
const NOT_WHOLLY_SCANNED: i32 = 2;
const NO_COPY_OF_THE_IMAGE: &str = "--image.copy-directory=/no/such/directory";
const STATUS_BLOCK_BYTES: u64 = 512;
const SIGKILL: i32 = 9;
const MEBIBYTE: usize = 1024 * 1024;
const BOMB_DECODES_TO_MEBIBYTES: u32 = 400;
const READY_BUDGET_INSTRUCTIONS: u64 = 50_000_000;
const PRIVATE_MEMORY_ONCE_READY_BYTES: u64 = 64 * 1024 * 1024;
const FUNCTION_MEMORY_BYTES: u64 = 1024 * 1024 * 1024;
const FUNCTION_MEMORY_HOLDING_ITS_TEMPORARY_SPACE_BYTES: u64 = 1536 * 1024 * 1024;
const DECODER_MEBIBYTES_OF_A_SMALL_FUNCTION: u64 = 64;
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
        Self::with_the_databases(
            name,
            &[
                ("serverless.hdb", hash.as_str()),
                ("types.ftm", GZIP_FILE_TYPE),
            ],
        )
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

    fn recipe_settings_file(&self, image: &Path) -> PathBuf {
        let (recipe, _) = RECIPE_PAGE.split_once(RECIPE_FOR_GVISOR).unwrap();
        let settings: String = recipe
            .split("```toml\n")
            .skip(1)
            .map(|block| block.split("```").next().unwrap())
            .collect();
        let spill_directory = format!("\"{}\"", self.spill_directory.display());
        let file = self.directory.join("debar.toml");
        write_file(
            &file,
            settings
                .replace(
                    "\"/var/task/debar.image\"",
                    &format!("\"{}\"", image.display()),
                )
                .replace("\"/tmp\"", &spill_directory)
                .as_bytes(),
        )
        .unwrap();
        file
    }

    fn streamed(&self, object: &[u8], mut debar_scan: Command) -> Command {
        let file = self.directory.join("streamed");
        write_file(&file, object).unwrap();
        debar_scan
            .arg("--stdin-length")
            .arg(object.len().to_string())
            .arg("-")
            .stdin(std::fs::File::open(&file).unwrap());
        debar_scan
    }

    fn recipe_invocation(&self, object: &[u8], settings: &[&str]) -> Command {
        let mut debar_scan = Command::new(&release_binaries().unwrap().debar);
        debar_scan
            .env_clear()
            .arg("scan")
            .arg("--settings-file")
            .arg(self.recipe_settings_file(&self.image.image))
            .args(["--confinement.required=false", "--output.format=json-lines"])
            .args(settings);
        self.streamed(object, debar_scan)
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

fn gzip_bomb() -> Vec<u8> {
    let mebibyte_of_zeros = vec![0; MEBIBYTE];
    let mut deflated = Vec::with_capacity(MEBIBYTE);
    Compress::new(Compression::best(), false)
        .compress_vec(&mebibyte_of_zeros, &mut deflated, FlushCompress::Full)
        .unwrap();
    let mut decoded = Crc::new();
    let mut bomb = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    for _ in 0..BOMB_DECODES_TO_MEBIBYTES {
        bomb.extend_from_slice(&deflated);
        decoded.update(&mebibyte_of_zeros);
    }
    bomb.extend_from_slice(&[0x03, 0x00]);
    bomb.extend_from_slice(&decoded.sum().to_le_bytes());
    bomb.extend_from_slice(&decoded.amount().to_le_bytes());
    bomb
}

fn instructions_of_one_invocation(function: &Function, image: &Path) -> u64 {
    let profile = function.directory.join("callgrind.out");
    let mut callgrind = instruction_counter("callgrind");
    callgrind
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .arg("scan")
        .arg("--settings-file")
        .arg(function.recipe_settings_file(image))
        .args(["--confinement.required=false", NO_COPY_OF_THE_IMAGE]);
    let counted = function
        .streamed(CLEAN_CONTENTS, callgrind)
        .output()
        .unwrap();
    assert_eq!(counted.status.code(), Some(CLEAN), "{}", said(&counted));
    std::fs::read_to_string(&profile)
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

#[test]
fn a_serverless_invocation_scans_its_object_within_50_ms_of_starting_with_spill_check_at_start_on()
{
    const REQUIREMENT: &str = "A Serverless Invocation Scans Its Object Within 50 ms Of Starting, With spill.check-at-start On";
    let official = official_image().unwrap();
    let function = Function::in_scratch("serverless-cold-start");

    let sweeping_nothing = instructions_of_one_invocation(&function, &official.image);
    let left = function.left_by_an_ended_process();
    let sweeping_a_leftover = instructions_of_one_invocation(&function, &official.image);

    println!("instructions of an invocation with nothing to sweep: {sweeping_nothing}");
    println!("instructions of an invocation sweeping a leftover: {sweeping_a_leftover}");
    assert!(!left.exists(), "{REQUIREMENT}: {} is kept", left.display());
    for instructions in [sweeping_nothing, sweeping_a_leftover] {
        assert!(
            instructions <= READY_BUDGET_INSTRUCTIONS,
            "{REQUIREMENT}: {instructions} instructions"
        );
    }

    let profile = function.directory.join("massif.out");
    let mut massif = debar_scan_under_massif(&official.image, &profile).unwrap();
    massif
        .arg("--settings-file")
        .arg(function.recipe_settings_file(&official.image))
        .arg(NO_COPY_OF_THE_IMAGE);
    let scanned = function.streamed(CLEAN_CONTENTS, massif).output().unwrap();
    assert_eq!(scanned.status.code(), Some(CLEAN), "{}", said(&scanned));
    let peak_heap = peak_heap_of(&profile).unwrap();
    println!("peak heap of an invocation with the official image: {peak_heap}");
    assert!(
        peak_heap <= PRIVATE_MEMORY_ONCE_READY_BYTES,
        "{REQUIREMENT}: {peak_heap} bytes of heap"
    );
}

fn described_bytes(settings: &str, name: &str) -> u64 {
    settings
        .lines()
        .find_map(|line| line.strip_prefix(&format!("# {name}: ")))
        .and_then(|amount| amount.strip_suffix(" bytes"))
        .unwrap()
        .parse()
        .unwrap()
}

fn listed_mebibytes(settings: &str, name: &str) -> u64 {
    settings
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name} = \"")))
        .and_then(|line| line.split_once("MiB\""))
        .unwrap()
        .0
        .parse()
        .unwrap()
}

#[test]
fn one_serverless_invocations_peak_memory_stays_within_the_function_the_recipe_sizes() {
    const REQUIREMENT: &str =
        "One Serverless Invocation's Peak Memory Stays Within The Function The Recipe Sizes";
    let function = Function::in_scratch("serverless-peak-memory");
    let settings_file = function.recipe_settings_file(&function.image.image);
    let described = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .args(["settings", "--describe", "--spill.space=unbounded"])
        .arg("--settings-file")
        .arg(&settings_file)
        .output()
        .unwrap();
    let described = String::from_utf8(described.stdout).unwrap();
    let ready_and_scanning =
        described_bytes(&described, "one scan's peak memory") + PRIVATE_MEMORY_ONCE_READY_BYTES;
    let kept = described_bytes(
        &described,
        "one scan's kept content, in memory and its spill together",
    );
    let largest_object = listed_mebibytes(&described, "limits.file-size") * 1024 * 1024;

    assert!(
        described
            .lines()
            .any(|line| line.starts_with("threads.scans = 1 ")),
        "{REQUIREMENT}: more than one scan at a time"
    );
    assert_eq!(
        listed_mebibytes(&described, "memory.decoder"),
        DECODER_MEBIBYTES_OF_A_SMALL_FUNCTION,
        "{REQUIREMENT}: the page leaves memory.decoder to its default"
    );
    assert!(
        ready_and_scanning <= FUNCTION_MEMORY_BYTES,
        "{REQUIREMENT}: {ready_and_scanning} bytes"
    );
    assert!(
        ready_and_scanning + kept + largest_object
            <= FUNCTION_MEMORY_HOLDING_ITS_TEMPORARY_SPACE_BYTES,
        "{REQUIREMENT}: {ready_and_scanning} bytes, {kept} kept and an object of {largest_object}"
    );

    assert!(
        RECIPE_PAGE.contains("Where `/tmp` is memory, what it holds counts against the function's memory too, and the start check does not add the two: give the function 1.5 GiB."),
        "{REQUIREMENT}: the page does not say what a function holding its temporary space needs"
    );

    for (what, object, verdict) in [
        ("a detected object", DETECTED_CONTENTS.to_vec(), "detected"),
        ("a decompression bomb", gzip_bomb(), "incomplete"),
    ] {
        let profile = function.directory.join("massif.out");
        let mut massif = debar_scan_under_massif(&function.image.image, &profile).unwrap();
        massif.arg("--settings-file").arg(&settings_file);
        let scanned = function.streamed(&object, massif).output().unwrap();
        assert_eq!(
            record_of(&scanned)["verdict"],
            verdict,
            "{REQUIREMENT}: {what}"
        );
        let peak_heap = peak_heap_of(&profile).unwrap();
        println!("{what}: {peak_heap} bytes of peak heap, at most {ready_and_scanning}");
        assert!(
            peak_heap <= ready_and_scanning,
            "{REQUIREMENT}: {what} held {peak_heap} bytes of heap, more than {ready_and_scanning}"
        );
    }
}

fn record_of(output: &Output) -> Value {
    assert!(!output.stdout.is_empty(), "no result: {}", said(output));
    serde_json::from_slice(&output.stdout).unwrap()
}

fn entries_of(directory: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect()
}

fn keeps_nothing_of_a_scan(spill_directory: &Path) -> bool {
    entries_of(spill_directory)
        .iter()
        .flat_map(|private_directory| entries_of(private_directory))
        .all(|file| file.ends_with("lock") && std::fs::metadata(&file).unwrap().len() == 0)
}

#[test]
fn a_decompression_bomb_ends_its_own_serverless_invocation_not_wholly_scanned() {
    const REQUIREMENT: &str =
        "A Decompression Bomb Ends Its Own Serverless Invocation Not Wholly Scanned";
    let function = Function::in_scratch("serverless-bomb");
    let bomb = gzip_bomb();
    let scan_of_the_object = || {
        function
            .recipe_invocation(DETECTED_CONTENTS, &[])
            .output()
            .unwrap()
    };

    let before = scan_of_the_object();
    assert_detected(REQUIREMENT, &before);

    for (settings, limit) in [
        (&[][..], "file-size"),
        (
            &["--limits.file-size=300MiB", "--memory.produced-bytes=0B"][..],
            "scan-size",
        ),
    ] {
        let ended = function
            .recipe_invocation(&bomb, settings)
            .output()
            .unwrap();
        let record = record_of(&ended);
        assert_eq!(
            ended.status.code(),
            Some(NOT_WHOLLY_SCANNED),
            "{REQUIREMENT}: {record}"
        );
        assert_eq!(record["verdict"], "incomplete", "{REQUIREMENT}: {record}");
        assert_eq!(record["detections"], serde_json::json!([]), "{REQUIREMENT}");
        assert_eq!(
            record["findings"],
            serde_json::json!([
                { "kind": "not-scanned", "limit": limit, "setting": format!("limits.{limit}") }
            ]),
            "{REQUIREMENT}: {record}"
        );
        assert!(
            keeps_nothing_of_a_scan(&function.spill_directory),
            "{REQUIREMENT}: {settings:?} left something of the scan"
        );
    }

    let after = scan_of_the_object();
    assert_eq!(after.status, before.status, "{REQUIREMENT}");
    assert_eq!(after.stdout, before.stdout, "{REQUIREMENT}");
}

fn bytes_spilled_by(process: u32, spill_directory: &Path) -> u64 {
    let Ok(descriptors) = std::fs::read_dir(format!("/proc/{process}/fd")) else {
        return 0;
    };
    descriptors
        .filter_map(|descriptor| {
            let descriptor = descriptor.ok()?.path();
            let opened = std::fs::read_link(&descriptor).ok()?;
            let spilled_into = std::fs::metadata(&descriptor).ok()?;
            (opened.starts_with(spill_directory) && spilled_into.is_file())
                .then(|| spilled_into.blocks() * STATUS_BLOCK_BYTES)
        })
        .sum()
}

fn kill_an_invocation_while_it_spills(function: &Function) -> PathBuf {
    let mut invocation = function
        .recipe_invocation(
            &gzip_bomb(),
            &[
                "--spill.check-at-start=false",
                "--memory.produced-bytes=0B",
                "--limits.file-size=1GiB",
                "--limits.scan-size=1GiB",
                "--spill.space=1GiB",
            ],
        )
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    while bytes_spilled_by(invocation.id(), &function.spill_directory) < SPILL_STEP {
        assert!(
            invocation.try_wait().unwrap().is_none(),
            "the invocation ended before it spilled"
        );
        std::thread::yield_now();
    }
    invocation.kill().unwrap();
    assert_eq!(
        invocation.wait().unwrap().signal(),
        Some(SIGKILL),
        "the invocation ended before it was killed"
    );
    let left = entries_of(&function.spill_directory);
    assert_eq!(left.len(), 1, "one private directory is left: {left:?}");
    left[0].clone()
}

#[test]
fn a_warm_sandbox_scans_after_an_invocation_was_killed_while_spilling() {
    const REQUIREMENT: &str = "A Warm Sandbox Scans After An Invocation Was Killed While Spilling";
    let fresh = Function::in_scratch("serverless-fresh-sandbox");
    let warm = Function::in_scratch("serverless-warm-after-a-kill");
    let where_nothing_was_killed = fresh
        .recipe_invocation(DETECTED_CONTENTS, &[])
        .output()
        .unwrap();
    assert_detected(REQUIREMENT, &where_nothing_was_killed);

    let left = kill_an_invocation_while_it_spills(&warm);
    assert!(left.is_dir(), "{REQUIREMENT}: {} is gone", left.display());

    let next = warm
        .recipe_invocation(DETECTED_CONTENTS, &[])
        .output()
        .unwrap();
    assert_detected(REQUIREMENT, &next);
    let [in_the_fresh, in_the_warm] = [&where_nothing_was_killed, &next].map(|output| {
        let record = record_of(output);
        ["verdict", "detections", "findings"].map(|field| record[field].clone())
    });
    assert_eq!(in_the_warm, in_the_fresh, "{REQUIREMENT}");
    assert!(!left.exists(), "{REQUIREMENT}: {} is kept", left.display());
}
