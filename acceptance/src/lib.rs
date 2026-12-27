#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use serde_json::Value;
use sha2::{Digest as _, Sha256};

pub mod active_mime_file;
pub mod apple_disk_image;
pub mod authenticode_signing;
pub mod binhex;
pub mod binhex_hostile;
pub mod bzip2_files;
pub mod cabinet;
pub mod coded_streams;
pub mod cryptff_file;
pub mod database_container;
pub mod excel_workbook;
pub mod hangul3_document;
pub mod hangul_document;
mod held_bytes_losses;
pub mod help_file;
pub mod hfs_plus_volume;
pub mod hostile_nullsoft_installers;
pub mod hostile_onenote_files;
pub mod hostile_pages;
pub mod hostile_xar_archives;
pub mod hostile_xml_documents;
pub mod image_swap_cost;
pub mod install_shield;
pub mod install_shield_cabinets;
pub mod install_shield_hostile;
pub mod largest_file;
pub mod lzfse_stream;
pub mod lzx_compression;
pub mod native_scan;
pub mod nullsoft_installers;
pub mod ole2_document;
pub mod onenote_file;
pub mod partition_tables;
mod prefix_code_lengths;
pub mod produced_bytes;
pub mod program_cost;
pub mod quantum_compression;
pub mod read_ahead_memory;
mod repeated_strings;
pub mod result_schema;
pub mod root_trusted_executable;
pub mod rtf_document;
pub mod scan_speed;
pub mod scan_time_envelope;
mod scan_time_stop;
pub mod seven_zip_archive;
pub mod signed_executable;
pub mod small_object_cost;
pub mod speed_records;
pub mod swap_cost_corpus;
pub mod symbian;
pub mod symbian_hostile;
pub mod szdd_file;
pub mod tar_archive;
pub mod tnef_file;
pub mod uuencoded_text;
pub mod vba_project;
pub mod windows_executable;
pub mod windows_executable_hostile;
pub mod word_6_document;
pub mod xar_archive;
pub mod xml_document;
pub mod xz_files;
pub mod zip_archive;

pub const PINNED_DATABASES: [&str; 3] = ["bytecode.cvd", "daily.cvd", "main.cvd"];
const PINNED_DATABASES_SUMS: &[u8] =
    include_bytes!("../../crates/clamav-signatures/pinned-databases.sha256");

#[derive(Debug)]
pub struct Failure(pub String);

impl<T: std::fmt::Display> From<T> for Failure {
    fn from(error: T) -> Self {
        Self(error.to_string())
    }
}

pub type Outcome<T> = Result<T, Failure>;

#[must_use]
pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

#[must_use]
pub fn target_directory() -> PathBuf {
    workspace_root().join("target")
}

pub struct Binaries {
    pub compiler: PathBuf,
    pub debar: PathBuf,
    pub swap_cost: PathBuf,
    pub process_gate_probe: PathBuf,
    pub update_at_a_stated_moment: PathBuf,
    pub compile_at_a_stated_moment: PathBuf,
    examples: PathBuf,
}

impl Binaries {
    fn in_directory(release: &Path) -> Self {
        Self {
            compiler: release.join("debar-compiler"),
            debar: release.join("debar"),
            swap_cost: release.join("swap-cost"),
            process_gate_probe: release.join("process-gate-probe"),
            update_at_a_stated_moment: release.join("update-at-a-stated-moment"),
            compile_at_a_stated_moment: release.join("examples/compile-at-a-stated-moment"),
            examples: release.join("examples"),
        }
    }
}

pub const BUILT_PROGRAMS_SETTING: &str = "DEBAR_BUILT_PROGRAMS";
pub const BUILT_UPDATER_TESTS_SETTING: &str = "DEBAR_BUILT_UPDATER_TESTS";

const OF_THE_PACKAGE_A_PROCESS_BELONGS_TO: [&str; 2] = ["CARGO_PKG_", "CARGO_MANIFEST_"];

fn cargo() -> Command {
    let mut cargo = Command::new(option_env!("CARGO").unwrap_or("cargo"));
    for (name, _) in std::env::vars_os() {
        if name.to_str().is_some_and(|name| {
            OF_THE_PACKAGE_A_PROCESS_BELONGS_TO
                .iter()
                .any(|of_a_package| name.starts_with(of_a_package))
        }) {
            cargo.env_remove(name);
        }
    }
    cargo.current_dir(workspace_root());
    cargo
}

fn already_built(setting: &str) -> Option<PathBuf> {
    std::env::var_os(setting)
        .filter(|built| !built.is_empty())
        .map(PathBuf::from)
}

pub fn release_binaries() -> Outcome<&'static Binaries> {
    static BUILT: OnceLock<Result<Binaries, String>> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            if let Some(built) = already_built(BUILT_PROGRAMS_SETTING) {
                return Ok(Binaries::in_directory(&built));
            }
            let status = cargo()
                .arg("release-binaries")
                .status()
                .map_err(|error| format!("cannot run cargo: {error}"))?;
            if !status.success() {
                return Err(format!(
                    "building Debar's release binaries failed: {status}"
                ));
            }
            Ok(Binaries::in_directory(&target_directory().join("release")))
        })
        .as_ref()
        .map_err(|reason| Failure(reason.clone()))
}

pub fn release_example(name: &str) -> Outcome<PathBuf> {
    Ok(release_binaries()?.examples.join(name))
}

#[must_use]
pub fn tests_of_the_updater() -> Command {
    already_built(BUILT_UPDATER_TESTS_SETTING).map_or_else(
        || {
            let mut built_first = cargo();
            built_first.args([
                "test",
                "--locked",
                "--package",
                "debar-updater",
                "--lib",
                "--",
            ]);
            built_first
        },
        Command::new,
    )
}

pub const OWN_PINNED_DATABASES_SETTING: &str = "DEBAR_PINNED_DATABASES";

pub fn pinned_databases() -> Outcome<PathBuf> {
    let directory = pinned_databases_directory()?;
    for database in PINNED_DATABASES {
        if !directory.join(database).is_file() {
            return Err(Failure(format!(
                "{} has no {database}; fetch the pinned databases into it once with the fetch-pinned-databases script in the signature-format part's crate, which fills this machine's shared copy, or the folder {OWN_PINNED_DATABASES_SETTING} names (see AGENTS.md, Commands)",
                directory.display()
            )));
        }
    }
    Ok(directory)
}

fn pinned_databases_directory() -> Outcome<PathBuf> {
    if let Some(own) = std::env::var_os(OWN_PINNED_DATABASES_SETTING).filter(|own| !own.is_empty())
    {
        return Ok(workspace_root().join(own));
    }
    let output = Command::new("git")
        .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .current_dir(workspace_root())
        .output()
        .map_err(|error| format!("cannot run git to find the shared pinned databases: {error}"))?;
    if !output.status.success() {
        return Err(Failure(format!(
            "the shared pinned databases live in the repository's git directory, and git cannot name it ({}); set {OWN_PINNED_DATABASES_SETTING} to a folder holding them",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let common_directory = String::from_utf8(output.stdout).map_err(|error| {
        format!("git named the repository's git directory in a form that is not UTF-8: {error}")
    })?;
    Ok(PathBuf::from(common_directory.trim_end()).join("pinned-databases"))
}

pub struct ScratchDirectory {
    path: PathBuf,
}

impl Drop for ScratchDirectory {
    fn drop(&mut self) {
        let removed =
            made_writable_by_this_user(&self.path).and_then(|()| fs::remove_dir_all(&self.path));
        if let Err(error) = removed {
            let reason = format!(
                "cannot remove the scratch directory {}: {error}",
                self.path.display()
            );
            eprintln!("{reason}");
            assert!(
                std::thread::panicking(),
                "a test that leaves its scratch directory behind fails: {reason}"
            );
        }
    }
}

fn made_writable_by_this_user(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() {
        return Ok(());
    }
    let mode = metadata.permissions().mode();
    fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o700))?;
    for entry in fs::read_dir(path)? {
        made_writable_by_this_user(&entry?.path())?;
    }
    Ok(())
}

impl std::ops::Deref for ScratchDirectory {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for ScratchDirectory {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<std::ffi::OsStr> for ScratchDirectory {
    fn as_ref(&self) -> &std::ffi::OsStr {
        self.path.as_os_str()
    }
}

pub fn scratch_directory(name: &str) -> Outcome<ScratchDirectory> {
    unique_directory_in(&target_directory().join("acceptance"), name)
}

pub fn memory_backed_directory(name: &str) -> Outcome<ScratchDirectory> {
    unique_directory_in(Path::new("/dev/shm"), name)
}

pub fn temporary_directory(name: &str) -> Outcome<ScratchDirectory> {
    unique_directory_in(&std::env::temp_dir(), name)
}

pub fn scratch_directory_on_a_linux_filesystem(name: &str) -> Outcome<ScratchDirectory> {
    unique_directory_in(&std::env::temp_dir().join("debar-acceptance"), name)
}

fn unique_directory_in(parent: &Path, name: &str) -> Outcome<ScratchDirectory> {
    static CREATED: AtomicU64 = AtomicU64::new(0);
    let path = parent.join(format!(
        "{name}-{}-{}",
        std::process::id(),
        CREATED.fetch_add(1, Ordering::Relaxed)
    ));
    if path.exists() {
        fs::remove_dir_all(&path)?;
    }
    fs::create_dir_all(&path)?;
    Ok(ScratchDirectory { path })
}

pub struct CompiledImage {
    pub image: PathBuf,
    pub account: Value,
}

pub fn compile(databases: &Path, into: &Path, name: &str) -> Outcome<CompiledImage> {
    let image = into.join(format!("{name}.image"));
    let account = into.join(format!("{name}.account.json"));
    run(Command::new(&release_binaries()?.compiler)
        .arg("--databases")
        .arg(databases)
        .arg("--image")
        .arg(&image)
        .arg("--account")
        .arg(&account))?;
    Ok(CompiledImage {
        image,
        account: serde_json::from_slice(&fs::read(&account)?)?,
    })
}

pub fn exclusively_across_processes<T>(
    name: &str,
    work: impl FnOnce() -> Outcome<T>,
) -> Outcome<T> {
    let directory = target_directory().join("acceptance-locks");
    fs::create_dir_all(&directory)?;
    let lock = File::options()
        .create(true)
        .append(true)
        .open(directory.join(format!("{name}.lock")))?;
    lock.lock()?;
    work()
}

pub fn official_image() -> Outcome<CompiledImage> {
    exclusively_across_processes("official-image", compile_official_image)
}

fn official_image_directory(compiler: &[u8], databases_sums: &[u8]) -> String {
    let made_from = Sha256::new()
        .chain_update(Sha256::digest(compiler))
        .chain_update(Sha256::digest(databases_sums))
        .finalize();
    format!(
        "official-{}",
        lowercase_hex(made_from.get(..8).unwrap_or_default())
    )
}

fn compile_official_image() -> Outcome<CompiledImage> {
    let compiler = fs::read(&release_binaries()?.compiler)?;
    let directory = target_directory()
        .join("acceptance")
        .join(official_image_directory(&compiler, PINNED_DATABASES_SUMS));
    let image = directory.join("official.image");
    let account = directory.join("official.account.json");
    if image.is_file() && account.is_file() {
        return Ok(CompiledImage {
            image,
            account: serde_json::from_slice(&fs::read(&account)?)?,
        });
    }
    fs::create_dir_all(&directory)?;
    compile(&pinned_databases()?, &directory, "official")
}

pub fn comparison_report(image: &Path, input: &Path, into: &Path) -> Outcome<Value> {
    let report = into.join("report.jsonl");
    run(Command::new(&release_binaries()?.debar)
        .arg("comparison-report")
        .arg("--image")
        .arg(image)
        .arg(input)
        .arg(&report))?;
    let text = fs::read_to_string(&report)?;
    let first = text
        .lines()
        .next()
        .ok_or_else(|| Failure("the report is empty".to_owned()))?;
    Ok(serde_json::from_str(first)?)
}

pub fn detections(report: &Value) -> Vec<String> {
    report["detections"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

pub fn run(command: &mut Command) -> Outcome<Vec<u8>> {
    let output = command.output()?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(Failure(format!(
            "{command:?} failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )))
    }
}

#[must_use]
pub fn lowercase_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

pub struct MemoryOnceReady {
    pub private_bytes: u64,
    pub image_resident_bytes: u64,
}

pub fn memory_once_ready(image: &Path, into: &Path) -> Outcome<MemoryOnceReady> {
    let copy = uncached_copy_no_other_process_holds(image, into)?;
    let memory = memory_once_ready_mapping(&copy, into);
    fs::remove_file(&copy)?;
    memory
}

fn uncached_copy_no_other_process_holds(image: &Path, into: &Path) -> Outcome<PathBuf> {
    let copy = into.join("measured.image");
    fs::copy(image, &copy)?;
    File::open(&copy)?.sync_all()?;
    run(Command::new("dd")
        .arg(format!("if={}", copy.display()))
        .arg("iflag=nocache")
        .arg("count=0")
        .arg("status=none"))?;
    Ok(copy)
}

fn memory_once_ready_mapping(image: &Path, into: &Path) -> Outcome<MemoryOnceReady> {
    let input = into.join("input.fifo");
    run(Command::new("mkfifo").arg(&input))?;
    let mut child = Command::new(&release_binaries()?.debar)
        .arg("comparison-report")
        .arg("--image")
        .arg(image)
        .arg(&input)
        .arg(into.join("report.jsonl"))
        .stderr(Stdio::piped())
        .spawn()?;
    let mut writer = File::options().write(true).open(&input)?;
    let smaps = fs::read_to_string(format!("/proc/{}/smaps", child.id()))?;
    writer.write_all(b"an object written after the scanner was ready\n")?;
    drop(writer);
    let status = child.wait()?;
    if !status.success() {
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            pipe.read_to_string(&mut stderr)?;
        }
        return Err(Failure(format!("debar failed with {status}: {stderr}")));
    }
    Ok(memory_from_smaps(&smaps, &fs::canonicalize(image)?))
}

fn memory_from_smaps(smaps: &str, image: &Path) -> MemoryOnceReady {
    let image = image.to_string_lossy();
    let mut private_bytes = 0u64;
    let mut image_resident_bytes = 0u64;
    let mut in_image = false;
    let mut anonymous = 0u64;
    let mut private_dirty = 0u64;
    let mut flush = |in_image: bool, anonymous: u64, private_dirty: u64| {
        if !in_image {
            private_bytes = private_bytes.saturating_add(anonymous.max(private_dirty));
        }
    };
    for line in smaps.lines() {
        let mut fields = line.split_whitespace();
        let Some(first) = fields.next() else { continue };
        if first.contains('-') && !first.ends_with(':') {
            flush(in_image, anonymous, private_dirty);
            in_image = line.trim_end().ends_with(&*image);
            anonymous = 0;
            private_dirty = 0;
            continue;
        }
        let kibibytes: u64 = fields
            .next()
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let bytes = kibibytes.saturating_mul(1024);
        match first {
            "Anonymous:" => anonymous = bytes,
            "Private_Dirty:" => private_dirty = bytes,
            "Rss:" if in_image => image_resident_bytes = image_resident_bytes.saturating_add(bytes),
            _ => {}
        }
    }
    flush(in_image, anonymous, private_dirty);
    MemoryOnceReady {
        private_bytes,
        image_resident_bytes,
    }
}

pub fn instructions_to_scan_one_small_file(image: &Path, into: &Path) -> Outcome<u64> {
    let input = into.join("small.txt");
    fs::write(&input, b"a small clean file to scan\n")?;
    let profile = into.join("callgrind.out");
    run(Command::new("valgrind")
        .arg("--tool=callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries()?.debar)
        .arg("comparison-report")
        .arg("--image")
        .arg(image)
        .arg(&input)
        .arg(into.join("report.jsonl")))?;
    let text = fs::read_to_string(&profile)?;
    text.lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .ok_or_else(|| Failure(format!("{} holds no instruction total", profile.display())))
}

pub struct ContainerMember {
    pub container: String,
    pub member: String,
    pub lines: usize,
    pub contents: Vec<u8>,
}

pub fn members_of_pinned_databases(databases: &Path) -> Outcome<Vec<ContainerMember>> {
    let mut members = Vec::new();
    for container in PINNED_DATABASES {
        let bytes = fs::read(databases.join(container))?;
        let payload = bytes
            .get(512..)
            .ok_or_else(|| Failure(format!("{container} is too short")))?;
        let mut tar = Vec::new();
        flate2::read::GzDecoder::new(payload).read_to_end(&mut tar)?;
        let mut offset = 0usize;
        while let Some(header) = tar.get(offset..offset.saturating_add(512)) {
            if header.iter().all(|byte| *byte == 0) {
                break;
            }
            let name_end = header
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(100)
                .min(100);
            let name =
                String::from_utf8_lossy(header.get(..name_end).unwrap_or_default()).into_owned();
            let size_text: String = header
                .get(124..136)
                .unwrap_or_default()
                .iter()
                .map(|byte| char::from(*byte))
                .filter(char::is_ascii_digit)
                .collect();
            let size = usize::from_str_radix(&size_text, 8)
                .map_err(|error| Failure(format!("{container}: {error}")))?;
            let start = offset.saturating_add(512);
            let contents = tar
                .get(start..start.saturating_add(size))
                .ok_or_else(|| Failure(format!("{container}: {name} is cut short")))?;
            members.push(ContainerMember {
                container: container.to_owned(),
                member: name,
                lines: line_count(contents),
                contents: contents.to_vec(),
            });
            offset = start.saturating_add(size.next_multiple_of(512));
        }
    }
    Ok(members)
}

fn line_count(contents: &[u8]) -> usize {
    let newlines = contents
        .split(|byte| *byte == b'\n')
        .count()
        .saturating_sub(1);
    if contents.last().is_some_and(|byte| *byte != b'\n') {
        newlines.saturating_add(1)
    } else {
        newlines
    }
}

pub fn write_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    fs::write(path, contents)
}

pub fn median_seconds_to_scan_one_small_file(image: &Path, into: &Path) -> Outcome<f64> {
    let input = into.join("small.txt");
    fs::write(&input, b"a small clean file to scan\n")?;
    let results = into.join("hyperfine.json");
    let command = format!(
        "{} comparison-report --image {} {} {}",
        release_binaries()?.debar.display(),
        image.display(),
        input.display(),
        into.join("report.jsonl").display()
    );
    run(Command::new("hyperfine")
        .args([
            "--shell=none",
            "--warmup",
            "5",
            "--runs",
            "50",
            "--style",
            "none",
            "--export-json",
        ])
        .arg(&results)
        .arg(command))?;
    let results: Value = serde_json::from_slice(&fs::read(&results)?)?;
    let mut times: Vec<f64> = results
        .pointer("/results/0/measurements")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|measurement| measurement.pointer("/time_wall_clock/value")?.as_f64())
        .collect();
    times.sort_by(f64::total_cmp);
    times
        .get(times.len() / 2)
        .copied()
        .ok_or_else(|| Failure("hyperfine recorded no runs".to_owned()))
}

pub fn peak_heap_bytes_to_scan(image: &Path, input: &Path, into: &Path) -> Outcome<u64> {
    peak_heap_bytes_to_scan_judged_at(image, None, input, into)
}

pub fn peak_heap_bytes_to_scan_judged_at(
    image: &Path,
    validity_moment: Option<&str>,
    input: &Path,
    into: &Path,
) -> Outcome<u64> {
    let profile = into.join("massif.out");
    let mut command = Command::new("valgrind");
    command
        .arg("--tool=massif")
        .arg(format!("--massif-out-file={}", profile.display()))
        .arg(&release_binaries()?.debar)
        .arg("comparison-report")
        .arg("--image")
        .arg(image);
    if let Some(moment) = validity_moment {
        command.arg("--certificate-validity-time").arg(moment);
    }
    run(command
        .arg("--every-match")
        .arg(input)
        .arg(into.join("report.jsonl")))?;
    peak_heap_of(&profile)
}

const UNCONFINED_UNDER_AN_INSTRUMENTING_MACHINE: &str = "--confinement.required=false";

pub struct NativeScan {
    pub peak_heap_bytes: u64,
    pub result: Value,
}

pub fn debar_scan_under_massif(image: &Path, profile: &Path) -> Outcome<Command> {
    let mut massif = Command::new("valgrind");
    massif
        .arg("--tool=massif")
        .arg(format!("--massif-out-file={}", profile.display()))
        .arg(&release_binaries()?.debar)
        .arg("scan")
        .arg("--image")
        .arg(image)
        .arg(UNCONFINED_UNDER_AN_INSTRUMENTING_MACHINE);
    Ok(massif)
}

pub fn native_scan_under_massif(
    image: &Path,
    settings: &[String],
    input: &Path,
    into: &Path,
) -> Outcome<NativeScan> {
    let profile = into.join("massif.out");
    let output = debar_scan_under_massif(image, &profile)?
        .args(settings)
        .arg(input)
        .output()?;
    if !matches!(output.status.code(), Some(0..=3)) || output.stdout.is_empty() {
        return Err(Failure(format!(
            "debar scan under massif gave no result: {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(NativeScan {
        peak_heap_bytes: peak_heap_of(&profile)?,
        result: result_schema::result_line(&output.stdout)?,
    })
}

const PEAK_MEMORY_POLL: Duration = Duration::from_millis(1);

pub fn ended_with_its_peak_memory(child: &mut Child) -> Outcome<(ExitStatus, Option<u64>)> {
    let status_file = PathBuf::from(format!("/proc/{}/status", child.id()));
    let mut peak = None;
    loop {
        peak = peak.max(sampled_high_water_mark(&status_file));
        if let Some(status) = child.try_wait()? {
            return Ok((status, peak));
        }
        thread::sleep(PEAK_MEMORY_POLL);
    }
}

fn sampled_high_water_mark(status_file: &Path) -> Option<u64> {
    fs::read_to_string(status_file).ok().and_then(|status| {
        status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .and_then(|value| value.trim().trim_end_matches("kB").trim().parse().ok())
    })
}

pub struct ScanWithItsPeakMemory {
    pub peak_kilobytes: u64,
    pub result: Value,
}

pub fn native_scan_with_its_peak_memory(
    image: &Path,
    settings: &[&str],
    input: &Path,
    into: &Path,
) -> Outcome<ScanWithItsPeakMemory> {
    let result = into.join("result.json");
    let mut child = Command::new(&release_binaries()?.debar)
        .env_clear()
        .arg("scan")
        .arg("--image")
        .arg(image)
        .args(settings)
        .arg(input)
        .stdout(File::create(&result)?)
        .stderr(Stdio::null())
        .spawn()?;
    let (status, peak) = ended_with_its_peak_memory(&mut child)?;
    let peak_kilobytes = peak.ok_or_else(|| {
        Failure(format!(
            "the scan ended with {status} before its memory could be sampled"
        ))
    })?;
    Ok(ScanWithItsPeakMemory {
        peak_kilobytes,
        result: result_schema::result_line(&fs::read(&result)?)?,
    })
}

pub struct NativeVerdict {
    pub verdict: Value,
    pub not_scanned: Vec<Value>,
}

pub fn native_scan(image: &Path, settings: &[&str], input: &Path) -> Outcome<Value> {
    native_result_of(
        Command::new(&release_binaries()?.debar)
            .env_clear()
            .arg("scan")
            .arg("--image")
            .arg(image)
            .args(settings)
            .arg(input),
    )
}

pub fn native_scan_within_memory(
    most_kibibytes: u64,
    image: &Path,
    settings: &[&str],
    input: &Path,
) -> Outcome<Value> {
    native_result_of(
        Command::new("sh")
            .env_clear()
            .arg("-c")
            .arg(format!(r#"ulimit -v {most_kibibytes} && exec "$0" "$@""#))
            .arg(&release_binaries()?.debar)
            .arg("scan")
            .arg("--image")
            .arg(image)
            .arg("--threads.scans=1")
            .args(settings)
            .arg(input),
    )
}

fn native_result_of(scan: &mut Command) -> Outcome<Value> {
    let output = scan.output()?;
    if output.stdout.is_empty() {
        return Err(Failure(format!(
            "debar scan gave no result: {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    result_schema::result_line(&output.stdout)
}

pub fn native_verdict(image: &Path, input: &Path) -> Outcome<NativeVerdict> {
    let record = native_scan(image, &[], input)?;
    let not_scanned = record
        .get("findings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|finding| {
            finding
                .get("kind")
                .is_some_and(|kind| kind == "not-scanned")
        })
        .filter_map(|finding| finding.get("what").cloned())
        .collect();
    Ok(NativeVerdict {
        verdict: record.get("verdict").cloned().unwrap_or_default(),
        not_scanned,
    })
}

pub struct ScanHoldingProducedBytes {
    pub peak_heap_bytes: u64,
    pub seen: Vec<Value>,
}

pub fn scan_holding_produced_bytes(
    image: &Path,
    held: &str,
    input: &Path,
    into: &Path,
) -> Outcome<ScanHoldingProducedBytes> {
    scan_holding_produced_bytes_reading_ahead(image, held, None, input, into)
}

pub fn scan_holding_produced_bytes_reading_ahead(
    image: &Path,
    held: &str,
    read_ahead: Option<&str>,
    input: &Path,
    into: &Path,
) -> Outcome<ScanHoldingProducedBytes> {
    let profile = into.join("massif.out");
    let output = run(Command::new("valgrind")
        .arg("--tool=massif")
        .arg(format!("--massif-out-file={}", profile.display()))
        .arg(&release_binaries()?.debar)
        .arg("matched-content")
        .arg("--image")
        .arg(image)
        .arg(format!("--memory.produced-bytes={held}"))
        .args(read_ahead.map(|bytes| format!("--memory.read-ahead={bytes}")))
        .arg(input))?;
    let seen = String::from_utf8_lossy(&output)
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<Value>, _>>()?;
    a_completed_scan(seen, &profile)
}

fn a_completed_scan(seen: Vec<Value>, profile: &Path) -> Outcome<ScanHoldingProducedBytes> {
    completed(&seen)?;
    Ok(ScanHoldingProducedBytes {
        peak_heap_bytes: peak_heap_of(profile)?,
        seen,
    })
}

pub fn completed(seen: &[Value]) -> Outcome<()> {
    match seen.last() {
        Some(ending) if ending["ending"] == "complete" => Ok(()),
        ending => Err(Failure(format!(
            "the scan did not complete, so its peak heap says nothing of a whole scan: {ending:?}"
        ))),
    }
}

pub fn peak_heap_of(profile: &Path) -> Outcome<u64> {
    let text = fs::read_to_string(profile)?;
    let mut peak = None;
    let mut useful = 0u64;
    for line in text.lines() {
        if let Some(bytes) = line.strip_prefix("mem_heap_B=") {
            useful = bytes.trim().parse()?;
        } else if let Some(bytes) = line.strip_prefix("mem_heap_extra_B=") {
            let total = useful.saturating_add(bytes.trim().parse()?);
            peak = Some(peak.map_or(total, |peak: u64| peak.max(total)));
        }
    }
    peak.ok_or_else(|| Failure(format!("{} holds no heap snapshot", profile.display())))
}

pub(crate) const STRING_ROUTINES_FIXED_ON_X86_64: &str = "glibc.cpu.hwcaps=-AVX,-AVX2,-AVX512F,-AVX512VL,-AVX512BW,-ERMS,-FSRM:glibc.cpu.x86_rep_movsb_threshold=0xffffffffffffffff:glibc.cpu.x86_rep_stosb_threshold=0xffffffffffffffff:glibc.cpu.x86_non_temporal_threshold=0xfffffffffffffff:glibc.cpu.x86_memset_non_temporal_threshold=0xffffffffffffffff:glibc.cpu.x86_data_cache_size=0x8000:glibc.cpu.x86_shared_cache_size=0x800000";

pub(crate) const SEARCH_PATH_OF_A_COUNTED_RUN: &str = "/usr/bin:/bin";

pub const THE_PROCESSOR_HASHES_BY_ITSELF_UNDER_THE_COUNTER: bool = cfg!(target_arch = "aarch64");

#[must_use]
pub fn instruction_counter(tool: &str) -> Command {
    let mut valgrind = Command::new("valgrind");
    valgrind
        .env_clear()
        .env("PATH", SEARCH_PATH_OF_A_COUNTED_RUN)
        .arg(format!("--tool={tool}"));
    if cfg!(target_arch = "x86_64") {
        valgrind.env("GLIBC_TUNABLES", STRING_ROUTINES_FIXED_ON_X86_64);
    }
    valgrind
}

#[must_use]
pub fn processor_model() -> String {
    fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|cpuinfo| {
            cpuinfo.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                matches!(name.trim(), "model name" | "CPU part").then(|| value.trim().to_owned())
            })
        })
        .unwrap_or_else(|| "an unnamed processor".to_owned())
}

pub fn instructions_to_measure_scan(image: &Path, inputs: &[PathBuf], into: &Path) -> Outcome<u64> {
    let profile = into.join("callgrind.out");
    run(instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries()?.debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .args(inputs))?;
    let text = fs::read_to_string(&profile)?;
    text.lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .ok_or_else(|| Failure(format!("{} holds no instruction total", profile.display())))
}

pub fn comparison_report_with(
    image: &Path,
    options: &[&str],
    input: &Path,
    into: &Path,
) -> Outcome<Value> {
    comparison_report_objects(image, options, input, into)?
        .into_iter()
        .next()
        .ok_or_else(|| Failure("the report is empty".to_owned()))
}

pub fn comparison_report_objects(
    image: &Path,
    options: &[&str],
    input: &Path,
    into: &Path,
) -> Outcome<Vec<Value>> {
    let report = into.join("report.jsonl");
    run(Command::new(&release_binaries()?.debar)
        .arg("comparison-report")
        .arg("--image")
        .arg(image)
        .args(options)
        .arg(input)
        .arg(&report))?;
    let text = fs::read_to_string(&report)?;
    text.lines()
        .map(|line| Ok(serde_json::from_str(line)?))
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Outcome, a_completed_scan, scratch_directory, write_file};

    #[test]
    fn a_build_a_test_asks_for_is_not_told_the_tests_package_so_it_finds_what_was_built() {
        let cargo = super::cargo();
        let removed: Vec<_> = cargo
            .get_envs()
            .filter(|(_, value)| value.is_none())
            .filter_map(|(name, _)| name.to_str())
            .collect();

        for name in [
            "CARGO_MANIFEST_DIR",
            "CARGO_PKG_NAME",
            "CARGO_PKG_VERSION_MAJOR",
        ] {
            assert!(removed.contains(&name), "{name}: {removed:?}");
        }
    }

    #[test]
    fn a_kept_official_image_is_used_only_for_the_compiler_and_databases_it_was_made_from() {
        let kept = super::official_image_directory(b"compiler", b"databases");

        assert_eq!(
            super::official_image_directory(b"compiler", b"databases"),
            kept
        );
        for (compiler, databases) in [
            (b"compiler".as_slice(), b"newer databases".as_slice()),
            (b"newer compiler", b"databases"),
            (b"compilerdata", b"bases"),
        ] {
            assert_ne!(super::official_image_directory(compiler, databases), kept);
        }
    }

    const MASSIF_PROFILE: &[u8] =
        b"snapshot=0\nmem_heap_B=1000\nmem_heap_extra_B=24\nsnapshot=1\nmem_heap_B=4000\nmem_heap_extra_B=96\n";

    #[test]
    fn a_scan_that_did_not_complete_gives_no_peak_heap_however_valid_its_profile() -> Outcome<()> {
        let directory = scratch_directory("heap-of-an-incomplete-scan")?;
        let profile = directory.join("massif.out");
        write_file(&profile, MASSIF_PROFILE)?;
        let report = json!({ "verdict": "NothingFound", "reported": [], "limits": ["scan-time"] });

        let completed = a_completed_scan(
            vec![report.clone(), json!({ "ending": "complete" })],
            &profile,
        )?;
        let ended_on_a_limit = a_completed_scan(
            vec![report.clone(), json!({ "ending": "limit-reached" })],
            &profile,
        );
        let without_an_ending = a_completed_scan(vec![report], &profile);

        assert_eq!(completed.peak_heap_bytes, 4096);
        assert!(ended_on_a_limit.is_err());
        assert!(without_an_ending.is_err());
        Ok(())
    }
}
