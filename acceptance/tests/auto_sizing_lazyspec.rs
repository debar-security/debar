#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects, clippy::panic)]

#[path = "builders/jpegs.rs"]
mod jpegs;

use std::cell::Cell;
use std::io::{self, BufRead as _, BufReader, Read};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;
use std::time::Duration;

use acceptance::seven_zip_archive::{Archive, Entry, Folder, Method, seven_zip_archive};
use acceptance::{
    compile, ended_with_its_peak_memory, release_binaries, scratch_directory, write_file,
};
use debar::{
    AutoFromTheEnvironment, EffectiveSettings, Environment, FreeSpaceUnread, GivenSettings, Image,
    Listing, MemoryBudget, MemorySetBy, MemoryThisProcessMayUse, PeakMemory, Scanner,
    SettingsWarning, SpillSpace, Value, settings_listing,
};

const MEBIBYTE: u64 = 1024 * 1024;
const GIBIBYTE: u64 = 1024 * MEBIBYTE;
const STEP: u64 = 16_842_752;
const SPILL_DIRECTORY: &str = "/function/tmp";
const SETTINGS_REFUSED: i32 = 4;

struct Function {
    memory: Result<u64, String>,
    free_bytes: Result<u64, FreeSpaceUnread>,
    spill_directory_missing: bool,
    reads: Cell<u32>,
}

impl Function {
    fn of(memory: u64, free_bytes: u64) -> Self {
        Self {
            memory: Ok(memory),
            free_bytes: Ok(free_bytes),
            spill_directory_missing: false,
            reads: Cell::new(0),
        }
    }

    fn without_its_spill_directory(memory: u64, free_bytes: u64) -> Self {
        Self {
            spill_directory_missing: true,
            ..Self::of(memory, free_bytes)
        }
    }

    fn unreadable() -> Self {
        Self {
            memory: Err("no memory controller here".to_owned()),
            free_bytes: Err(FreeSpaceUnread::Unreadable("permission denied".to_owned())),
            spill_directory_missing: false,
            reads: Cell::new(0),
        }
    }
}

impl Environment for Function {
    fn memory_this_process_may_use(&self) -> Result<MemoryThisProcessMayUse, String> {
        self.reads.set(self.reads.get() + 1);
        self.memory.clone().map(|bytes| MemoryThisProcessMayUse {
            bytes,
            set_by: MemorySetBy::ControlGroup(PathBuf::from("/sys/fs/cgroup/memory.max")),
        })
    }

    fn free_bytes_for_this_user(&self, directory: &Path) -> Result<u64, FreeSpaceUnread> {
        self.reads.set(self.reads.get() + 1);
        if self.spill_directory_missing && directory == Path::new(SPILL_DIRECTORY) {
            return Err(FreeSpaceUnread::NoSuchDirectory);
        }
        let measured = if self.spill_directory_missing {
            Path::new(SPILL_DIRECTORY).parent().unwrap()
        } else {
            Path::new(SPILL_DIRECTORY)
        };
        assert_eq!(directory, measured);
        self.free_bytes.clone()
    }
}

fn given(settings: &[(&str, &str)]) -> GivenSettings {
    let mut command_line = vec![("spill.directory".to_owned(), SPILL_DIRECTORY.to_owned())];
    command_line.extend(
        settings
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
    );
    GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line,
    }
}

fn settings_in(function: &Function, settings: &[(&str, &str)]) -> EffectiveSettings {
    EffectiveSettings::from_given_in(&given(settings), function).unwrap()
}

fn value_of(effective: &EffectiveSettings, name: &str) -> Value {
    effective
        .settings()
        .iter()
        .find(|entry| entry.setting().name() == name)
        .unwrap()
        .value()
        .clone()
}

fn spill_space_in(function: &Function, settings: &[(&str, &str)]) -> Value {
    value_of(&settings_in(function, settings), "spill.space")
}

fn memory_budget_in(function: &Function, settings: &[(&str, &str)]) -> Value {
    value_of(&settings_in(function, settings), "memory.budget")
}

fn one_scans_peak(function: &Function, settings: &[(&str, &str)]) -> u64 {
    let effective = settings_in(function, settings);
    match effective.one_scans_peak_memory() {
        PeakMemory::Bounded(bytes) => bytes,
        PeakMemory::Unbounded => panic!("the peak is unbounded"),
    }
}

#[test]
fn spill_space_at_auto_is_one_scans_worst_case_at_most_an_equal_share_of_seven_eighths_of_spill_directorys_free_space_for_each_scan_at_once()
 {
    const REQUIREMENT: &str = "spill.space At auto Is One Scan's Worst Case, At Most An Equal Share Of 7/8 Of spill.directory's Free Space For Each Scan At Once";
    tightened_scans_never_take_more_than_seven_eighths_together(REQUIREMENT);
    tightened_scans_wait_for_a_disk_that_holds_the_worst_case_of_every_scan_counted(REQUIREMENT);
    let one_scan = [("threads.scans", "1")];
    let worst_case = 249 * STEP;
    assert_eq!(
        spill_space_in(&Function::of(GIBIBYTE, 10 * GIBIBYTE), &one_scan),
        Value::SpillSpace(SpillSpace::Bounded(worst_case)),
        "{REQUIREMENT}: a share holding the worst case"
    );
    assert_eq!(
        spill_space_in(&Function::of(GIBIBYTE, worst_case / 7 * 8 + 8), &one_scan),
        Value::SpillSpace(SpillSpace::Bounded(worst_case)),
        "{REQUIREMENT}: a share of exactly the worst case"
    );
    assert_eq!(
        spill_space_in(&Function::of(GIBIBYTE, 512 * MEBIBYTE), &one_scan),
        Value::SpillSpace(SpillSpace::Bounded(27 * STEP)),
        "{REQUIREMENT}: 512 MiB free for one scan"
    );
    assert_eq!(
        spill_space_in(&Function::of(GIBIBYTE, 4 * GIBIBYTE), &one_scan),
        Value::SpillSpace(SpillSpace::Bounded(223 * STEP)),
        "{REQUIREMENT}: 4 GiB free for one scan"
    );
    assert_eq!(
        spill_space_in(
            &Function::of(10 * GIBIBYTE, 512 * MEBIBYTE),
            &[("threads.scans", "2")]
        ),
        Value::SpillSpace(SpillSpace::Bounded(13 * STEP)),
        "{REQUIREMENT}: 512 MiB free shared by two scans"
    );
    the_share_is_of_the_scans_both_settings_let_run_at_once(REQUIREMENT);
    the_shares_of_the_scans_that_can_run_at_once_never_pass_seven_eighths(REQUIREMENT);
    assert_eq!(
        spill_space_in(
            &Function::of(GIBIBYTE, 10 * GIBIBYTE),
            &[
                ("threads.scans", "1"),
                ("limits.scan-size", "unbounded"),
                ("limits.file-size", "unbounded"),
            ]
        ),
        Value::SpillSpace(SpillSpace::Bounded(10 * GIBIBYTE / 8 * 7 / STEP * STEP)),
        "{REQUIREMENT}: an unbounded worst case"
    );

    let unreadable = Function::unreadable();
    assert_eq!(
        spill_space_in(
            &unreadable,
            &[
                ("memory.produced-bytes", "unbounded"),
                ("memory.budget", "unbounded"),
            ]
        ),
        Value::SpillSpace(SpillSpace::Bounded(0)),
        "{REQUIREMENT}: nothing spills"
    );
    assert_eq!(
        unreadable.reads.get(),
        0,
        "{REQUIREMENT}: nothing spills, so nothing is read"
    );

    let without_its_directory = Function::without_its_spill_directory(GIBIBYTE, 512 * MEBIBYTE);
    let resolved = settings_in(&without_its_directory, &one_scan);
    assert_eq!(
        value_of(&resolved, "spill.space"),
        Value::SpillSpace(SpillSpace::Bounded(27 * STEP)),
        "{REQUIREMENT}: a spill.directory that does not exist"
    );
    let listing = settings_listing(&resolved, Listing::Values);
    assert!(
        listing.contains(
            "the nearest directory above spill.directory /function/tmp, which does not exist"
        ),
        "{REQUIREMENT}: {listing}"
    );
}

fn the_shares_of_the_scans_that_can_run_at_once_never_pass_seven_eighths(requirement: &str) {
    let function = Function::of(4 * GIBIBYTE, 512 * MEBIBYTE);
    let most_a_scan_may_spill = [("spill.space", "1TiB")];
    let twice_the_largest_peak = 2 * one_scans_peak(&function, &most_a_scan_may_spill);
    let resolved = settings_in(
        &function,
        &[
            ("threads.scans", "4"),
            ("memory.budget", &format!("{}B", twice_the_largest_peak - 1)),
        ],
    );
    assert_eq!(
        resolved.most_scans_at_once().scans,
        2,
        "{requirement}: a smaller spill has a smaller peak, so two scans fit"
    );
    assert_eq!(
        value_of(&resolved, "spill.space"),
        Value::SpillSpace(SpillSpace::Bounded(13 * STEP)),
        "{requirement}: a budget a byte short of two peaks at the largest spill"
    );
}

fn the_share_is_of_the_scans_both_settings_let_run_at_once(requirement: &str) {
    for (memory, budget, steps, shown, advised) in [
        (
            GIBIBYTE,
            "auto",
            27,
            "the 1 scan at once memory.budget holds",
            "more free space there keeps it",
        ),
        (
            3 * GIBIBYTE,
            "auto",
            9,
            "the 3 scans at once memory.budget holds",
            "more free space there, a smaller memory.budget or threads.scans below 3 keeps it",
        ),
        (
            4 * GIBIBYTE,
            "2GiB",
            13,
            "the 2 scans at once memory.budget holds",
            "more free space there, a smaller memory.budget or threads.scans below 2 keeps it",
        ),
        (
            4 * GIBIBYTE,
            "unbounded",
            6,
            "the 4 scans at once threads.scans allows",
            "more free space there or fewer threads.scans keeps it",
        ),
    ] {
        let function = Function::of(memory, 512 * MEBIBYTE);
        let resolved = settings_in(
            &function,
            &[("threads.scans", "4"), ("memory.budget", budget)],
        );
        assert_eq!(
            value_of(&resolved, "spill.space"),
            Value::SpillSpace(SpillSpace::Bounded(steps * STEP)),
            "{requirement}: four permits, {memory} bytes of memory, a budget of {budget}"
        );
        let listing = settings_listing(&resolved, Listing::Values);
        assert!(listing.contains(shown), "{requirement}: {listing}");
        let warned: Vec<String> = resolved
            .warnings_in(&function)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(
            warned.iter().any(|warning| warning.contains(advised)),
            "{requirement}: {warned:?}"
        );
    }
}

const TIGHTEST_SCAN: [(&str, &str); 2] = [("limits.depth", "0"), ("limits.objects", "1")];
const LONGEST_WAIT_FOR_THOSE_LET_RUN: Duration = Duration::from_secs(60);
const LONGEST_WAIT_FOR_ANOTHER: Duration = Duration::from_millis(100);

struct HeldStream {
    started: Sender<()>,
    released: Receiver<()>,
}

impl Read for HeldStream {
    fn read(&mut self, _into: &mut [u8]) -> io::Result<usize> {
        let _heard = self.started.send(());
        let _ended = self.released.recv();
        Ok(0)
    }
}

fn scans_let_run_at_once(
    scanner: &Scanner,
    scans: usize,
    surely: usize,
    settings: &[(&str, &str)],
) -> usize {
    let settings: Vec<(String, String)> = settings
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    let one_scan = scanner.per_scan_settings(&settings).unwrap();
    let (started, starting) = channel();
    thread::scope(|scope| {
        let one_scan = &one_scan;
        let held: Vec<Sender<()>> = (0..scans)
            .map(|scan| {
                let (release, released) = channel();
                let started = started.clone();
                scope.spawn(move || {
                    let mut stream = HeldStream { started, released };
                    let _result =
                        one_scan.scan_stream(&mut stream, PathBuf::from(format!("held-{scan}")));
                });
                release
            })
            .collect();
        for _ in 0..surely {
            starting
                .recv_timeout(LONGEST_WAIT_FOR_THOSE_LET_RUN)
                .unwrap();
        }
        let mut running = surely;
        while starting.recv_timeout(LONGEST_WAIT_FOR_ANOTHER).is_ok() {
            running += 1;
        }
        drop(held);
        running
    })
}

fn tightened_scans_never_take_more_than_seven_eighths_together(requirement: &str) {
    const SCANS: usize = 12;
    let scratch = scratch_directory("auto-sizing-tightened").unwrap();
    let image = Image::open(&compiled_image(&scratch), &EffectiveSettings::defaults()).unwrap();
    for memory in [GIBIBYTE, 4 * GIBIBYTE, 10 * GIBIBYTE, 64 * GIBIBYTE] {
        for free in [
            64 * MEBIBYTE,
            512 * MEBIBYTE,
            GIBIBYTE,
            10 * GIBIBYTE,
            1024 * GIBIBYTE,
        ] {
            for budget in ["auto", "unbounded"] {
                let settings = settings_in(
                    &Function::of(memory, free),
                    &[
                        ("threads.scans", "8"),
                        ("memory.budget", budget),
                        ("memory.picture-or-script", "16MiB"),
                    ],
                );
                let Value::SpillSpace(SpillSpace::Bounded(one_scans_spill)) =
                    value_of(&settings, "spill.space")
                else {
                    panic!("{requirement}: spill.space is not a size");
                };
                let as_set = settings.most_scans_at_once().scans;
                let scanner = Scanner::new(&image, settings).unwrap();
                let tightened = scans_let_run_at_once(&scanner, SCANS, as_set, &TIGHTEST_SCAN);
                assert!(
                    u64::try_from(tightened).unwrap() * one_scans_spill <= free / 8 * 7,
                    "{requirement}: {tightened} tightened scans of {one_scans_spill} bytes each, {memory} bytes of memory, {free} free, a budget of {budget}"
                );
                if free == 1024 * GIBIBYTE && budget == "unbounded" {
                    assert_eq!(
                        tightened, 8,
                        "{requirement}: a disk with room for every scan holds none back"
                    );
                }
            }
        }
    }
}

fn tightened_scans_wait_for_a_disk_that_holds_the_worst_case_of_every_scan_counted(
    requirement: &str,
) {
    const SCANS: usize = 12;
    let scratch = scratch_directory("auto-sizing-worst-case").unwrap();
    let image = Image::open(&compiled_image(&scratch), &EffectiveSettings::defaults()).unwrap();
    let options = [
        ("threads.scans", "8"),
        ("memory.picture-or-script", "16MiB"),
    ];
    let mut held_back = false;
    for memory in [GIBIBYTE, 2 * GIBIBYTE, 3 * GIBIBYTE, 4 * GIBIBYTE] {
        let resolved = |free: u64| settings_in(&Function::of(memory, free), &options);
        let one_scans_spill = |settings: &EffectiveSettings| match value_of(settings, "spill.space")
        {
            Value::SpillSpace(SpillSpace::Bounded(bytes)) => bytes,
            value => panic!("{requirement}: {value:?} is not a size"),
        };
        let let_run = |settings: EffectiveSettings| {
            let as_set = settings.most_scans_at_once().scans;
            let scanner = Scanner::new(&image, settings).unwrap();
            scans_let_run_at_once(&scanner, SCANS, as_set, &TIGHTEST_SCAN)
        };
        let roomy = resolved(1024 * GIBIBYTE);
        let worst_case = one_scans_spill(&roomy);
        let counted = roomy.most_scans_at_once().scans;
        let just_enough = (worst_case * u64::try_from(counted).unwrap()).div_ceil(7) * 8;
        let fitted = resolved(just_enough);
        assert_eq!(
            one_scans_spill(&fitted),
            worst_case,
            "{requirement}: {memory}"
        );

        held_back |= let_run(roomy) > counted;
        assert_eq!(
            let_run(fitted),
            counted,
            "{requirement}: tightened scans on a disk for {counted}, {memory} bytes of memory"
        );
    }
    assert!(held_back, "{requirement}: the disk held no scan back");
}

#[test]
fn memory_budget_is_auto_by_default_and_at_auto_is_seven_eighths_of_the_memory_this_process_may_use_beyond_64_mib_and_at_least_one_scans_peak()
 {
    const REQUIREMENT: &str = "memory.budget Is auto By Default, And At auto Is 7/8 Of The Memory This Process May Use Beyond 64 MiB, And At Least One Scan's Peak";
    assert_eq!(
        value_of(&EffectiveSettings::defaults(), "memory.budget"),
        Value::MemoryBudget(MemoryBudget::FromTheEnvironment),
        "{REQUIREMENT}: the default"
    );
    assert_eq!(
        memory_budget_in(&Function::of(10 * GIBIBYTE, GIBIBYTE), &[]),
        Value::MemoryBudget(MemoryBudget::Bounded(9_336_520_704)),
        "{REQUIREMENT}: a 10 GiB function"
    );
    assert_eq!(
        memory_budget_in(&Function::of(4 * GIBIBYTE, GIBIBYTE), &[]),
        Value::MemoryBudget(MemoryBudget::Bounded(3_699_376_128)),
        "{REQUIREMENT}: a 4 GiB function"
    );
    assert_eq!(
        memory_budget_in(&Function::of(GIBIBYTE, GIBIBYTE), &[]),
        Value::MemoryBudget(MemoryBudget::Bounded(880_803_840)),
        "{REQUIREMENT}: a 1 GiB function"
    );
    let half_a_gibibyte = Function::of(512 * MEBIBYTE, GIBIBYTE);
    let peak = one_scans_peak(&half_a_gibibyte, &[]);
    assert_eq!(
        memory_budget_in(&half_a_gibibyte, &[]),
        Value::MemoryBudget(MemoryBudget::Bounded(peak)),
        "{REQUIREMENT}: a 512 MiB function, below one scan's peak"
    );
    let unbounded_peak = [("memory.waiting-candidates", "unbounded")];
    assert_eq!(
        memory_budget_in(&Function::of(GIBIBYTE, GIBIBYTE), &unbounded_peak),
        Value::MemoryBudget(MemoryBudget::Unbounded),
        "{REQUIREMENT}: an unbounded peak"
    );

    let warned: Vec<String> = settings_in(&half_a_gibibyte, &[])
        .warnings_in(&half_a_gibibyte)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(
        warned
            .iter()
            .any(|warning| warning.contains("memory.budget")
                && warning.contains(&peak.to_string())
                && warning.contains(&(512 * MEBIBYTE).to_string())
                && warning.contains(&(peak - 411_041_792).to_string())),
        "{REQUIREMENT}: the peak past 7/8 of the memory is warned of: {warned:?}"
    );
    let ten_gibibytes = Function::of(10 * GIBIBYTE, 10 * GIBIBYTE);
    for scans in ["1", "4", "64"] {
        let warned =
            settings_in(&ten_gibibytes, &[("threads.scans", scans)]).warnings_in(&ten_gibibytes);
        assert!(
            !warned.iter().any(|warning| matches!(
                warning,
                SettingsWarning::MemoryBudgetRaisedToOneScansPeak { .. }
            )),
            "{REQUIREMENT}: a budget within 7/8 of the memory: {warned:?}"
        );
    }
}

#[test]
fn a_setting_resolved_from_auto_is_listed_in_bytes_with_where_they_came_from_and_every_results_settings_digest_covers_them()
 {
    const REQUIREMENT: &str = "A Setting Resolved From auto Is Listed In Bytes With Where They Came From, And Every Result's Settings Digest Covers Them";
    let function = Function::of(4 * GIBIBYTE, 512 * MEBIBYTE);
    let one_scan = [("threads.scans", "1")];
    let resolved = settings_in(&function, &one_scan);
    let listing = settings_listing(&resolved, Listing::Values);
    let line = |name: &str| {
        listing
            .lines()
            .find(|line| line.starts_with(&format!("{name} = ")))
            .unwrap()
            .to_owned()
    };
    let spill_space = line("spill.space");
    assert!(
        !spill_space.contains("= \"auto\"")
            && spill_space.contains("# default; auto:")
            && spill_space.contains(&format!("{}", 512 * MEBIBYTE))
            && spill_space.contains(SPILL_DIRECTORY)
            && spill_space.contains("1 scan at once"),
        "{REQUIREMENT}: {spill_space}"
    );
    let memory_budget = line("memory.budget");
    assert!(
        !memory_budget.contains("= \"auto\"")
            && memory_budget.contains("# default; auto:")
            && memory_budget.contains(&format!("{}", 4 * GIBIBYTE)),
        "{REQUIREMENT}: {memory_budget}"
    );

    let spill_bytes = format!("{}B", 27 * STEP);
    let explicit = settings_in(
        &Function::unreadable(),
        &[
            ("threads.scans", "1"),
            ("spill.space", &spill_bytes),
            ("memory.budget", "3699376128B"),
        ],
    );
    assert_eq!(
        resolved.digest_of_what_changes_results(),
        explicit.digest_of_what_changes_results(),
        "{REQUIREMENT}: the same resolved bytes set explicitly"
    );
    let elsewhere = settings_in(&Function::of(4 * GIBIBYTE, GIBIBYTE), &one_scan);
    assert_ne!(
        resolved.digest_of_what_changes_results(),
        elsewhere.digest_of_what_changes_results(),
        "{REQUIREMENT}: an environment resolving spill.space otherwise"
    );

    let directory = scratch_directory("auto-resolved-digest").unwrap();
    let image_file = compiled_image(&directory);
    a_scanner_made_from_the_defaults_resolves_auto(REQUIREMENT, &image_file);
    debar_scans_digest_follows_the_resolved_spill_space(REQUIREMENT, &directory, &image_file);
}

fn compiled_image(directory: &Path) -> PathBuf {
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(
        &databases.join("auto.hdb"),
        b"44d88612fea8a8f36de82e1278abb02f:68:Auto.Sizing.Test\n",
    )
    .unwrap();
    compile(&databases, directory, "auto-sizing").unwrap().image
}

fn a_scanner_made_from_the_defaults_resolves_auto(requirement: &str, image_file: &Path) {
    let image = Image::open(image_file, &EffectiveSettings::defaults()).unwrap();
    let scanner = Scanner::new(&image, EffectiveSettings::defaults()).unwrap();
    for name in ["spill.space", "memory.budget"] {
        assert!(
            matches!(
                scanner
                    .settings()
                    .settings()
                    .iter()
                    .find(|entry| entry.setting().name() == name)
                    .unwrap()
                    .resolved(),
                Some(AutoFromTheEnvironment::Resolved(_))
            ),
            "{requirement}: a scanner made from the defaults resolves {name}"
        );
    }
}

fn debar_scans_digest_follows_the_resolved_spill_space(
    requirement: &str,
    directory: &Path,
    image_file: &Path,
) {
    let scanned = directory.join("scanned");
    write_file(&scanned, b"nothing to see").unwrap();

    let small = Path::new(SMALL_MEMORY_FILESYSTEM)
        .join(format!("debar-auto-digest-{}", std::process::id()));
    std::fs::create_dir(&small).unwrap();
    std::fs::set_permissions(&small, std::fs::Permissions::from_mode(0o700)).unwrap();
    let steps_the_whole_share_holds = df_free_bytes(&small) / 8 * 7 / STEP;
    assert!(
        steps_the_whole_share_holds >= 2,
        "{requirement}: {SMALL_MEMORY_FILESYSTEM} is too small"
    );
    let fewer_scans = steps_the_whole_share_holds.div_ceil(200).max(1);
    let share_of_fewer = steps_the_whole_share_holds / fewer_scans;
    let scan_digest = |scans_at_once: u64, spill_space: Option<u64>| {
        let mut command = Command::new(&release_binaries().unwrap().debar);
        command
            .env_clear()
            .args(["scan", "--image"])
            .arg(image_file)
            .args([
                "--confinement.required=false",
                "--output.format=json-lines",
                "--memory.budget=unbounded",
                &format!("--spill.directory={}", small.display()),
                &format!("--threads.scans={scans_at_once}"),
            ]);
        if let Some(steps) = spill_space {
            command.arg(format!("--spill.space={}B", steps * STEP));
        }
        let output = command.arg(&scanned).output().unwrap();
        let line = String::from_utf8(output.stdout).unwrap();
        let (_, after) = line
            .split_once("\"settings\":\"")
            .unwrap_or_else(|| panic!("{requirement}: no settings digest in {line:?}"));
        after.split('"').next().unwrap().to_owned()
    };
    let fewer = scan_digest(fewer_scans, None);
    assert_eq!(
        fewer,
        scan_digest(fewer_scans, Some(share_of_fewer)),
        "{requirement}: debar scan's digest is that of the resolved spill.space"
    );
    assert_ne!(
        fewer,
        scan_digest(fewer_scans * 2, None),
        "{requirement}: debar scan's digest differs where the resolved spill.space differs"
    );
    std::fs::remove_dir_all(&small).unwrap();
}

const SMALL_MEMORY_FILESYSTEM: &str = "/dev/shm";

fn df_free_bytes(directory: &Path) -> u64 {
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
fn a_setting_at_auto_whose_environment_cannot_be_read_refuses_a_scans_start_and_debar_settings_lists_it_unresolved_with_why()
 {
    const REQUIREMENT: &str = "A Setting At auto Whose Environment Cannot Be Read Refuses A Scan's Start, And debar settings Lists It Unresolved With Why";
    let refused = EffectiveSettings::from_given_in(
        &given(&[("memory.budget", "unbounded")]),
        &Function::unreadable(),
    )
    .unwrap_err()
    .to_string();
    assert!(
        refused.contains("spill.space")
            && refused.contains(SPILL_DIRECTORY)
            && refused.contains("permission denied"),
        "{REQUIREMENT}: {refused}"
    );

    let refused = EffectiveSettings::from_given_in(
        &given(&[("spill.space", "64MiB")]),
        &Function::unreadable(),
    )
    .unwrap_err()
    .to_string();
    assert!(
        refused.contains("memory.budget") && refused.contains("no memory controller here"),
        "{REQUIREMENT}: {refused}"
    );

    let function = Function::unreadable();
    for sized in [["64MiB", "1TiB"], ["unbounded", "unbounded"]] {
        EffectiveSettings::from_given_in(
            &given(&[("spill.space", sized[0]), ("memory.budget", sized[1])]),
            &function,
        )
        .unwrap();
    }
    assert_eq!(function.reads.get(), 0, "{REQUIREMENT}: sizes read nothing");

    let listed =
        EffectiveSettings::listed_from_given_in(&given(&[]), &Function::unreadable()).unwrap();
    let listing = settings_listing(&listed, Listing::Values);
    for (name, reason) in [
        ("spill.space", "permission denied"),
        ("memory.budget", "no memory controller here"),
    ] {
        let line = listing
            .lines()
            .find(|line| line.starts_with(&format!("{name} = ")))
            .unwrap();
        assert!(
            line.starts_with(&format!("{name} = \"auto\" # default; auto, unresolved: "))
                && line.contains(reason),
            "{REQUIREMENT}: listed: {line}"
        );
    }

    let directory = scratch_directory("auto-unresolved").unwrap();
    let a_file = directory.join("a-file");
    write_file(&a_file, b"not a directory").unwrap();
    let unreadable_spill_directory = a_file.join("spill");
    let unreadable_setting = format!("--spill.directory={}", unreadable_spill_directory.display());
    let debar = &release_binaries().unwrap().debar;
    let settings = Command::new(debar)
        .env_clear()
        .args(["settings", &unreadable_setting])
        .output()
        .unwrap();
    let listed = String::from_utf8_lossy(&settings.stdout);
    assert!(
        settings.status.success()
            && listed.contains("spill.space = \"auto\" # default; auto, unresolved: ")
            && listed.contains(unreadable_spill_directory.to_str().unwrap()),
        "{REQUIREMENT}: debar settings: {listed}"
    );
    let scanned = directory.join("scanned");
    write_file(&scanned, b"nothing to see").unwrap();
    let scan = Command::new(debar)
        .env_clear()
        .args(["scan", "--image"])
        .arg(directory.join("no-image"))
        .arg(&unreadable_setting)
        .arg(&scanned)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&scan.stderr);
    assert!(
        scan.status.code() == Some(SETTINGS_REFUSED)
            && scan.stdout.is_empty()
            && said.contains("spill.space")
            && said.contains(unreadable_spill_directory.to_str().unwrap()),
        "{REQUIREMENT}: debar scan: {said}"
    );
}

const PICTURES_AND_ARCHIVES: usize = 160;
const FILES_TO_AN_ARCHIVE: usize = 8;
const FILES_STILL_TO_SCAN: usize = 20_000;
const SCANS_ENDING_TOGETHER: usize = 8;
const FILES_IN_A_HEAVY_ARCHIVE: usize = 3_000;
const RUNS_OF_THE_HEAVY_SCANS: usize = 3;

#[test]
fn debar_scan_stays_within_the_memory_an_auto_memory_budget_was_sized_from_however_many_threads_scans_are_asked_for()
 {
    const REQUIREMENT: &str = "debar scan Stays Within The Memory An auto memory.budget Was Sized From, However Many threads.scans Are Asked For";
    let directory = scratch_directory("memory-ended-scans-keep").unwrap();
    let image = image_testing_pictures(&directory);
    let tree = tree_of_large_pictures_and_archives(&directory);
    let one_at_once: &[(&str, &str)] = &[("memory.picture-or-script", "512MiB")];
    let three_at_once: &[(&str, &str)] = &[
        ("memory.picture-or-script", "64MiB"),
        ("memory.decoder", "64MiB"),
        ("memory.matching-state", "8MiB"),
        ("memory.type-finds", "8192"),
        ("memory.container-reading", "8MiB"),
        ("limits.depth", "3"),
    ];
    for (settings, scans_at_once) in [(one_at_once, 1), (three_at_once, 3)] {
        let memory = GIBIBYTE;
        let sized = settings_in(
            &Function::of(memory, 10 * GIBIBYTE),
            &[settings, &[("threads.scans", "64")]].concat(),
        );
        assert_eq!(
            sized.most_scans_at_once().scans,
            scans_at_once,
            "{REQUIREMENT}"
        );
        let Value::MemoryBudget(MemoryBudget::Bounded(budget)) = value_of(&sized, "memory.budget")
        else {
            panic!("{REQUIREMENT}: the budget is bounded");
        };
        let results = directory.join("results.jsonl");
        let mut scan = Command::new(&release_binaries().unwrap().debar)
            .env_clear()
            .args(["scan", "--image"])
            .arg(&image)
            .args(
                settings
                    .iter()
                    .map(|(name, value)| format!("--{name}={value}")),
            )
            .arg(format!("--memory.budget={budget}B"))
            .arg("--threads.scans=64")
            .arg(&tree)
            .stdout(std::fs::File::create(&results).unwrap())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (ended, peak_kibibytes) = ended_with_its_peak_memory(&mut scan).unwrap();
        assert_eq!(ended.code(), Some(0), "{REQUIREMENT}");
        assert_eq!(
            std::fs::read_to_string(&results)
                .unwrap()
                .matches("\"verdict\":\"clean\"")
                .count(),
            PICTURES_AND_ARCHIVES,
            "{REQUIREMENT}: every file is scanned to its end"
        );
        let peak = peak_kibibytes.unwrap() * 1024;
        println!("resident peak {peak} bytes of the {memory} bytes sized from");
        assert!(
            peak <= memory,
            "{REQUIREMENT}: {peak} bytes resident of {memory}, at a budget of {budget}"
        );
        let threads = threads_started(&directory, &image, settings, budget);
        println!("{threads} threads where the budget holds {scans_at_once} scans");
        assert!(
            threads <= u64::try_from(scans_at_once).unwrap() + 2,
            "{REQUIREMENT}: {threads} threads, the program's first and the walk's among them, \
             where the budget holds {scans_at_once} scans"
        );
    }
    let budget = u64::try_from(SCANS_ENDING_TOGETHER).unwrap()
        * one_scans_peak(&Function::of(GIBIBYTE, 10 * GIBIBYTE), three_at_once);
    write_file(
        &directory.join("h"),
        &archive_of_small_files_and_a_picture(),
    )
    .unwrap();
    let most = budget / 8 + 64 * MEBIBYTE;
    for _ in 0..RUNS_OF_THE_HEAVY_SCANS {
        let kept =
            private_bytes_once_the_heavy_scans_ended(&directory, &image, three_at_once, budget);
        println!("{kept} private bytes held after the heavy scans, of at most {most}");
        assert!(
            kept <= most,
            "{REQUIREMENT}: {kept} private bytes held once the scans ended, of at most {most}"
        );
    }
}

fn threads_started(directory: &Path, image: &Path, settings: &[(&str, &str)], budget: u64) -> u64 {
    write_file(&directory.join("s"), b"small").unwrap();
    let paths = vec!["s"; FILES_STILL_TO_SCAN];
    let (mut scan, mut results) =
        scan_whose_results_wait(directory, image, settings, budget, &paths);
    results.read_exact(&mut [0]).unwrap();
    let threads = of_its_status(&scan, "Threads:");
    scan.kill().unwrap();
    scan.wait().unwrap();
    threads
}

fn private_bytes_once_the_heavy_scans_ended(
    directory: &Path,
    image: &Path,
    settings: &[(&str, &str)],
    budget: u64,
) -> u64 {
    let mut paths = vec!["h"; SCANS_ENDING_TOGETHER];
    paths.resize(SCANS_ENDING_TOGETHER + FILES_STILL_TO_SCAN, "s");
    let (mut scan, mut results) =
        scan_whose_results_wait(directory, image, settings, budget, &paths);
    let mut ended = 0;
    let mut line = String::new();
    while ended < SCANS_ENDING_TOGETHER {
        line.clear();
        assert_ne!(results.read_line(&mut line).unwrap(), 0, "{ended} ended");
        if line.contains("\"path\":\"h\"") {
            assert!(line.contains("\"verdict\":\"clean\""), "{line}");
            ended += 1;
        }
    }
    let kibibytes = of_its_status(&scan, "RssAnon:");
    scan.kill().unwrap();
    scan.wait().unwrap();
    kibibytes * 1024
}

fn scan_whose_results_wait(
    directory: &Path,
    image: &Path,
    settings: &[(&str, &str)],
    budget: u64,
    paths: &[&str],
) -> (Child, BufReader<ChildStdout>) {
    let threads = if paths.first() == Some(&"h") {
        SCANS_ENDING_TOGETHER
    } else {
        64
    };
    let mut scan = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .current_dir(directory)
        .args(["scan", "--image"])
        .arg(image)
        .args(
            settings
                .iter()
                .map(|(name, value)| format!("--{name}={value}")),
        )
        .arg(format!("--memory.budget={budget}B"))
        .arg(format!("--threads.scans={threads}"))
        .args(paths)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let results = BufReader::new(scan.stdout.take().unwrap());
    (scan, results)
}

fn of_its_status(scan: &Child, field: &str) -> u64 {
    std::fs::read_to_string(format!("/proc/{}/status", scan.id()))
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|value| value.split_whitespace().next())
        .unwrap()
        .parse()
        .unwrap()
}

fn archive_of_small_files_and_a_picture() -> Vec<u8> {
    let mut bytes = 1_u64;
    let small: Vec<(String, Vec<u8>)> = (0..FILES_IN_A_HEAVY_ARCHIVE)
        .map(|file| {
            let contents = b"small "
                .iter()
                .copied()
                .chain(std::iter::repeat_with(|| {
                    bytes = bytes
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1);
                    bytes.to_le_bytes()[7]
                }))
                .take(200)
                .collect();
            (file.to_string(), contents)
        })
        .collect();
    let picture = jpegs::colour(4_600, 3_400, (2, 2)).progressive(0).encoded();
    let mut entries: Vec<Entry> = small
        .iter()
        .map(|(name, contents)| Entry::file(name, contents, 0))
        .collect();
    entries.push(Entry::file("picture", &picture, 0));
    let folder = Folder::of(Method::PpmdOfOrder {
        order: 16,
        memory: 60 << 20,
    });
    seven_zip_archive(&Archive::new(&[folder], entries))
        .unwrap()
        .bytes
}

fn image_testing_pictures(directory: &Path) -> PathBuf {
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(
        &databases.join("pictures.ldb"),
        b"Auto.Sizing.Picture;Engine:150-255,Target:5;0;fuzzy_img#af2ad01ed42993c7\n",
    )
    .unwrap();
    compile(&databases, directory, "testing-pictures")
        .unwrap()
        .image
}

fn tree_of_large_pictures_and_archives(directory: &Path) -> PathBuf {
    let picture = jpegs::colour(4_600, 3_400, (2, 2)).progressive(0).encoded();
    let archive = seven_zip_archive(&Archive::new(
        &[Folder::of(Method::Lzma2WithALargeDictionary)],
        vec![Entry::file("zeros", &vec![0; 16 << 20], 0)],
    ))
    .unwrap()
    .bytes;
    let tree = directory.join("tree");
    std::fs::create_dir(&tree).unwrap();
    for file in 0..PICTURES_AND_ARCHIVES {
        let contents = if file % FILES_TO_AN_ARCHIVE == 0 {
            &archive
        } else {
            &picture
        };
        write_file(&tree.join(file.to_string()), contents).unwrap();
    }
    tree
}
